"""Push ping gate (0.40.0, owner 2026-11-28): only devices that were set up reach the media server.

The reverse proxy asks portnook before every request (Zoraxy "Forward Auth": ``GET http://<portnook>:<port>/_pn/auth``
with the client's headers and ``X-Forwarded-Host`` / ``X-Forwarded-URI``). portnook answers

* ``200`` for a request with a valid device header or browser cookie, so the proxy passes it on;
* ``302 /_pn/`` for a browser page without them (the neutral sign-in page), ``401`` for anything else.

Device header ``X-PN-Gate: v1.<device id>.<unix time>.<hmac>``: HMAC-SHA256 with the device's gate key (handed out
once at registration, kept by the app) over ``v1.<device id>.<unix time>``. Valid ``WINDOW`` seconds around the
time it names (the app sets its clock by the server's ``Date``), so a header seen on the way is soon worthless. For
media streams (``/Videos/<id>/…``, ``/Audio/<id>/…``) it stays good ``STREAM_WINDOW`` after that time, since a
player keeps the header it started with for the whole film. A blocked or removed device is out at once.

Browser cookie ``pn_gate=c1.<expiry>.<user id>.<hmac>``: set by the sign-in page after a good sign-in (code or
password, checked by the media server). HMAC-SHA256 with portnook's gate secret; a new secret signs every
browser out.

The gate is off unless switched on (``pushping.gate``); while off, ``/_pn/auth`` lets everything through, so
turning the proxy setting on first locks nobody out.
"""

import hashlib
import hmac
import re
import secrets
import threading
import time
import urllib.parse

from .log import log

HEADER = "X-PN-Gate"
COOKIE = "pn_gate"
WINDOW = 600  # a device header is good this long before and after the time it names
STREAM_WINDOW = 86400  # ... and this long after it for media streams (a player keeps its header)
_STREAM_RE = re.compile(r"(?:/[^/?#]+)?/(?:videos|audio)/[0-9a-f-]{32,36}/", re.I)
DAYS_DEFAULT = 30
DAYS_MAX = 365

_HEADER_RE = re.compile(r"v1\.([0-9a-f]{16})\.([0-9]{9,11})\.([0-9a-f]{64})")
_COOKIE_RE = re.compile(r"c1\.([0-9]{9,11})\.([0-9a-f-]{8,64})\.([0-9a-f]{64})")


def _mac(key, text):
    return hmac.new(key, text.encode(), hashlib.sha256).hexdigest()


def header_value(device_id, gate_key_hex, when):
    """What a device sends (the app builds the same; here for the test script and tests)."""
    msg = "v1.%s.%d" % (device_id, int(when))
    return "%s.%s" % (msg, _mac(bytes.fromhex(gate_key_hex), msg))


def new_gate_key():
    return secrets.token_hex(32)


def _cookie_of(header):
    for part in str(header or "").split(";"):
        name, _, value = part.strip().partition("=")
        if name == COOKIE:
            return value.strip()
    return ""


class Gate:
    def __init__(self, devices, clock=time.time):
        self.devices = devices
        self.clock = clock
        self._lock = threading.Lock()
        self.stats = {"ok": 0, "refused": 0, "last": 0, "last_refused": 0}

    # -- settings ----------------------------------------------------------------
    def enabled(self):
        s = self.devices.settings()
        return s["enabled"] and s["gate"]

    def _secret(self):
        st = self.devices.store.section("pushping")
        secret = st.get("gate_secret")
        if not (isinstance(secret, str) and re.fullmatch(r"[0-9a-f]{64}", secret)):
            secret = secrets.token_hex(32)
            self.devices.store.update("pushping", {"gate_secret": secret})
        return bytes.fromhex(secret)

    def device_seed(self):
        """Fixed per install (until browsers are signed out): the sign-in page derives names from it."""
        return hashlib.sha256(b"page|" + self._secret()).digest()

    def sign_out_browsers(self):
        self.devices.store.update("pushping", {"gate_secret": secrets.token_hex(32)})
        log("push ping gate: every browser signed out")

    # -- device header -----------------------------------------------------------
    def check_header(self, value, stream=False):
        """Device id for a valid header, else None. ``stream``: the request is for a media stream."""
        m = _HEADER_RE.fullmatch(str(value or "").strip())
        if not m:
            return None
        device_id, when, sig = m.group(1), int(m.group(2)), m.group(3)
        age = self.clock() - when
        if age < -WINDOW or age > (STREAM_WINDOW if stream else WINDOW):
            return None
        device = self.devices.get(device_id)
        if not device or device.get("blocked") or not device.get("gate_key"):
            return None
        want = _mac(bytes.fromhex(device["gate_key"]), "v1.%s.%d" % (device_id, when))
        return device_id if hmac.compare_digest(want, sig) else None

    # -- browser cookie ----------------------------------------------------------
    def cookie(self, user_id):
        """``Set-Cookie`` value after a good sign-in on the page."""
        days = self.devices.settings()["gate_days"]
        exp = int(self.clock()) + days * 86400
        msg = "c1.%d.%s" % (exp, user_id)
        return "%s=%s.%s; Path=/; Max-Age=%d; HttpOnly; Secure; SameSite=Lax" % (
            COOKIE, msg, _mac(self._secret(), msg), days * 86400)

    def check_cookie(self, header):
        m = _COOKIE_RE.fullmatch(_cookie_of(header))
        if not m:
            return False
        exp, user_id, sig = int(m.group(1)), m.group(2), m.group(3)
        if exp < self.clock():
            return False
        return hmac.compare_digest(_mac(self._secret(), "c1.%d.%s" % (exp, user_id)), sig)

    # -- the proxy's question ------------------------------------------------------
    def decide(self, headers):
        """``(status, extra headers)`` for ``/_pn/auth``; ``headers`` are the request headers from the proxy."""
        now = int(self.clock())
        if not self.enabled():
            return 200, {}
        uri = headers.get("X-Forwarded-Uri") or headers.get("X-Original-Uri") or "/"
        stream = bool(_STREAM_RE.match(uri))
        ok = bool(self.check_header(headers.get(HEADER), stream)) or self.check_cookie(headers.get("Cookie"))
        with self._lock:
            self.stats["ok" if ok else "refused"] += 1
            self.stats["last"] = now
            if not ok:
                self.stats["last_refused"] = now
        if ok:
            return 200, {}
        method = (headers.get("X-Forwarded-Method") or "GET").upper()
        page = "text/html" in (headers.get("Accept") or "")
        if method == "GET" and page:
            # back to the page asked for after signing in (a path on the same site only)
            back = "" if not re.fullmatch(r"/(?![/\\])[^\s]{0,500}", uri) or uri.startswith("/_pn") else uri
            return 302, {"Location": "/_pn/" + ("?r=" + urllib.parse.quote(back, safe="") if back else "")}
        return 401, {}

    def status(self):
        with self._lock:
            return dict(self.stats, enabled=self.enabled())
