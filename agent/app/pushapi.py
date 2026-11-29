"""Device API for push ping, on its own port so the proxy can expose ``/_pn/`` without the web UI.

The proxy (NPM or Zoraxy) forwards ``https://<entry>/_pn/`` to ``http://<portnook>:<port>/_pn/``. A proxy that
strips the prefix works too: ``/hello`` is the same as ``/_pn/hello``.

* ``GET  /_pn/``: neutral sign-in page (code or user and password); it names neither portnook nor the media
  server and looks different on every request (app/pushpage.py). Device data for the media server (``client``, ``device``, ``device_id``, ``version``) come as query.
* ``GET  /_pn/hello``: ``{"ok": true}`` (lets the app tell this API from the media server).
* ``POST /_pn/login``: ``{user, password, client?, device?, device_id?, version?}`` -> media server token.
* ``POST /_pn/code/start``: ``{client?, ...}`` -> ``{code, id}`` (Quick Connect; its secret stays in portnook).
* ``POST /_pn/code/check``: ``{id, client?, ...}`` -> ``{pending: true}`` or the media server token.
* ``POST /_pn/register``: ``{token, device_pub, push_token?, platform?, name?}`` -> device id, drop URL,
  signing key.
* ``POST /_pn/device``: ``{token, device_id, device_pub?, push_token?}`` -> key rotation / new push token.
* ``GET  /_pn/auth``: the reverse proxy's question before every request when the gate is on (app/pushgate.py).
  A good sign-in on the page also sets the browser cookie of the gate.

``token`` is the media server access token of the app's login; it is checked against the media server and
never stored or logged. Failed checks are rate limited per client address.
"""

import hashlib
import http.server
import ipaddress
import json
import os
import random
import socketserver
import threading
import time
import urllib.parse

from .auth import Sessions
from .log import log
from .pushdevices import AuthError
from .pushgate import Gate
from .pushlogin import Login, LoginUnavailable
from .pushpage import render as render_page
from .validate import ValidationError

MAX_BODY = 16 * 1024
CODE_STARTS = 20  # code requests per client address and window (every page view asks for one)
CODE_STARTS_GLOBAL = 200
CODE_WINDOW = 600
PAGE_CSP = ["style-src 'unsafe-inline'", "script-src 'unsafe-inline'", "connect-src 'self'", "base-uri 'none'",
            "form-action 'none'"]
_RNG = random.SystemRandom()


def _csp():
    rules = list(PAGE_CSP)
    _RNG.shuffle(rules)
    return "; ".join(["default-src 'none'"] + rules)


def _json(body):
    return json.dumps(body, separators=(",", ":")).encode()


def _route(raw):
    """Request path without query and without the ``/_pn`` prefix (a proxy may strip it or keep it)."""
    path = raw.split("?", 1)[0]
    return path[len("/_pn"):] if path.startswith("/_pn/") else path


class _Starts:
    """Limit for code requests, apart from failed sign-ins: opening the page is no failed attempt, but every code
    makes the media server keep one, so they are capped per address and overall."""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self._lock = threading.Lock()
        self._seen = {}
        self._all = []

    def take(self, ip):
        """True if ``ip`` may ask for one more code now (and counts it)."""
        now = self.clock()
        with self._lock:
            mine = [t for t in self._seen.get(ip, []) if now - t < CODE_WINDOW]
            self._all = [t for t in self._all if now - t < CODE_WINDOW]
            if len(mine) >= CODE_STARTS or len(self._all) >= CODE_STARTS_GLOBAL:
                self._seen[ip] = mine
                return False
            mine.append(now)
            self._seen[ip] = mine
            self._all.append(now)
            if len(self._seen) > 5000:  # forget quiet addresses
                self._seen = {k: v for k, v in self._seen.items() if v and now - v[-1] < CODE_WINDOW}
            return True


class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, devices, limiter, gate=None):
        super().__init__(addr, _Handler)
        self.devices = devices
        self.limiter = limiter
        self.gate = gate or Gate(devices)
        self.login = Login(devices)
        self.starts = _Starts()


class _Handler(http.server.BaseHTTPRequestHandler):
    server_version = "web"
    sys_version = ""

    def log_message(self, fmt, *args):  # no request log (tokens travel in bodies)
        pass

    @property
    def client_ip(self):
        # the proxy in the LAN appends the address it saw (Zoraxy, NPM); entries before it come from the client
        # and could be anything, so only the last one counts
        peer = self.client_address[0]
        forwarded = (self.headers.get("X-Forwarded-For") or "").split(",")[-1].strip()
        try:
            if forwarded and ipaddress.ip_address(peer).is_private:
                return str(ipaddress.ip_address(forwarded))
        except ValueError:
            pass
        return peer

    def send_error(self, code, message=None, explain=None):
        """Every error the HTTP layer raises (bad request line, too large headers, unknown method) answers like
        the API does, not with the stock HTML page of the server library."""
        self.close_connection = True
        if code == 501:  # unknown method
            code = 404
        try:
            self._send(code, {"error": "not found" if code == 404 else "bad request"})
        except OSError:
            pass

    def _send(self, status, body, headers=None):
        data = _json(body)
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if not getattr(self, "_head_only", False):
            self.wfile.write(data)

    def _body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if not 0 < length <= MAX_BODY:
            raise ValidationError("body too large or empty")
        try:
            data = json.loads(self.rfile.read(length))
        except ValueError:
            raise ValidationError("body not JSON")
        if not isinstance(data, dict):
            raise ValidationError("body not a JSON object")
        return data

    def _page(self):
        query = urllib.parse.parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
        try:
            data = render_page(query, self.headers.get("Accept-Language"), self.server.gate.device_seed())
        except OSError:
            return self._send(404, {"error": "not found"})
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", _csp())
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        if not getattr(self, "_head_only", False):
            self.wfile.write(data)

    def do_HEAD(self):  # proxies and health checks: same answer as GET, no body
        self._head_only = True
        try:
            self.do_GET()
        finally:
            self._head_only = False

    def do_GET(self):
        raw = self.path.split("?", 1)[0]
        if raw == "/_pn":
            self.send_response(301)
            self.send_header("Location", "/_pn/" + ("?" + self.path.split("?", 1)[1] if "?" in self.path else ""))
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        path = _route(self.path)
        if path in ("/", "/index.html"):
            return self._page()
        if path == "/hello":
            return self._send(200, {"ok": True, "v": 1, "gate": self.server.gate.enabled()})
        if path == "/auth":
            status, extra = self.server.gate.decide(self.headers)
            return self._send(status, {"ok": status == 200}, extra)
        self._send(404, {"error": "not found"})

    def do_POST(self):
        path = _route(self.path)
        if path not in ("/register", "/device", "/login", "/code/start", "/code/check"):
            self.close_connection = True
            return self._send(404, {"error": "not found"})
        ip = self.client_ip
        limiter = self.server.limiter
        if limiter.blocked(ip):
            self.close_connection = True
            return self._send(429, {"error": "too many attempts"}, {"Retry-After": str(limiter.retry_after(ip))})
        try:
            body = self._body()
            if not str(body.get("device_id") or "").strip():
                # Jellyfin (12.x) refuses a sign-in without a device id; one per client address and browser keeps
                # code start and check on the same device and doesn't replace other devices' sessions
                seed = "%s|%s" % (ip, self.headers.get("User-Agent") or "")
                body["device_id"] = "pn-" + hashlib.sha256(seed.encode()).hexdigest()[:20]
            login = self.server.login
            if path == "/login":
                answer = login.password(body)
            elif path == "/code/start":  # own limit: opening the page is no failed attempt
                if not self.server.starts.take(ip):
                    self.close_connection = True
                    return self._send(429, {"error": "too many attempts"}, {"Retry-After": str(CODE_WINDOW // 4)})
                return self._send(200, login.code_start(body))
            elif path == "/code/check":
                answer = login.code_check(body)
                if answer.get("pending"):
                    return self._send(200, answer)
            else:
                token = body.pop("token", "")
                if path == "/register":
                    answer = self.server.devices.register(token, body)
                else:
                    answer = self.server.devices.update(token, body)
        except LoginUnavailable:
            return self._send(409, {"error": "not available"})
        except AuthError as err:
            limiter.fail(ip)
            log("push ping refused for %s: %s", ip, str(err)[:120])
            return self._send(401, {"error": "not authorised"})
        except ValidationError as err:  # the detail goes to the log only, the answer stays plain
            log("push ping request refused for %s: %s", ip, str(err)[:120])
            return self._send(400, {"error": "bad request"})
        except Exception as err:  # never leak details
            log("push ping request crashed: %s: %s", err.__class__.__name__, str(err)[:200])
            return self._send(500, {"error": "internal error"})
        limiter.reset(ip)
        extra = {}
        if path in ("/login", "/code/check") and answer.get("user_id") and self.server.gate.enabled():
            extra["Set-Cookie"] = self.server.gate.cookie(answer["user_id"])  # the browser may pass the gate now
        self._send(200, answer, extra)


class PushApi:
    """Starts/stops the device API to match the ``pushping`` settings."""

    def __init__(self, devices, listen="0.0.0.0"):
        self.devices = devices
        self.listen = listen
        self.limiter = Sessions()
        self.gate = Gate(devices)
        self._server = None
        self._port = None
        self._lock = threading.Lock()

    def sync(self):
        s = self.devices.settings()
        with self._lock:
            want = s["port"] if s["enabled"] else None
            if want == self._port:
                return
            self._stop()
            if want is None:
                return
            try:
                self._server = _Server((self.listen, want), self.devices, self.limiter, self.gate)
            except OSError as err:
                log("push ping device API could not listen on %d: %s", want, err)
                return
            self._port = want
            threading.Thread(target=self._server.serve_forever, name="pushapi", daemon=True).start()
            log("push ping device API listening on %s:%d", self.listen, want)

    def _stop(self):
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            log("push ping device API stopped")
        self._server = None
        self._port = None

    @property
    def port(self):
        return self._port

    def stop(self):
        with self._lock:
            self._stop()
