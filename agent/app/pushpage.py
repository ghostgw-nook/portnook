"""The neutral sign-in page of push ping (``/_pn/``), put together anew for every request.

The page must not tell what it guards, and a copy of it must not lead to this code: every request gets random
names (ids, classes, script names, style variables), one of several wordings per text, other colours, sizes and
fonts, and the style rules in another order. Notes in the template (``/*# ... #*/``) are taken out. Only the
behaviour stays: the same API calls under ``/_pn/``.

Names an app or the browser must find again come from outside: the web view channel from the query
(``bridge=``; a known app without it gets its old channel name), the browser's device id key is fixed per
install (derived from the gate secret).
"""

import hashlib
import html
import json
import os
import random
import re

TEMPLATE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web", "signin.html")

_NOTE = re.compile(r"/\*#.*?#\*/[ \t]*\n?", re.S)
_NAME = re.compile(r"@([a-z][a-z0-9_]*)@")
_RULES = re.compile(r"/\*\[\*/\n(.*?)/\*\]\*/\n", re.S)
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,39}")
_RESERVED = {"break", "case", "catch", "class", "const", "continue", "debugger", "default", "delete", "do", "else",
             "enum", "export", "extends", "false", "finally", "for", "function", "if", "import", "in", "instanceof",
             "new", "null", "return", "super", "switch", "this", "throw", "true", "try", "typeof", "var", "void",
             "while", "with", "yield", "let", "static", "await", "async", "of", "get", "set", "main", "body", "html",
             "label", "input", "button", "section", "form", "head", "title", "style", "script"}

# every key: wordings to pick from (German, English)
TEXTS = {
    "de": {
        "title": ["Anmelden", "Anmeldung", "Einloggen", "Willkommen"],
        "code_hint": ["Bestätige diesen Code auf einem Gerät, auf dem du schon angemeldet bist.",
                      "Gib diesen Code auf einem bereits angemeldeten Gerät ein.",
                      "Diesen Code auf einem angemeldeten Gerät bestätigen."],
        "wait": ["Warte auf Bestätigung …", "Wartet auf Bestätigung …", "Noch nicht bestätigt …"],
        "code_go": ["Neuen Code anfordern", "Neuer Code", "Code erneuern"],
        "to_pw": ["Mit Benutzer und Passwort fortfahren", "Mit Passwort anmelden", "Stattdessen Benutzer und Passwort"],
        "to_code": ["Zurück zur Anmeldung mit Code", "Mit Code anmelden", "Zurück zum Code"],
        "user": ["Benutzer", "Benutzername", "Name"],
        "pass": ["Passwort", "Kennwort"],
        "pw_go": ["Anmelden", "Weiter", "Einloggen"],
        "done": ["Angemeldet.", "Erledigt.", "Anmeldung erfolgreich."],
        "fail": ["Anmeldung fehlgeschlagen.", "Das hat nicht geklappt.", "Anmeldung nicht möglich."],
        "off": ["Anmeldung per Code ist nicht verfügbar.", "Code-Anmeldung ist ausgeschaltet."],
        "busy": ["Zu viele Versuche. Später erneut versuchen.", "Zu viele Versuche, bitte später nochmals."],
    },
    "en": {
        "title": ["Sign in", "Log in", "Welcome", "Sign-in"],
        "code_hint": ["Confirm this code on a device where you are already signed in.",
                      "Enter this code on a device that is already signed in.",
                      "Approve this code on a signed-in device."],
        "wait": ["Waiting for confirmation …", "Not confirmed yet …", "Waiting …"],
        "code_go": ["Request a new code", "New code", "Get another code"],
        "to_pw": ["Continue with user and password", "Use a password instead", "Sign in with a password"],
        "to_code": ["Back to sign-in with code", "Use a code instead", "Back to the code"],
        "user": ["User", "User name", "Name"],
        "pass": ["Password"],
        "pw_go": ["Sign in", "Continue", "Log in"],
        "done": ["Signed in.", "Done.", "You are signed in."],
        "fail": ["Sign-in failed.", "That did not work.", "Could not sign in."],
        "off": ["Sign-in by code is not available.", "Code sign-in is switched off."],
        "busy": ["Too many attempts. Try again later.", "Too many tries, please wait a while."],
    },
}
_MESSAGES = ("done", "fail", "off", "busy", "wait")
FONTS = ['system-ui, -apple-system, "Segoe UI", sans-serif', '"Helvetica Neue", Helvetica, Arial, sans-serif',
         'Georgia, "Times New Roman", serif', '"Trebuchet MS", Verdana, sans-serif',
         'ui-rounded, "SF Pro Rounded", system-ui, sans-serif', 'Avenir, "Avenir Next", Montserrat, sans-serif']
# apps that open the page in a web view before ``bridge=`` existed
_KNOWN_BRIDGES = {"moonfin": "PnBridge"}


def language(accept):
    """``de`` when the browser prefers German, else ``en``."""
    for part in str(accept or "").split(","):
        tag = part.split(";", 1)[0].strip().lower()
        if tag:
            return "de" if tag.startswith("de") else "en"
    return "en"


def _name(rng, taken):
    letters = "abcdefghijklmnopqrstuvwxyz"
    while True:
        n = rng.choice(letters) + "".join(rng.choice(letters + "0123456789") for _ in range(rng.randint(3, 8)))
        if n not in taken and n not in _RESERVED:
            taken.add(n)
            return n


def _theme(rng, v):
    """CSS variables for a light and a dark look; same contrast every time, other colours and shapes."""
    hue, sat = rng.randint(0, 359), rng.randint(0, 22)
    acc_hue, acc_sat = (hue + rng.choice((0, 0, 30, 150, 180, 210))) % 360, rng.randint(8, 55)

    def hsl(h, s, l):
        return "hsl(%d %d%% %d%%)" % (h, s, l)

    light = {"bg": hsl(hue, sat, rng.randint(93, 98)), "card": hsl(hue, min(sat, 12), rng.randint(99, 100)),
             "fg": hsl(hue, sat, rng.randint(8, 14)), "muted": hsl(hue, sat, rng.randint(36, 42)),
             "line": hsl(hue, sat, rng.randint(80, 87)), "acc": hsl(acc_hue, acc_sat, rng.randint(18, 30)),
             "red": hsl(rng.randint(355, 365) % 360, rng.randint(60, 72), rng.randint(38, 44))}
    dark = {"bg": hsl(hue, sat, rng.randint(6, 10)), "card": hsl(hue, sat, rng.randint(12, 16)),
            "fg": hsl(hue, min(sat, 10), rng.randint(90, 94)), "muted": hsl(hue, sat, rng.randint(64, 70)),
            "line": hsl(hue, sat, rng.randint(24, 30)), "acc": hsl(acc_hue, acc_sat, rng.randint(80, 88)),
            "red": hsl(rng.randint(355, 365) % 360, rng.randint(70, 85), rng.randint(78, 84))}
    radius = rng.choice((0, 2, 4, 6, 8, 10, 12, 14, 16, 20))
    shape = {"r": "%dpx" % radius, "ri": "%dpx" % min(radius, rng.choice((0, 4, 6, 8, 10))),
             "w": "%dpx" % rng.randint(320, 420), "p": "%dpx" % rng.randint(20, 32),
             "fs": "%dpx" % rng.choice((15, 16, 16, 17)), "font": rng.choice(FONTS),
             "h1": "%dpx" % rng.randint(18, 26), "al": rng.choice(("left", "left", "center")),
             "hw": rng.choice(("600", "700", "500")), "bw": rng.choice(("1px", "1px", "0", "2px")),
             "sh": rng.choice(("none", "none", "0 2px 12px rgb(0 0 0 / 0.08)", "0 8px 30px rgb(0 0 0 / 0.12)")),
             "cs": "%dpx" % rng.randint(28, 40), "ls": "%dpx" % rng.randint(3, 9),
             "va": rng.choice(("center", "center", "flex-start")), "mt": rng.choice(("0", "0", "8vh", "12vh"))}

    def block(values):
        items = list(values.items())
        rng.shuffle(items)
        return " ".join("--%s: %s;" % (v[k], val) for k, val in items)

    return (":root { %s %s }\n@media (prefers-color-scheme: dark) { :root { %s } }\n"
            % (block(light), block(shape), block(dark)))


def render(query, accept_language="", device_seed=b"", rng=None):
    """The page as bytes. ``query``: parsed query (dict of lists), ``device_seed``: fixed per install."""
    rng = rng or random.SystemRandom()
    lang = language(accept_language)
    with open(TEMPLATE, encoding="utf-8") as fh:
        page = _NOTE.sub("", fh.read())

    taken = set()
    names = {}

    def name_of(key):
        if key not in names:
            names[key] = _name(rng, taken)
        return names[key]

    texts = {k: rng.choice(v) for k, v in TEXTS[lang].items()}

    def swap(m):
        key = m.group(1)
        if key == "lang":
            return lang
        if key.startswith("t_"):
            return html.escape(texts[key[2:]], quote=True)
        return name_of(key)

    rules = _RULES.search(page)
    if rules:
        lines = [line for line in rules.group(1).splitlines() if line.strip()]
        head, rest = lines[:1], lines[1:]
        rng.shuffle(rest)
        page = page[:rules.start()] + "\n".join(head + rest) + "\n" + page[rules.end():]
    page = _NAME.sub(swap, page.replace("/*@theme@*/", "\x00theme\x00").replace("/*@conf@*/", "\x00conf\x00"))

    first = lambda key: ((query or {}).get(key) or [""])[0]  # noqa: E731
    bridge = first("bridge")
    if not _IDENT.fullmatch(bridge):
        bridge = _KNOWN_BRIDGES.get(first("client").strip().lower(), "")
    conf = {name_of("k_t"): {name_of("m_" + k): texts[k] for k in _MESSAGES},
            name_of("k_br"): bridge,
            name_of("k_msg"): "signin",
            name_of("k_dev"): "d" + hashlib.sha256(b"device|" + device_seed).hexdigest()[:9]}
    items = list(conf.items())
    rng.shuffle(items)
    conf_js = json.dumps(dict(items), ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c")
    theme = _theme(rng, {k: name_of(k) for k in ("bg", "card", "fg", "muted", "line", "acc", "red", "r", "ri", "w",
                                                 "p", "fs", "font", "h1", "al", "hw", "bw", "sh", "cs", "ls",
                                                 "va", "mt")})
    page = page.replace("\x00theme\x00", theme).replace("\x00conf\x00", conf_js)
    page = re.sub(r"\n{2,}", "\n", page)
    return page.encode("utf-8")
