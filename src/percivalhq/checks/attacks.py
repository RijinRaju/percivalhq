"""Live OWASP checks against the running app. Non-destructive: GET, HEAD and OPTIONS only.

- injection: SQL injection (error and boolean based), NoSQL operator injection, reflected XSS, SSRF and open
  redirects, by putting marker payloads into the query parameters and path segments a route reads.
  Payloads that widen a query (`OR 1=1`, `$ne`) are never sent to routes whose name says they change data.
- headers: missing security headers and version banners.
- cors: origins that any website can use to read responses, with or without the user's cookies.
- cookies: session cookies without HttpOnly / SameSite / Secure, and guessable session values.
- jwt: tokens signed with a guessable secret, `alg: none` tokens, and servers that skip signature checks.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Callable
from urllib.parse import quote

import httpx

from percivalhq.findings import Finding, mask

if TYPE_CHECKING:
    from percivalhq.checks.probes import Prober

SQL_ERROR_RE = re.compile(
    r"You have an error in your SQL syntax|mysql_fetch|ER_PARSE_ERROR|ER_BAD_FIELD_ERROR|SQLITE_ERROR|"
    r"sqlite3\.OperationalError|SqliteError|near \"[^\"]{0,40}\": syntax error|unrecognized token:|"
    r"unterminated quoted string|syntax error at or near|PG::SyntaxError|SQLSTATE\[|psycopg2?\.errors\.|"
    r"ORA-\d{5}|Unclosed quotation mark|quoted string not properly terminated|SequelizeDatabaseError|"
    r"QueryFailedError|PrismaClientKnownRequestError|Invalid `prisma\.\w+\.queryRaw",
    re.I,
)
NOSQL_ERROR_RE = re.compile(r"unknown (?:top level )?operator: \$\w+|MongoServerError|BSONTypeError|"
                            r"CastError: Cast to \w+ failed|Can't canonicalize query", re.I)
MUTATING_ROUTE_RE = re.compile(
    r"delete|remove|destroy|drop|reset|clear|purge|update|edit|create|insert|add|logout|signout|unsubscribe|"
    r"cancel|approve|send|pay|charge|transfer|refund|invite|ban|disable|enable|toggle|publish|archive|restore",
    re.I,
)
URL_PARAM_RE = re.compile(r"url|uri|link|src|source|href|callback|webhook|endpoint|image|img|avatar|icon|feed|"
                          r"proxy|fetch|target|dest|site|domain|host|remote|file", re.I)
REDIRECT_PARAM_RE = re.compile(r"redirect|next|return|continue|callback|goto|dest|url|to$|back", re.I)
SESSION_COOKIE_RE = re.compile(r"sess|sid|token|auth|jwt|login|remember|user|account|identity|access|refresh", re.I)
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{5,}\.eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*")
DEFAULT_PARAMS = ["q", "search", "id", "url"]  # tried only when nothing better is known, and only if they matter
MAX_ROUTES = 60
XSS_MARK = "<prcv-x7>"
EVIL_ORIGIN = "https://evil.percival.invalid"  # .invalid never resolves, so no request can reach a real host
REDIRECT_TARGET = "https://prcv-redirect.percival.invalid/x"

# Secrets people (and AI assistants) copy from tutorials. A JWT signed with one of these can be forged by anyone.
WEAK_SECRETS = [
    "", "secret", "secretkey", "secret_key", "secret-key", "Secret", "SECRET", "secret123", "mysecret", "my-secret",
    "my_secret", "mysecretkey", "supersecret", "super-secret", "super_secret", "topsecret", "s3cr3t", "shhhhh",
    "shhhh", "keyboard cat", "your-256-bit-secret", "your-secret", "your-secret-key", "your_secret_key",
    "your_jwt_secret", "your-jwt-secret", "jwt_secret", "jwt-secret", "jwtsecret", "JWT_SECRET", "jwt", "token",
    "changeme", "change-me", "change_me", "CHANGE_ME", "change_this", "changethis", "replace-me", "replace_me",
    "password", "passw0rd", "123456", "12345678", "123456789", "qwerty", "admin", "test", "testing", "dev",
    "development", "default", "key", "private", "hello", "abc123", "access_secret", "refresh_secret", "app_secret",
    "nextauth_secret", "secret-jwt", "mern", "node", "express", "django-insecure", "flask", "fastapi",
]


def is_html(resp: httpx.Response) -> bool:
    ctype = resp.headers.get("content-type", "")
    return "html" in ctype or (not ctype and resp.text.lstrip()[:1] == "<")


def similar(a: str, b: str) -> float:
    from percivalhq.checks.probes import _similar

    return 1.0 if a == b else _similar(a, b)


def looks_like_data(resp: httpx.Response) -> bool:
    if resp.status_code != 200:
        return False
    body = resp.text.strip()
    return body not in ("", "[]", "{}", "null", '{"results":[]}', '{"data":[]}') and len(body) > 2


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def decode_jwt(token: str) -> tuple[dict, dict] | None:
    try:
        head, body, _sig = token.split(".")
        return json.loads(_unb64(head)), json.loads(_unb64(body))
    except (ValueError, json.JSONDecodeError):
        return None


def crack_jwt(token: str) -> str | None:
    """Try the common-secret list against an HS256/384/512 token. Offline and instant."""
    decoded = decode_jwt(token)
    if not decoded:
        return None
    alg = str(decoded[0].get("alg", ""))
    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}.get(alg)
    if digest is None:
        return None
    head, body, sig = token.split(".")
    try:
        wanted = _unb64(sig)
    except ValueError:
        return None
    for candidate in WEAK_SECRETS:
        if hmac.compare_digest(hmac.new(candidate.encode(), f"{head}.{body}".encode(), digest).digest(), wanted):
            return candidate
    return None


def forge_none(token: str) -> str:
    _head, body, _sig = token.split(".")
    return f"{_b64(json.dumps({'alg': 'none', 'typ': 'JWT'}).encode())}.{body}."


def tamper_signature(token: str) -> str:
    head, body, sig = token.split(".")
    flipped = (sig[:-4] + ("AAAA" if not sig.endswith("AAAA") else "BBBB")) if len(sig) > 4 else "AAAA"
    return f"{head}.{body}.{flipped}"


class _Listener:
    """Tiny HTTP server that records which SSRF tokens the app fetched."""

    def __init__(self, bind: str) -> None:
        hits = self.hits = set()

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):  # noqa: N802
                token = self.path.rstrip("/").rsplit("/", 1)[-1]
                hits.add(token)
                body = f"prcv-ssrf-ok-{token}".encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_POST = do_HEAD = do_GET

        self.server = ThreadingHTTPServer((bind, 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class WebAttacks:
    def __init__(self, prober: "Prober", routes: list[str], params: dict[str, list[str]]) -> None:
        self.p = prober
        self.routes = routes[:MAX_ROUTES]
        self.params = {self._shape(k): v for k, v in params.items()}
        for route in params:  # a front-end call can name an API route that discovery did not see
            if route not in self.routes and len(self.routes) < MAX_ROUTES:
                self.routes.append(route)
        self.ssrf_pending: dict[str, tuple] = {}  # token -> (path with payload, location, where, route, echoed)
        self.cors_hits: dict[str, list[str]] = {}
        self.listen: _Listener | None = None
        self._lock = threading.Lock()

    @staticmethod
    def _shape(route: str) -> str:
        return re.sub(r"\{[^}]*\}", "{}", route.rstrip("/") or "/")

    @contextlib.contextmanager
    def listener(self):
        if self.p.callback_host:
            try:
                self.listen = _Listener("127.0.0.1" if self.p.callback_host in ("127.0.0.1", "localhost") else "0.0.0.0")
            except OSError:
                self.listen = None
        try:
            yield
        finally:
            if self.listen:
                self.listen.close()

    def _add(self, finding: Finding) -> None:
        self.p._add(finding)

    # --- task lists --------------------------------------------------------
    def tasks(self) -> list:
        tasks: list = []
        for route in self.routes:
            concrete = re.sub(r"\{\w*\}", "1", route)
            names = self.params.get(self._shape(route))
            for name in names or []:
                tasks.append((self._inject_query, concrete, name, route))
            if not names:
                tasks.append((self._try_defaults, concrete, route))
            for i, seg in enumerate(route.split("/")):
                if seg.startswith("{"):
                    tasks.append((self._inject_segment, route, i))
        cors_targets = ["/"] + [re.sub(r"\{\w*\}", "1", r) for r in self.routes if r.startswith("/api")][:14]
        tasks += [(self._cors_one, path) for path in cors_targets]
        tasks.append((self._cors_preflight, cors_targets[1] if len(cors_targets) > 1 else "/"))
        return tasks

    def late_tasks(self) -> list:
        return [(self._ssrf_collect,), (self._headers,), (self._cors_report,), (self._cookies,), (self._jwt,)]

    # --- injection -----------------------------------------------------------
    def _try_defaults(self, path: str, route: str) -> None:
        plain = self.p.get(path)
        if plain is None or plain.status_code >= 500:
            return
        for name in DEFAULT_PARAMS:
            a = self.p.request("GET", f"{path}?{name}=prcv7", track_errors=False)
            b = self.p.request("GET", f"{path}?{name}=prcv8q", track_errors=False)
            if a is None or b is None:
                continue
            reflected = "prcv7" in a.text
            matters = a.status_code != plain.status_code or similar(a.text, plain.text) < 0.98 or a.text != b.text.replace("prcv8q", "prcv7")
            if reflected or matters:
                self._inject_query(path, name, route)

    def _inject_query(self, path: str, name: str, route: str) -> None:
        sep = "&" if "?" in path else "?"
        location = f"{self.p.base}{path}{sep}{name}="

        def make(value: str) -> str:
            return f"{path}{sep}{name}={quote(value, safe='')}"

        self._inject(make, location, f"query parameter `{name}`", route, name)
        if not MUTATING_ROUTE_RE.search(route):
            self._nosql(path, sep, name, location)

    def _inject_segment(self, route: str, index: int) -> None:
        parts = route.split("/")
        label = parts[index].strip("{}")

        def make(value: str) -> str:
            filled = [quote(value, safe="") if i == index else ("1" if s.startswith("{") else s)
                      for i, s in enumerate(parts)]
            return "/".join(filled)

        location = f"{self.p.base}" + "/".join("{" + label + "}" if i == index else s for i, s in enumerate(parts))
        self._inject(make, location, f"path segment `{{{label}}}`", route, label, numeric=True)

    def _get(self, path: str) -> httpx.Response | None:
        return self.p.request("GET", path, track_errors=False)

    def _inject(self, make: Callable[[str], str], location: str, where: str, route: str, name: str,
                numeric: bool = False) -> None:
        base_value = "999999" if numeric else "prcv7"
        baseline = self.p.get(make(base_value))
        if baseline is None:
            return
        # reflected XSS
        resp = self._get(make(base_value + '"\'>' + XSS_MARK))
        if resp is not None and XSS_MARK in resp.text and is_html(resp):
            self._add(Finding(
                check="injection", rule="injection.xss-reflected", severity="high",
                title=f"Reflected XSS: {route} puts the {where} into the page without escaping",
                location=location,
                evidence=f"sent {XSS_MARK!r}, got it back unescaped in a {resp.headers.get('content-type', 'html')} page",
                proof=self._curl(make(base_value + '"\'><script>alert(document.cookie)</script>')),
                fix="Escape user input before it goes into HTML: render it as text (React/Vue/Svelte do this unless "
                    "you use dangerouslySetInnerHTML / v-html / {@html}), use the template engine's auto-escaping "
                    "instead of building HTML strings, and add a Content-Security-Policy header.",
            ))
        if URL_PARAM_RE.search(name):
            self._ssrf(make, location, where, route)
        if REDIRECT_PARAM_RE.search(name):
            self._open_redirect(make, location, where, route)
        # SQL errors
        resp = self._get(make(base_value + "'\""))
        if resp is not None and SQL_ERROR_RE.search(resp.text) and not SQL_ERROR_RE.search(baseline.text):
            self._add(Finding(
                check="injection", rule="injection.sql-error", severity="critical",
                title=f"SQL injection: a quote in the {where} of {route} breaks the database query",
                location=location,
                evidence=SQL_ERROR_RE.search(resp.text).group(0)[:160],
                proof=self._curl(make(base_value + "'\"")),
                fix=self.SQL_FIX,
            ))
            return
        if MUTATING_ROUTE_RE.search(route):
            return
        # boolean based: a true condition must return more than the baseline, a false one the same as the baseline
        pairs = [(" OR 1=1", " OR 2=2", " AND 1=2")] if numeric else []
        pairs += [("' OR '1'='1", "' OR '2'='2", "' AND '1'='2"), ("' OR 1=1-- ", "' OR 2=2-- ", "' AND 1=2-- ")]
        for true1, true2, false in pairs:
            t1, t2, f = self._get(make(base_value + true1)), self._get(make(base_value + true2)), self._get(make(base_value + false))
            if None in (t1, t2, f):
                continue
            if (looks_like_data(t1) and t1.status_code == t2.status_code and similar(t1.text, t2.text) > 0.95
                    and f.status_code == baseline.status_code and similar(f.text, baseline.text) > 0.9
                    and (t1.status_code != f.status_code or similar(t1.text, f.text) < 0.85)
                    and len(t1.text) > len(f.text)):
                self._add(Finding(
                    check="injection", rule="injection.sql-boolean", severity="critical",
                    title=f"SQL injection: the {where} of {route} changes the query's logic",
                    location=location,
                    evidence=f"`{base_value}{true1}` returned {len(t1.text)} bytes, `{base_value}{false}` returned "
                             f"{len(f.text)} bytes (same as a value that matches nothing)",
                    proof=self._curl(make(base_value + true1)),
                    fix=self.SQL_FIX,
                ))
                return

    SQL_FIX = ("Never build SQL with string concatenation or template literals. Use parameters: "
               "`db.query('SELECT * FROM notes WHERE id = $1', [id])`, `cursor.execute('... WHERE id = ?', (id,))`, "
               "Prisma's tagged `$queryRaw` instead of `$queryRawUnsafe`, or the ORM's query builder. "
               "Also stop returning database errors to the client.")

    def _nosql(self, path: str, sep: str, name: str, location: str) -> None:
        baseline = self._get(f"{path}{sep}{name}=prcv7")
        ne = self._get(f"{path}{sep}{name}[$ne]=prcv7")
        if baseline is None or ne is None:
            return
        if (looks_like_data(ne) and similar(ne.text, baseline.text) < 0.85 and len(ne.text) > len(baseline.text)):
            gt = self._get(f"{path}{sep}{name}[$gt]=")
            # control: a bracket key that is not an operator. If it also widens the result, the handler simply
            # ignores a value it cannot read (a missing filter), which is not operator injection.
            control = self._get(f"{path}{sep}{name}[prcvzz]=prcv7")
            if (gt is not None and looks_like_data(gt) and similar(gt.text, ne.text) > 0.9 and control is not None
                    and similar(control.text, ne.text) < 0.85):
                self._add(Finding(
                    check="injection", rule="injection.nosql-operator", severity="critical",
                    title=f"NoSQL injection: `{name}[$ne]` turns the filter on {path.split('?')[0]} into 'match everything'",
                    location=location,
                    evidence=f"`{name}=prcv7` returned {len(baseline.text)} bytes, `{name}[$ne]=prcv7` returned "
                             f"{len(ne.text)} bytes",
                    proof=self._curl(f"{path}{sep}{name}[$ne]=prcv7"),
                    fix=self.NOSQL_FIX,
                ))
                return
        if NOSQL_ERROR_RE.search(ne.text) and not NOSQL_ERROR_RE.search(baseline.text):
            self._add(Finding(
                check="injection", rule="injection.nosql-error", severity="high",
                title=f"NoSQL injection: `{name}[$ne]` reaches the database as an operator",
                location=location,
                evidence=NOSQL_ERROR_RE.search(ne.text).group(0)[:160],
                proof=self._curl(f"{path}{sep}{name}[$ne]=prcv7"),
                fix=self.NOSQL_FIX,
            ))

    NOSQL_FIX = ("Cast request values to the type you expect before querying (`String(req.query.email)`), or "
                 "validate them with zod / pydantic. Add `express-mongo-sanitize` (or set "
                 "`mongoose.set('sanitizeFilter', true)`) so `$`-operators from users are stripped.")

    def _ssrf(self, make, location: str, where: str, route: str) -> None:
        if not self.listen:
            return
        token = secrets.token_hex(6)
        payload = f"http://{self.p.callback_host}:{self.listen.port}/prcv-ssrf/{token}"
        resp = self._get(make(payload))
        with self._lock:
            self.ssrf_pending[token] = (make(payload), location, where, route,
                                        resp is not None and f"prcv-ssrf-ok-{token}" in resp.text)

    def _ssrf_collect(self) -> None:
        if not self.ssrf_pending:
            return
        deadline = time.monotonic() + 2  # apps often fetch in the background
        while time.monotonic() < deadline and not all(t in self.listen.hits for t in self.ssrf_pending):
            time.sleep(0.1)
        for token, (path, location, where, route, echoed) in self.ssrf_pending.items():
            if token not in self.listen.hits and not echoed:
                continue
            self._add(Finding(
                check="injection", rule="injection.ssrf", severity="critical" if echoed else "high",
                title=f"SSRF: {route} fetches any URL given in the {where}"
                      + (" and returns the response" if echoed else ""),
                location=location,
                evidence="the app requested Percival's listener" + (" and echoed its reply" if echoed else ""),
                proof=self._curl(path.replace(path.split("=", 1)[-1], quote("http://169.254.169.254/latest/meta-data/", safe=""))
                                 if "=" in path else path),
                fix="Do not fetch URLs taken from the request. If you must, allow only an explicit list of hosts "
                    "(`new URL(url).hostname` in ALLOWED_HOSTS), require https, and block private and link-local "
                    "addresses (127.0.0.0/8, 10/8, 172.16/12, 192.168/16, 169.254/16) after DNS resolution.",
            ))

    def _open_redirect(self, make, location: str, where: str, route: str) -> None:
        resp = self._get(make(REDIRECT_TARGET))
        if resp is None or not 300 <= resp.status_code < 400:
            return
        target = resp.headers.get("location", "")
        if target.startswith(REDIRECT_TARGET) or target.startswith(REDIRECT_TARGET.replace("https:", "")):
            self._add(Finding(
                check="injection", rule="injection.open-redirect", severity="medium",
                title=f"Open redirect: {route} sends visitors to any site given in the {where}",
                location=location,
                evidence=f"HTTP {resp.status_code} Location: {target[:120]}",
                proof=self._curl(make(REDIRECT_TARGET)),
                fix="Redirect only to relative paths on your own site (check the value starts with a single `/` "
                    "and not `//`), or to an allowlist of hosts. Phishing links abuse open redirects.",
            ))

    # --- headers ---------------------------------------------------------------
    def _headers(self) -> None:
        resp = self.p.responses.get(f"{self.p.base}/") or next(iter(self.p.responses.values()), None)
        if resp is None:
            return
        h = resp.headers
        https = self.p.base.startswith("https")
        missing = []
        csp = h.get("content-security-policy", "")
        if is_html(resp):
            if not csp:
                missing.append("Content-Security-Policy")
            if not h.get("x-frame-options") and "frame-ancestors" not in csp:
                missing.append("X-Frame-Options (or CSP frame-ancestors)")
            if not h.get("referrer-policy"):
                missing.append("Referrer-Policy")
        if h.get("x-content-type-options", "").lower() != "nosniff":
            missing.append("X-Content-Type-Options: nosniff")
        if https and not h.get("strict-transport-security"):
            missing.append("Strict-Transport-Security")
        url = f"{self.p.base}/"
        if missing:
            serious = any(m.startswith(("Content-Security", "X-Frame", "Strict")) for m in missing)
            self._add(Finding(
                check="headers", rule="headers.missing", severity="medium" if serious else "low",
                title=f"Missing security headers: {', '.join(m.split(' ')[0].rstrip(':') for m in missing)}",
                location=url,
                evidence="not set: " + "; ".join(missing),
                proof=f"curl -sI {url}",
                fix="Set them for every response. Next.js: `headers()` in next.config.js; Express: `app.use(helmet())`; "
                    "FastAPI/Starlette: a middleware that adds them; Flask: flask-talisman. A starting CSP: "
                    "`default-src 'self'; frame-ancestors 'none'`, plus `X-Content-Type-Options: nosniff` and "
                    "`Referrer-Policy: strict-origin-when-cross-origin`.",
            ))
        banner = [f"{k}: {h[k]}" for k in ("x-powered-by", "server", "x-aspnet-version") if k in h
                  and (k != "server" or re.search(r"\d", h[k]))]
        if banner:
            self._add(Finding(
                check="headers", rule="headers.version-disclosure", severity="low",
                title="Server announces its framework and version",
                location=url, evidence="; ".join(banner), proof=f"curl -sI {url}",
                fix="Hide the banner: Express `app.disable('x-powered-by')` (helmet does this), Next.js "
                    "`poweredByHeader: false`, and turn off server tokens in nginx/uvicorn (`--no-server-header`).",
            ))

    # --- CORS ------------------------------------------------------------------
    def _cors_one(self, path: str) -> None:
        for origin in (EVIL_ORIGIN, "null"):
            resp = self.p.request("GET", path, {"Origin": origin})
            if resp is None:
                return
            self._cors_classify(path, origin, resp)

    def _cors_preflight(self, path: str) -> None:
        resp = self.p.request("OPTIONS", path, {"Origin": EVIL_ORIGIN, "Access-Control-Request-Method": "DELETE",
                                                "Access-Control-Request-Headers": "authorization,content-type"})
        if resp is not None:
            self._cors_classify(path, EVIL_ORIGIN, resp)

    def _cors_classify(self, path: str, origin: str, resp: httpx.Response) -> None:
        acao = resp.headers.get("access-control-allow-origin", "")
        creds = resp.headers.get("access-control-allow-credentials", "").lower() == "true"
        rule = None
        if acao == origin and creds:
            rule = "cors.null-origin" if origin == "null" else "cors.reflect-credentials"
        elif acao == origin and origin != "null":
            rule = "cors.reflect-origin"
        elif acao == "*" and looks_like_data(resp) and "json" in resp.headers.get("content-type", "") \
                and path.startswith("/api"):
            rule = "cors.wildcard"
        if rule:
            with self._lock:
                bucket = self.cors_hits.setdefault(rule, [])
                if path not in bucket:
                    bucket.append(path)

    CORS_TEXT = {
        "cors.reflect-credentials": ("high", "Any website can read logged-in users' data (CORS reflects the origin with credentials)",
                                     "Access-Control-Allow-Origin echoes {o} and Access-Control-Allow-Credentials is true"),
        "cors.null-origin": ("high", "CORS trusts the `null` origin with credentials",
                             "Access-Control-Allow-Origin: null with credentials; sandboxed iframes send Origin: null"),
        "cors.reflect-origin": ("medium", "CORS allows every origin by echoing it back",
                                "Access-Control-Allow-Origin echoes {o}"),
        "cors.wildcard": ("low", "API data is readable by any website (Access-Control-Allow-Origin: *)",
                          "Access-Control-Allow-Origin: * on JSON data routes"),
    }

    def _cors_report(self) -> None:
        for rule, paths in self.cors_hits.items():
            severity, title, evidence = self.CORS_TEXT[rule]
            origin = "null" if rule == "cors.null-origin" else EVIL_ORIGIN
            self._add(Finding(
                check="cors", rule=rule, severity=severity, title=title,
                location=f"{self.p.base}{paths[0]}",
                evidence=evidence.format(o=EVIL_ORIGIN) + f" on {', '.join(sorted(paths)[:6])}"
                         + (f" and {len(paths) - 6} more" if len(paths) > 6 else ""),
                proof=f"curl -i -H 'Origin: {origin}' {self.p.base}{paths[0]}",
                fix="List the exact origins allowed (`cors({ origin: ['https://yourapp.com'], credentials: true })`, "
                    "FastAPI `allow_origins=[...]`). Never echo the request's Origin header, never allow `null`, and "
                    "never combine `*` or a reflected origin with credentials.",
            ))

    # --- cookies ---------------------------------------------------------------
    def _cookies(self) -> None:
        https = self.p.base.startswith("https")
        for name, (raw, url) in self.p.cookies_seen.items():
            if not SESSION_COOKIE_RE.search(name):
                continue
            attrs = [a.strip().lower() for a in raw.split(";")[1:]]
            value = raw.split(";", 1)[0].split("=", 1)[-1].strip()
            if not value or any(a.startswith("max-age=0") or a.startswith("expires=thu, 01 jan 1970") for a in attrs):
                continue  # a cookie being cleared
            problems = []
            if "httponly" not in attrs:
                problems.append("no HttpOnly (any XSS can steal it)")
            samesite = next((a.split("=", 1)[1] for a in attrs if a.startswith("samesite=")), "")
            if not samesite:
                problems.append("no SameSite (older browsers send it on cross-site requests: CSRF)")
            elif samesite == "none":
                problems.append("SameSite=None (sent on cross-site requests: CSRF)")
            if https and "secure" not in attrs:
                problems.append("no Secure flag")
            if problems:
                self._add(Finding(
                    check="cookies", rule="cookies.weak-flags", severity="medium",
                    title=f"Session cookie `{name}` is missing protections",
                    location=f"{self.p.base} (Set-Cookie: {name})",
                    evidence="; ".join(problems), proof=f"curl -sI {url}",
                    fix="Set the cookie with `HttpOnly; Secure; SameSite=Lax` (Strict for admin apps). express-session: "
                        "`cookie: { httpOnly: true, secure: true, sameSite: 'lax' }`; Flask: SESSION_COOKIE_HTTPONLY/"
                        "SECURE/SAMESITE; Next.js cookies().set(name, value, { httpOnly: true, secure: true, sameSite: 'lax' }).",
                ))
            self._guessable(name, value, f"{self.p.base} (Set-Cookie: {name})")
        for user in self.p.config.users:
            for pair in user.headers.get("Cookie", "").split(";"):
                if "=" in pair:
                    name, value = (x.strip() for x in pair.split("=", 1))
                    if SESSION_COOKIE_RE.search(name):
                        self._guessable(name, value, f"percival.toml user {user.name} (cookie {name})", user.name)

    def _guessable(self, name: str, value: str, location: str, username: str = "") -> None:
        if JWT_RE.fullmatch(value) or len(value) >= 22 and len(set(value)) > 10:
            return
        reason = ("is the user's name" if username and value.lower() == username.lower() else
                  "is a number" if value.isdigit() else
                  f"is only {len(value)} characters" if len(value) < 16 else
                  "uses very few distinct characters" if len(set(value)) <= 10 else "")
        if not reason:
            return
        self._add(Finding(
            check="cookies", rule="cookies.guessable-session", severity="high",
            title=f"Session value in `{name}` can be guessed",
            location=location, evidence=f"value {mask(value)} {reason}",
            proof="Change the cookie value to another user's name or number and reload: you are logged in as them.",
            fix="Use the framework's session store or a signed token: random 128-bit+ ids "
                "(`crypto.randomBytes(32).toString('hex')`, `secrets.token_urlsafe(32)`), stored server-side, never "
                "user names, emails or sequential numbers.",
        ))

    # --- JWT -------------------------------------------------------------------
    def _jwt(self) -> None:
        tokens: dict[str, tuple[str, object | None]] = {}  # token -> (where seen, test user)
        for user in self.p.config.users:
            for header in user.headers.values():
                for token in JWT_RE.findall(header):
                    tokens.setdefault(token, (f"percival.toml user {user.name}", user))
        for name, (raw, url) in self.p.cookies_seen.items():
            for token in JWT_RE.findall(raw.split(";", 1)[0]):
                tokens.setdefault(token, (f"{self.p.base} (Set-Cookie: {name})", None))
        reported: set[str] = set()  # one finding per problem, not one per test user
        for token, (where, user) in tokens.items():
            decoded = decode_jwt(token)
            if not decoded:
                continue
            header, payload = decoded
            alg = str(header.get("alg", ""))
            if alg.lower() == "none":
                self._add(Finding(
                    check="jwt", rule="jwt.alg-none-issued", severity="critical",
                    title="The app issues unsigned JWTs (alg: none)", location=where,
                    evidence=f"JWT header {json.dumps(header)}", proof="Anyone can edit the payload; there is no signature.",
                    fix=self.JWT_FIX,
                ))
            secret = crack_jwt(token)
            if secret is not None and "jwt.weak-secret" not in reported:
                reported.add("jwt.weak-secret")
                self._add(Finding(
                    check="jwt", rule="jwt.weak-secret", severity="critical",
                    title="JWTs are signed with a guessable secret, so anyone can forge a login",
                    location=where,
                    evidence=f"{alg} token verifies with the secret {secret!r}" if secret else f"{alg} token verifies with an empty secret",
                    proof="Re-sign the token with that secret and any user id (jwt.io works) to log in as anyone.",
                    fix="Generate a long random secret (`openssl rand -base64 48`), load it from a server-only env var, "
                        "and rotate it, which logs everyone out. Never fall back to a default like 'secret'.",
                ))
            if "exp" not in payload and "jwt.no-expiry" not in reported:
                reported.add("jwt.no-expiry")
                self._add(Finding(
                    check="jwt", rule="jwt.no-expiry", severity="low",
                    title="JWT never expires", location=where, evidence="payload has no `exp` claim",
                    proof="A stolen token works forever.",
                    fix="Set a short expiry (`jwt.sign(payload, secret, { expiresIn: '1h' })`) and use refresh tokens.",
                ))
            if user is not None and alg.lower() != "none":
                self._jwt_live(token, user, reported)

    JWT_FIX = ("Verify every token with a fixed algorithm list: `jwt.verify(token, secret, { algorithms: ['HS256'] })` "
               "(jsonwebtoken), `jwt.decode(token, key, algorithms=['HS256'])` (PyJWT), `jwtVerify` (jose). "
               "Never use `jwt.decode()` alone for auth, and never accept `none`.")

    def _jwt_live(self, token: str, user, reported: set[str]) -> None:
        for path in user.owns[:3]:
            own = self.p.get(path, user.headers)
            if own is None or not looks_like_data(own):
                continue
            for forged, rule, title in (
                (forge_none(token), "jwt.alg-none-accepted", "Server accepts unsigned JWTs (alg: none)"),
                (tamper_signature(token), "jwt.signature-not-verified", "Server accepts JWTs with a broken signature"),
            ):
                if rule in reported:
                    continue
                headers = {k: v.replace(token, forged) for k, v in user.headers.items()}
                resp = self.p.get(path, headers)
                anon = self.p.get(path)
                if (resp is not None and looks_like_data(resp) and similar(resp.text, own.text) > 0.9
                        and not (anon is not None and looks_like_data(anon) and similar(anon.text, own.text) > 0.9)):
                    reported.add(rule)
                    self._add(Finding(
                        check="jwt", rule=rule, severity="critical",
                        title=f"{title}: anyone can log in as anyone",
                        location=f"{self.p.base}{path}",
                        evidence=f"forged token for {user.name} returned the same data as the real one",
                        proof=self._curl(path) + " -H 'Authorization: Bearer <forged token>'",
                        fix=self.JWT_FIX,
                    ))
            return

    def _curl(self, path: str) -> str:
        from percivalhq.checks.probes import curl

        return curl(path if path.startswith("http") else f"{self.p.base}{path}")
