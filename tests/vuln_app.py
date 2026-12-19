"""A deliberately broken API used by the tests. Standard library only, so it boots with no install.

make_server(safe=True) serves the same routes with every hole fixed, to prove the probes stay quiet on good code.
Run standalone: python vuln_app.py <port>
"""

import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sqlite3
import sys
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

NOTES = {"1": {"id": 1, "owner": "alice", "body": "alice's private note about her bank login"},
         "2": {"id": 2, "owner": "bob", "body": "bob's private note about the launch plan"}}
SESSIONS = {"session=alice": "alice", "session=bob": "bob"}
MEMBERS = [{"name": "alice", "role": "admin", "email": "alice@example.com"},
           {"name": "bob", "role": "member", "email": "bob@example.com"}]
WEAK_JWT_SECRET = "secret"


def _db():
    db = sqlite3.connect(":memory:")
    db.executescript(
        "CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price INTEGER);"
        "INSERT INTO products (name, price) VALUES ('red mug', 12), ('blue mug', 14), ('poster', 20);"
    )
    return db


def _b64d(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def make_jwt(payload, secret=WEAK_JWT_SECRET):
    head = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    sig = hmac.new(secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{base64.urlsafe_b64encode(sig).rstrip(b'=').decode()}"


def make_handler(safe=False, jwt_secret=WEAK_JWT_SECRET):
    class Handler(BaseHTTPRequestHandler):
        server_version = "Percival-Test" if safe else "BaseHTTP/0.6"

        def log_message(self, *args):
            pass

        def _send(self, status, body, ctype, extra=None):
            data = body.encode() if isinstance(body, str) else body
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            origin = self.headers.get("Origin")
            if safe:
                self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
                if origin == "https://app.example.com":
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
            elif origin:  # reflects any origin, with cookies
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _json(self, status, payload, extra=None):
            self._send(status, json.dumps(payload), "application/json", extra)

        def _jwt_user(self):
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                return None
            try:
                head, body, sig = auth[7:].split(".")
                header, payload = json.loads(_b64d(head)), json.loads(_b64d(body))
            except ValueError:
                return None
            if safe:  # verifies the signature with a fixed algorithm
                good = hmac.new(jwt_secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
                if header.get("alg") != "HS256" or not hmac.compare_digest(good, _b64d(sig) if sig else b""):
                    return None
            return payload.get("sub")  # unsafe: decodes without checking the signature at all

        def do_OPTIONS(self):
            self._send(204, b"", "text/plain")

        def do_GET(self):
            user = SESSIONS.get(self.headers.get("Cookie", ""))
            parts = urlsplit(self.path)
            path, raw_query = parts.path, parts.query
            query = {k: v[0] for k, v in parse_qs(raw_query).items()}
            if path == "/":
                if safe:
                    cookie = f"sid={secrets.token_hex(24)}; Path=/; HttpOnly; SameSite=Lax"
                else:
                    cookie = "sid=12345; Path=/"
                return self._send(200, "<html><body><h1>Shop</h1></body></html>", "text/html", {"Set-Cookie": cookie})
            if path.startswith("/api/notes/"):
                note_id = path.rsplit("/", 1)[-1]
                if not user:  # checks login...
                    return self._json(401, {"error": "login required"})
                note = NOTES.get(note_id)  # ...but never checks ownership: IDOR (kept in safe mode for the IDOR test)
                if note:
                    return self._json(200, note)
                return self._json(404, {"error": "not found"})
            if path == "/api/users":  # no auth at all
                return self._json(200, [{"email": "alice@example.com"}, {"email": "bob@example.com"}])
            if path.startswith("/api/orders/"):
                order_id = path.rsplit("/", 1)[-1]
                if not order_id.isdigit():
                    text = ('Traceback (most recent call last):\n  File "/app/orders.py", line 12, in get\n'
                            "ValueError: invalid literal for int()")
                    return self._send(500, text, "text/plain")
                return self._json(404, {"error": "not found"})
            if path == "/api/debug":  # echoes server env, leaking secrets
                return self._json(200, {"stripe": os.environ.get("STRIPE_SECRET_KEY", "")})
            if path == "/api/products":  # search: SQL built with string formatting, errors shown
                q = query.get("q", "")
                db = _db()
                try:
                    if safe:
                        rows = db.execute("SELECT name, price FROM products WHERE name LIKE ?", (f"%{q}%",)).fetchall()
                    else:
                        rows = db.execute(f"SELECT name, price FROM products WHERE name LIKE '%{q}%'").fetchall()
                except sqlite3.Error as exc:
                    return self._json(500, {"error": f"sqlite3.OperationalError: {exc}"})
                return self._json(200, [{"name": n, "price": p} for n, p in rows])
            if path.startswith("/api/items/"):  # blind: errors are hidden, so only the boolean probe sees it
                item = path.rsplit("/", 1)[-1]
                from urllib.parse import unquote
                item = unquote(item)
                db = _db()
                try:
                    if safe:
                        rows = db.execute("SELECT name, price FROM products WHERE id = ?", (item,)).fetchall()
                    else:
                        rows = db.execute(f"SELECT name, price FROM products WHERE id = {item}").fetchall()
                except sqlite3.Error:
                    return self._json(400, {"error": "bad request"})
                if not rows:
                    return self._json(404, {"error": "not found"})
                return self._json(200, [{"name": n, "price": p} for n, p in rows])
            if path == "/search":  # reflected XSS
                q = query.get("q", "")
                shown = html.escape(q) if safe else q
                return self._send(200, f"<html><body>Results for {shown}</body></html>", "text/html")
            if path == "/api/members":  # Express-style qs parsing straight into a Mongo-like filter
                ops = {}
                for key, value in parse_qs(raw_query, keep_blank_values=True).items():
                    m = re.fullmatch(r"role\[(\$\w+)\]", key)
                    if m and not safe:
                        ops[m.group(1)] = value[0]
                    elif key == "role":
                        ops["$eq"] = value[0]
                found = [x for x in MEMBERS if ops and all(
                    (op == "$eq" and x["role"] == v) or (op == "$ne" and x["role"] != v) or (op == "$gt" and x["role"] > v)
                    for op, v in ops.items())]
                return self._json(200, found)
            if path == "/api/preview":  # SSRF: fetches any URL
                url = query.get("url", "")
                if safe and not url.startswith("https://images.example.com/"):
                    return self._json(400, {"error": "host not allowed"})
                try:
                    with urllib.request.urlopen(url, timeout=3) as resp:
                        return self._json(200, {"preview": resp.read(200).decode(errors="ignore")})
                except Exception as exc:  # noqa: BLE001
                    return self._json(502, {"error": "fetch failed"})
            if path == "/login":  # open redirect
                nxt = query.get("next", "/")
                if safe and (not nxt.startswith("/") or nxt.startswith("//")):
                    nxt = "/"
                return self._send(302, b"", "text/plain", {"Location": nxt})
            if path == "/api/me":
                sub = self._jwt_user()
                if not sub:
                    return self._json(401, {"error": "login required"})
                return self._json(200, {"user": sub, "email": f"{sub}@example.com", "plan": "pro"})
            self._json(404, {"error": "not found"})

    return Handler


def make_server(port=0, safe=False, jwt_secret=WEAK_JWT_SECRET):
    return ThreadingHTTPServer(("0.0.0.0", port), make_handler(safe, jwt_secret))


if __name__ == "__main__":
    make_server(int(sys.argv[1]) if len(sys.argv) > 1 else int(os.environ.get("PORT", "8000"))).serve_forever()
