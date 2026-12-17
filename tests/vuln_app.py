"""A deliberately broken API used by the tests. Standard library only, so it boots with no install.

Run standalone: python vuln_app.py <port>
"""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NOTES = {"1": {"id": 1, "owner": "alice", "body": "alice's private note about her bank login"},
         "2": {"id": 2, "owner": "bob", "body": "bob's private note about the launch plan"}}
SESSIONS = {"session=alice": "alice", "session=bob": "bob"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        user = SESSIONS.get(self.headers.get("Cookie", ""))
        path = self.path.split("?")[0]
        if path == "/":
            return self._json(200, {"ok": True})
        if path.startswith("/api/notes/"):
            note_id = path.rsplit("/", 1)[-1]
            if not user:  # checks login...
                return self._json(401, {"error": "login required"})
            note = NOTES.get(note_id)  # ...but never checks ownership: IDOR
            if note:
                return self._json(200, note)
            return self._json(404, {"error": "not found"})
        if path == "/api/users":  # no auth at all
            return self._json(200, [{"email": "alice@example.com"}, {"email": "bob@example.com"}])
        if path.startswith("/api/orders/"):
            order_id = path.rsplit("/", 1)[-1]
            if not order_id.isdigit():
                text = ('Traceback (most recent call last):\n  File "/app/orders.py", line 12, in get\n'
                        "ValueError: invalid literal for int()").encode()
                self.send_response(500)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(text)
                return
            return self._json(404, {"error": "not found"})
        if path == "/api/debug":  # echoes server env, leaking secrets
            return self._json(200, {"stripe": os.environ.get("STRIPE_SECRET_KEY", "")})
        self._json(404, {"error": "not found"})


def make_server(port=0):
    return ThreadingHTTPServer(("0.0.0.0", port), Handler)


if __name__ == "__main__":
    make_server(int(sys.argv[1]) if len(sys.argv) > 1 else int(os.environ.get("PORT", "8000"))).serve_forever()
