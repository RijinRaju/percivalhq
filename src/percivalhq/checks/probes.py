"""Live probes against the running app. Non-destructive: only GET, HEAD and OPTIONS requests are sent.

- idor: request each test user's objects with another user's session, and with no session.
- exposure: discovered API routes that answer data to an anonymous request.
- errors: stack traces returned to the client.
- canary: canary env values (fake secrets planted in the sandbox) echoed back in any response.
- injection, headers, cors, cookies, jwt: see attacks.py.
"""

from __future__ import annotations

import re
import shlex
import threading
from concurrent.futures import ThreadPoolExecutor
from difflib import SequenceMatcher

import httpx

from percivalhq.findings import Finding, mask
from percivalhq.project import Config, TestUser

SENSITIVE_ROUTE_RE = re.compile(
    r"user|account|profile|admin|order|invoice|payment|billing|customer|member|team|org|note|message|"
    r"document|file|upload|secret|key|token|setting|subscription|email|contact|report|export",
    re.I,
)
STACK_TRACE_RE = re.compile(
    r"Traceback \(most recent call last\)|at [\w.<>$]+ \((?:/|file:|webpack|node:)[^)]+:\d+:\d+\)|"
    r"File \"[^\"]+\.py\", line \d+|PrismaClient\w*Error|SequelizeDatabaseError|"
    r"syntax error at or near|ER_PARSE_ERROR|SQLSTATE\[|psycopg2?\.errors\.",
)
PARALLEL_REQUESTS = 8  # gentle enough for a dev server, much faster than one at a time
ID_PLACEHOLDERS = ["1", "2", "00000000-0000-0000-0000-000000000001"]
ERROR_PROBE_VALUES = ["%27", "-1", "not-a-real-id-%22%3E"]


def curl(url: str, headers: dict[str, str] | None = None) -> str:
    parts = ["curl", "-i", url]
    for k, v in (headers or {}).items():
        value = v if k.lower() not in ("cookie", "authorization") else f"<{k.lower()} of the attacker>"
        parts += ["-H", f"{k}: {value}"]
    return " ".join(shlex.quote(p) for p in parts)


def _similar(a: str, b: str) -> float:
    if not a or not b:
        return 0.0
    return SequenceMatcher(None, a[:5000], b[:5000]).ratio()


def _looks_like_data(resp: httpx.Response) -> bool:
    if resp.status_code != 200:
        return False
    ctype = resp.headers.get("content-type", "")
    if "json" not in ctype:
        return False
    body = resp.text.strip()
    return body not in ("", "[]", "{}", "null") and len(body) > 2


class Prober:
    def __init__(self, base_url: str, config: Config, canaries: dict[str, str] | None = None,
                 client: httpx.Client | None = None, callback_host: str | None = None) -> None:
        self.base = base_url.rstrip("/")
        self.config = config
        self.canaries = canaries or {}
        self.client = client or httpx.Client(
            timeout=15, follow_redirects=False, limits=httpx.Limits(max_connections=PARALLEL_REQUESTS * 2)
        )
        self.findings: list[Finding] = []
        self._canary_hits: set[str] = set()
        self._lock = threading.Lock()
        self.callback_host = callback_host  # where the app can reach Percival's SSRF listener; None = skip
        self.cookies_seen: dict[str, tuple[str, str]] = {}  # cookie name -> (Set-Cookie header, url)
        self.responses: dict[str, httpx.Response] = {}  # first response per path, for header checks
        # Test users whose own objects did not load: the IDOR check could not run for them (expired token,
        # or the app runs with a fake JWT secret and rejects tokens signed with the real one).
        self.login_failures: list[tuple[str, str, str]] = []  # (user, path, status)

    def _add(self, finding: Finding) -> None:
        with self._lock:
            self.findings.append(finding)

    def get(self, path: str, headers: dict[str, str] | None = None) -> httpx.Response | None:
        return self.request("GET", path, headers)

    def request(self, method: str, path: str, headers: dict[str, str] | None = None,
                track_errors: bool = True) -> httpx.Response | None:
        if method not in ("GET", "HEAD", "OPTIONS"):
            raise ValueError("probes never send state-changing requests")
        url = path if path.startswith("http") else f"{self.base}{path}"
        try:
            resp = self.client.request(method, url, headers=headers or {})
        except (httpx.HTTPError, httpx.InvalidURL, ValueError):
            return None
        with self._lock:
            self._check_canaries(url, resp)
            if track_errors:
                self._check_stack_trace(url, resp)
            for raw in resp.headers.get_list("set-cookie"):
                name = raw.split("=", 1)[0].strip()
                self.cookies_seen.setdefault(name, (raw, url))
            if method == "GET":
                self.responses.setdefault(url.split("?")[0], resp)
        return resp

    # --- canary ---------------------------------------------------------
    def _check_canaries(self, url: str, resp: httpx.Response) -> None:
        if not self.canaries:
            return
        blob = resp.text + "\n" + "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
        for name, value in self.canaries.items():
            if value in blob and name not in self._canary_hits:
                self._canary_hits.add(name)
                self.findings.append(
                    Finding(
                        check="canary",
                        rule="canary.secret-in-response",
                        severity="critical",
                        title=f"Server leaks the {name} secret in an HTTP response",
                        location=url,
                        evidence=f"canary value for {name} ({mask(value)}) found in the response",
                        proof=curl(url),
                        fix=f"Find where {name} is read (process.env / os.environ) and make sure it is never "
                            "returned, logged into a response, or passed to a client component. Return only the "
                            "fields the client needs.",
                    )
                )

    # --- stack traces ---------------------------------------------------
    def _check_stack_trace(self, url: str, resp: httpx.Response) -> None:
        match = STACK_TRACE_RE.search(resp.text[:200000])
        if not match:
            return
        path = url.split("?")[0]
        if any(f.rule == "errors.stack-trace" and f.location.split("?")[0] == path for f in self.findings):
            return
        self.findings.append(
            Finding(
                check="errors",
                rule="errors.stack-trace",
                severity="medium",
                title="Stack trace or database error returned to the client",
                location=url,
                evidence=match.group(0)[:160],
                proof=curl(url),
                fix="Catch errors in this handler, log the detail on the server, and return a generic message with "
                    "a 4xx/5xx status. In production builds, turn off debug error pages.",
            )
        )

    # --- IDOR -----------------------------------------------------------
    def idor_tasks(self) -> list:
        return [(self._idor_one, owner, path) for owner in self.config.users if owner.owns for path in owner.owns]

    def _idor_one(self, owner: TestUser, path: str) -> None:
        own = self.get(path, owner.headers)
        if own is None or not _looks_like_data(own):
            with self._lock:
                self.login_failures.append(
                    (owner.name, path, "no answer" if own is None else f"HTTP {own.status_code}"))
            return
        anon = self.get(path)
        if anon is not None and _looks_like_data(anon) and _similar(anon.text, own.text) > 0.9:
            self._add(self._idor_finding(path, owner, None, anon))
            return
        for attacker in self.config.users:
            if attacker is owner:
                continue
            stolen = self.get(path, attacker.headers)
            if stolen is not None and _looks_like_data(stolen) and _similar(stolen.text, own.text) > 0.9:
                self._add(self._idor_finding(path, owner, attacker, stolen))
                return

    def _idor_finding(self, path: str, owner: TestUser, attacker: TestUser | None, resp: httpx.Response) -> Finding:
        url = f"{self.base}{path}"
        if attacker is None:
            return Finding(
                check="idor",
                rule="idor.no-auth",
                severity="critical",
                title=f"{owner.name}'s private data is readable with no login",
                location=url,
                evidence=f"HTTP {resp.status_code}, {len(resp.text)} bytes, same body {owner.name} gets",
                proof=curl(url),
                fix="Require a session in this handler (return 401 without one), then load the object filtered by "
                    "the session's user id. With Supabase, enable RLS on the table and add a policy like "
                    "`using (auth.uid() = user_id)`.",
            )
        return Finding(
            check="idor",
            rule="idor.cross-user",
            severity="critical",
            title=f"{attacker.name} can read {owner.name}'s data (IDOR)",
            location=url,
            evidence=f"HTTP {resp.status_code} with {attacker.name}'s session returned {owner.name}'s object",
            proof=curl(url, attacker.headers),
            fix="Filter the query by the logged-in user's id (e.g. `where: { id, userId: session.user.id }`) and "
                "return 404 when nothing matches. With Supabase, enable RLS on the table and add a policy like "
                "`using (auth.uid() = user_id)`.",
        )

    # --- anonymous exposure ----------------------------------------------
    def route_tasks(self, routes: list[str]) -> list:
        owned = {p.split("?")[0] for u in self.config.users for p in u.owns}
        return [(self._route_one, route, owned) for route in dict.fromkeys(routes)
                if route.startswith("/api") or SENSITIVE_ROUTE_RE.search(route)]

    def _route_one(self, route: str, owned: set[str]) -> None:
        concrete = [route] if "{" not in route else [re.sub(r"\{\w+\}", value, route) for value in ID_PLACEHOLDERS]
        for path in concrete:
            if path in owned:
                continue
            resp = self.get(path)
            if resp is not None and _looks_like_data(resp) and SENSITIVE_ROUTE_RE.search(route):
                self._add(
                    Finding(
                        check="exposure",
                        rule="exposure.anonymous-data",
                        severity="high",
                        title=f"{route} returns data without a login",
                        location=f"{self.base}{path}",
                        evidence=f"HTTP 200 JSON, {len(resp.text)} bytes: {resp.text[:80]!r}",
                        proof=curl(f"{self.base}{path}"),
                        fix="If this data is not meant to be public, check the session at the top of the "
                            "handler and return 401 without one. If it is public on purpose, ignore this.",
                    )
                )
                break
        if "{" in route:
            for bad in ERROR_PROBE_VALUES:
                self.get(re.sub(r"\{\w+\}", bad, route))

    def run(self, routes: list[str], params: dict[str, list[str]] | None = None) -> list[Finding]:
        """Run every probe. Requests go out in parallel; each task is independent and non-destructive."""
        from percivalhq.checks.attacks import WebAttacks

        all_routes = list(dict.fromkeys(routes + self.config.extra_routes))
        attacks = WebAttacks(self, all_routes, params or {})
        with attacks.listener():
            tasks = (self.idor_tasks() + self.route_tasks(all_routes) + [(self.get, "/")]
                     + attacks.tasks())
            self._run_tasks(tasks)
            self._run_tasks(attacks.late_tasks())  # these read responses and cookies collected above
        return self.findings

    def _run_tasks(self, tasks: list) -> None:
        with ThreadPoolExecutor(max_workers=PARALLEL_REQUESTS) as pool:
            for future in [pool.submit(fn, *args) for fn, *args in tasks]:
                future.result()
