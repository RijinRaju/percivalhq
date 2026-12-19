"""Injection, headers, CORS, cookies, JWT (live) and code patterns, CVEs, key files (static)."""

import json
import subprocess
import sys
import threading
from pathlib import Path

import httpx
import pytest

from percivalhq.checks import attacks, cves, keyfiles
from percivalhq.checks.code_patterns import scan_code
from percivalhq.checks.probes import Prober
from percivalhq.project import Config, TestUser, discover_params, discover_routes

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
import vuln_app  # noqa: E402

STRONG = "a-long-random-test-secret-" + "x" * 30
ROUTES = ["/api/notes/{id}", "/api/users", "/api/products", "/api/items/{id}", "/search", "/api/members",
          "/api/preview", "/login", "/api/me"]
PARAMS = {"/api/products": ["q"], "/search": ["q"], "/api/members": ["role"], "/api/preview": ["url"],
          "/login": ["next"]}
OWASP_RULES = {
    "injection.sql-error", "injection.sql-boolean", "injection.nosql-operator", "injection.xss-reflected",
    "injection.ssrf", "injection.open-redirect", "headers.missing", "cors.reflect-credentials", "cors.null-origin",
    "cookies.weak-flags", "cookies.guessable-session", "jwt.weak-secret", "jwt.alg-none-accepted",
    "jwt.signature-not-verified",
}


def _serve(safe):
    secret = STRONG if safe else vuln_app.WEAK_JWT_SECRET
    server = vuln_app.make_server(0, safe=safe, jwt_secret=secret)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    token = vuln_app.make_jwt({"sub": "carol"}, secret)
    config = Config(users=[TestUser("carol", {"Authorization": f"Bearer {token}"}, ["/api/me"])])
    return server, f"http://127.0.0.1:{server.server_address[1]}", config


def test_live_owasp_probes_find_every_planted_hole():
    server, url, config = _serve(safe=False)
    try:
        findings = Prober(url, config, callback_host="127.0.0.1").run(ROUTES, PARAMS)
    finally:
        server.shutdown()
    rules = {f.rule for f in findings}
    assert OWASP_RULES <= rules, OWASP_RULES - rules
    nosql = [f for f in findings if f.rule == "injection.nosql-operator"]
    assert [f.location.split("?")[0] for f in nosql] == [f"{url}/api/members"]  # not /api/products (missing filter)
    assert sum(f.rule == "jwt.weak-secret" for f in findings) == 1
    assert all("Bearer ey" not in f.proof for f in findings)  # test users' tokens never go into a report


def test_live_owasp_probes_stay_quiet_on_fixed_app():
    server, url, config = _serve(safe=True)
    try:
        findings = Prober(url, config, callback_host="127.0.0.1").run(ROUTES, PARAMS)
    finally:
        server.shutdown()
    noisy = {f.rule for f in findings} & (OWASP_RULES | {"injection.nosql-error", "cors.reflect-origin"})
    assert not noisy, [(f.rule, f.location, f.evidence) for f in findings if f.rule in noisy]


def test_probes_never_send_state_changing_methods():
    prober = Prober("http://127.0.0.1:1", Config())
    with pytest.raises(ValueError):
        prober.request("POST", "/api/notes")


def test_mutating_routes_get_no_widening_payloads():
    seen = []

    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(200, json=[])

    client = httpx.Client(transport=httpx.MockTransport(handler))
    Prober("http://app.test", Config(), client=client).run(["/api/notes/delete/{id}"], {"/api/notes/delete/{id}": ["id"]})
    assert seen and not any("OR" in u or "%24ne" in u or "$ne" in u for u in seen)


def test_jwt_helpers():
    token = vuln_app.make_jwt({"sub": "x"}, "changeme")
    assert attacks.crack_jwt(token) == "changeme"
    assert attacks.crack_jwt(vuln_app.make_jwt({"sub": "x"}, STRONG)) is None
    header, payload = attacks.decode_jwt(attacks.forge_none(token))
    assert header["alg"] == "none" and payload == {"sub": "x"}
    assert attacks.tamper_signature(token) != token


VULN_EXPRESS = """
const express = require('express'); const jwt = require('jsonwebtoken'); const mongoose = require('mongoose');
const session = require('express-session'); const cors = require('cors'); const { exec } = require('child_process');
app.use(cors({ origin: true, credentials: true }));
app.use(session({ secret: 'keyboard cat', cookie: { httpOnly: false } }));
app.get('/api/products', async (req, res) => {
  const q = req.query.q;
  const rows = await db.query(`SELECT * FROM products WHERE name = '${q}'`);
  res.send(`<p>${req.query.q}</p>`);
});
app.post('/api/login', async (req, res) => {
  const user = await User.findOne({ email: req.body.email, password: req.body.password });
  const token = jwt.sign({ id: user.id }, 'secret');
});
app.get('/api/me', (req, res) => { const p = jwt.decode(req.headers.authorization); });
app.get('/api/preview', async (req, res) => { const target = req.query.url; const r = await fetch(target); });
app.get('/api/ping', (req, res) => { exec(`ping -c 1 ${req.query.host}`); });
const hash = crypto.createHash('md5').update(password).digest('hex');
"""
VULN_FLASK = """
from flask import Flask, request, session, render_template_string
import jwt
app = Flask(__name__)
app.secret_key = "dev"
@app.route("/search")
def search():
    q = request.args.get("q")
    cur.execute(f"SELECT * FROM items WHERE name = '{q}'")
    return render_template_string(f"<p>{q}</p>")
@app.route("/me")
def me():
    data = jwt.decode(token, options={"verify_signature": False})
@app.route("/notes", methods=["POST"])
def add():
    pass
"""
SAFE_EXPRESS = """
const express = require('express'); const jwt = require('jsonwebtoken');
app.use(cors({ origin: ['https://app.example.com'], credentials: true }));
app.get('/api/products', async (req, res) => {
  const rows = await db.query('SELECT * FROM products WHERE name = $1', [req.query.q]);
  const payload = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
  const r = await fetch('https://api.example.com/rates');
  res.json(rows);
});
"""


def test_code_patterns_find_vulnerable_express_and_flask(tmp_path):
    (tmp_path / "server.js").write_text(VULN_EXPRESS)
    (tmp_path / "app.py").write_text(VULN_FLASK)
    findings = scan_code(tmp_path)
    by_rule = {}
    for f in findings:
        by_rule.setdefault(f.rule, []).append(f)
    expected = {"code.sql-injection", "code.xss-reflected", "code.nosql-field", "code.cors-credentials-any",
                "code.weak-secret", "code.session-cookie-flags", "code.jwt-decode-only", "code.jwt-no-verify",
                "code.ssrf", "code.command-injection", "code.weak-password-hash", "code.csrf-missing"}
    assert expected <= set(by_rule), expected - set(by_rule)
    assert {f.severity for f in by_rule["code.sql-injection"]} == {"critical"}  # both use request input
    assert any(f.location.startswith("app.py") for f in by_rule["code.sql-injection"])


def test_code_patterns_quiet_on_safe_code(tmp_path):
    (tmp_path / "server.js").write_text(SAFE_EXPRESS)
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "fixture.js").write_text(VULN_EXPRESS)  # test files are skipped
    assert scan_code(tmp_path) == []


def test_discover_params_express_fastapi_flask_next(tmp_path):
    (tmp_path / "server.js").write_text(
        "app.get('/api/a', (req, res) => { const { q, page } = req.query; });\n"
        "app.get('/api/b/:id', (req, res) => { req.query.sort; });\n")
    (tmp_path / "main.py").write_text(
        "@app.get('/items')\nasync def items(q: str | None = None, limit: int = 10, db: Session = Depends(get_db)):\n"
        "    pass\n@app.route('/search')\ndef search():\n    term = request.args.get('term')\n")
    route = tmp_path / "app" / "api" / "users" / "route.ts"
    route.parent.mkdir(parents=True)
    route.write_text("export async function GET(req) { const email = req.nextUrl.searchParams.get('email') }")
    (tmp_path / "page.tsx").write_text("fetch(`/api/feed?cursor=${c}&tag=x`)")
    params = discover_params(tmp_path)
    assert params["/api/a"] == ["page", "q"]
    assert params["/api/b/{id}"] == ["sort"]
    assert params["/items"] == ["limit", "q"]
    assert params["/search"] == ["term"]
    assert params["/api/users"] == ["email"]
    assert params["/api/feed"] == ["cursor", "tag"]
    assert "/search" in discover_routes(tmp_path)


def test_semver_ranges():
    assert cves.in_range("4.17.15", "<4.17.21")
    assert not cves.in_range("4.17.21", "<4.17.21")
    assert cves.in_range("3.8.0", ">=3.7.0 <4.17.19")
    assert cves.in_range("1.0.0", "<0.5.0 || >=1.0.0 <1.0.2")
    assert not cves.in_range("2.0.0", "<0.5.0 || >=1.0.0 <1.0.2")
    assert cves.first_fixed(">=4.0.0 <4.17.21") == "4.17.21"


def test_read_installed_versions_from_lockfiles(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"lodash": "^4.17.0"}}))
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {}, "node_modules/lodash": {"version": "4.17.15"}, "node_modules/a/node_modules/qs": {"version": "6.7.0"}}}))
    (tmp_path / "requirements.txt").write_text("flask==2.2.0\nrequests>=2\n")
    (tmp_path / "poetry.lock").write_text('[[package]]\nname = "Jinja2"\nversion = "3.1.2"\n')
    pkgs = {(p.ecosystem, p.name, p.version, p.direct) for p in cves.read_installed(tmp_path)}
    assert ("npm", "lodash", "4.17.15", True) in pkgs
    assert ("npm", "qs", "6.7.0", False) in pkgs
    assert ("pypi", "flask", "2.2.0", True) in pkgs
    assert ("pypi", "jinja2", "3.1.2", False) in pkgs


def test_scan_cves_with_mocked_registries(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"lodash": "4.17.15"}}))
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.15"}}}))
    (tmp_path / "requirements.txt").write_text("flask==2.2.0\n")

    def handler(request):
        if request.url.host == "registry.npmjs.org":
            assert json.loads(request.content) == {"lodash": ["4.17.15"]}  # only names and versions are sent
            return httpx.Response(200, json={"lodash": [
                {"url": "https://github.com/advisories/GHSA-35jh-r3h4-6jhm", "title": "Command Injection in lodash",
                 "severity": "high", "vulnerable_versions": "<4.17.21"},
                {"url": "https://github.com/advisories/GHSA-old", "title": "Old bug", "severity": "critical",
                 "vulnerable_versions": "<4.0.0"}]})
        assert request.url.path == "/pypi/flask/2.2.0/json"
        return httpx.Response(200, json={"vulnerabilities": [{
            "id": "GHSA-m2qf-hxjv-5gpq", "aliases": ["CVE-2023-30861"], "summary": None, "withdrawn": None,
            "details": "Possible disclosure of permanent session cookie", "fixed_in": ["2.2.5", "2.3.2"],
            "link": "https://osv.dev/vulnerability/GHSA-m2qf-hxjv-5gpq"}]})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    findings = {f.location: f for f in cves.scan_cves(tmp_path, client=client, use_cache=False)}
    lodash = findings["package-lock.json: lodash@4.17.15"]
    assert lodash.severity == "high" and "4.17.21" in lodash.fix and "GHSA-old" not in lodash.evidence
    flask = findings["requirements.txt: flask@2.2.0"]
    assert "CVE-2023-30861" in flask.evidence and "2.2.5" in flask.fix


def test_key_files_by_git_state(tmp_path, monkeypatch):
    # Stand-in files: the detector's content test is replaced, so no key material is written in tests.
    monkeypatch.setattr(keyfiles, "KEY_SUFFIXES", keyfiles.KEY_SUFFIXES | {".fakekey"})
    monkeypatch.setattr(keyfiles, "_holds_private_key", lambda p: p.suffix == ".fakekey")
    for rel in ("committed.fakekey", "loose.fakekey", "ignored.fakekey", "public/site.fakekey", "cert.fakecert"):
        (tmp_path / rel).parent.mkdir(exist_ok=True)
        (tmp_path / rel).write_text("x")
    (tmp_path / ".gitignore").write_text("ignored.fakekey\n")
    run = lambda *a: subprocess.run(["git", *a], cwd=tmp_path, capture_output=True, check=True)  # noqa: E731
    run("init", "-q")
    run("add", "committed.fakekey", ".gitignore")
    found = {f.location: f.severity for f in keyfiles.scan_key_files(tmp_path)}
    assert found == {"committed.fakekey": "critical", "public/site.fakekey": "critical", "loose.fakekey": "medium"}
