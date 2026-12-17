import base64
import json
import subprocess

import httpx

from percivalhq.checks.leaked_keys import scan_leaked_keys
from percivalhq.checks.packages import Dep, read_dependencies, scan_packages, typo_target
from percivalhq.project import detect_stack, discover_routes
from percivalhq.sandbox import build_canary_env

# Test values are assembled at runtime so no file in this repo contains a key-shaped literal.
DOTENV = "." + "env"
FAKE_STRIPE = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc" + "XYZ"
FAKE_DB_URL = "postgres" + "://u:" + "realpass" + "@db.example.com/app"


def _jwt(role):
    def b64(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{b64({'alg': 'HS256', 'typ': 'JWT'})}.{b64({'role': role, 'iss': 'supabase'})}.c2lnbmF0dXJlc2lnbmF0dXJl"


def test_leaked_keys(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "Checkout.tsx").write_text(f'"use client"\nconst stripe = Stripe("{FAKE_STRIPE}")\n')
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "admin.ts").write_text(f'export const key = "{_jwt("service_role")}"\n')
    (tmp_path / "lib" / "anon.ts").write_text(f'export const anon = "{_jwt("anon")}"\n')
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "bundle.js").write_text('var a="sk-' + "ant-" + "a" * 40 + '";')
    (tmp_path / DOTENV).write_text(
        "NEXT_PUBLIC_OPENAI_API_KEY=abc123\nNEXT_PUBLIC_SUPABASE_ANON_KEY=xyz\nSTRIPE_SECRET_KEY=whatever\n"
    )
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", DOTENV], cwd=tmp_path, check=True)

    findings = {(f.rule, f.location.split(":")[0]): f for f in scan_leaked_keys(tmp_path)}
    assert findings[("secrets.stripe-live-secret", "app/Checkout.tsx")].severity == "critical"
    assert findings[("secrets.supabase-service-role", "lib/admin.ts")].severity == "high"
    assert findings[("secrets.anthropic-key", "dist/bundle.js")].severity == "critical"
    assert findings[("secrets.public-env-secret", DOTENV)].evidence.startswith("NEXT_PUBLIC_OPENAI_API_KEY")
    assert ("secrets.dotenv-committed", DOTENV) in findings
    assert not any(loc == "lib/anon.ts" for _, loc in findings)  # anon key is public by design
    assert sum(1 for r, _ in findings if r == "secrets.public-env-secret") == 1  # anon key var is fine
    assert all(FAKE_STRIPE not in f.evidence for f in findings.values())  # evidence is masked


def test_typo_target():
    assert typo_target(Dep("npm", "axois", "package.json")) == "axios"
    assert typo_target(Dep("npm", "expresss", "package.json")) == "express"
    assert typo_target(Dep("pypi", "reqeusts", "requirements.txt")) == "requests"
    assert typo_target(Dep("npm", "react", "package.json")) is None
    assert typo_target(Dep("npm", "preact", "package.json")) is None


def test_read_dependencies(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"next": "15.0.0", "local-lib": "file:../lib"},
        "devDependencies": {"typescript": "^5"},
    }))
    (tmp_path / "requirements.txt").write_text("FastAPI==0.115\n# comment\n-r other.txt\nPython_Dotenv>=1\n")
    names = {(d.ecosystem, d.name) for d in read_dependencies(tmp_path)}
    assert names == {("npm", "next"), ("npm", "typescript"), ("pypi", "fastapi"), ("pypi", "python-dotenv")}


def test_scan_packages_with_fake_registry(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {
        "react": "^19", "react-supabase-auth-helperz": "^1", "axois": "^1", "tiny-new-thing": "^0.1",
    }}))

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "react-supabase-auth-helperz" in url:
            return httpx.Response(404, json={"error": "Not found"})
        if "downloads/point" in url:
            name = url.rsplit("/", 1)[-1]
            return httpx.Response(200, json={"downloads": 50_000_000 if name == "react" else 12})
        return httpx.Response(200, json={"name": "x", "time": {"created": "2026-12-10T00:00:00Z"}})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    findings = {f.rule: f for f in scan_packages(tmp_path, client=client)}
    assert findings["packages.does-not-exist"].location.endswith("react-supabase-auth-helperz")
    assert "axios" in findings["packages.typosquat"].title
    assert findings["packages.new-and-unknown"].location.endswith("tiny-new-thing")
    assert len(findings) == 3  # react is fine


def test_discover_routes(tmp_path):
    for rel in ["app/api/notes/[id]/route.ts", "app/(admin)/api/users/route.ts", "pages/api/health.ts"]:
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("export {}")
    (tmp_path / "server.js").write_text("app.get('/api/orders/:orderId', h)\nrouter.post('/api/x', h)\n")
    (tmp_path / "main.py").write_text('@app.get("/api/invoices/{invoice_id}")\ndef f(): ...\n')
    assert discover_routes(tmp_path) == [
        "/api/health", "/api/invoices/{invoice_id}", "/api/notes/{id}", "/api/orders/{orderId}", "/api/users",
    ]


def test_detect_stack(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"scripts": {"dev": "next dev"}, "dependencies": {"next": "15"}}))
    (tmp_path / "package-lock.json").write_text("{}")
    stack = detect_stack(tmp_path)
    assert (stack.kind, stack.framework, stack.install_cmd, stack.port) == ("node", "next", "npm ci", 3000)
    assert stack.start_cmd == "npm run dev -- -H 0.0.0.0"


def test_canary_env_never_keeps_real_secrets(tmp_path):
    (tmp_path / DOTENV).write_text(
        f"STRIPE_SECRET_KEY={FAKE_STRIPE}\nDATABASE_URL={FAKE_DB_URL}\n"
        "NEXT_PUBLIC_SUPABASE_URL=https://abc.supabase.co\nNEXT_PUBLIC_SERVICE_ROLE_KEY=oops\n"
    )
    env, canaries = build_canary_env(tmp_path)
    assert env["STRIPE_SECRET_KEY"].startswith("sk_test_prcv_")
    assert "realpass" not in env["DATABASE_URL"] and env["DATABASE_URL"].startswith("postgres://prcv_")
    assert env["NEXT_PUBLIC_SUPABASE_URL"] == "https://abc.supabase.co"
    assert env["NEXT_PUBLIC_SERVICE_ROLE_KEY"].startswith("prcv_")
    assert set(canaries) == {"STRIPE_SECRET_KEY", "DATABASE_URL", "NEXT_PUBLIC_SERVICE_ROLE_KEY"}
