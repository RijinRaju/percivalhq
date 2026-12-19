"""No-Docker local mode, the dependency image cache, the registry cache and static-first output."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import httpx
import pytest

from percivalhq.checks.packages import scan_packages
from percivalhq.cli import main
from percivalhq.local import app_environment, local_command
from percivalhq.project import Config, Stack
from percivalhq.sandbox import docker_available

HERE = Path(__file__).parent
REAL_LOOKING = "sk_" + "live_" + "REALKEYTHATMUSTNOTLEAVE1234"
USERS = """
[[users]]
name = "alice"
cookie = "session=alice"
owns = ["/api/notes/1"]

[[users]]
name = "bob"
cookie = "session=bob"
owns = ["/api/notes/2"]

[routes]
extra = ["/api/debug", "/api/users"]
"""


def _vuln_project(tmp_path, app_section):
    shutil.copy(HERE / "vuln_app.py", tmp_path / "server.py")
    (tmp_path / "requirements.txt").write_text("")
    (tmp_path / "percival.toml").write_text(app_section + USERS)
    (tmp_path / ("." + "env")).write_text(f"STRIPE_SECRET_KEY={REAL_LOOKING}\nDEBUG=true\n")
    return tmp_path


def test_local_mode_end_to_end(tmp_path, capsys, monkeypatch):
    """Docker missing: the app is started on this machine with canary keys, probed, and stopped."""
    monkeypatch.setattr("percivalhq.scanner.docker_available", lambda: False)
    monkeypatch.setenv("OPENAI_API_KEY", "inherited-from-shell")
    root = _vuln_project(tmp_path, '[app]\nstart = "python server.py"\n')
    code = main(["scan", str(root), "--offline", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert out["summary"]["live"] == "local", out["summary"]["notes"]
    rules = {f["rule"] for f in out["findings"]}
    assert {"canary.secret-in-response", "idor.cross-user", "exposure.anonymous-data"} <= rules
    assert "REALKEYTHATMUSTNOTLEAVE" not in json.dumps(out)
    assert any("without Docker" in n for n in out["summary"]["notes"])
    assert code == 1


def test_local_mode_stops_the_app(tmp_path, monkeypatch):
    from percivalhq.local import run_locally
    from percivalhq.project import load_config

    root = _vuln_project(tmp_path, '[app]\nstart = "python server.py"\n')
    with run_locally(root, load_config(root), log=lambda *_: None) as app:
        assert httpx.get(app.url).status_code == 200
        url = app.url
    with pytest.raises(httpx.HTTPError):
        httpx.get(url, timeout=2)


def test_local_mode_needs_installed_node_modules(tmp_path, monkeypatch):
    monkeypatch.setattr("percivalhq.scanner.docker_available", lambda: False)
    (tmp_path / "package.json").write_text(json.dumps({"scripts": {"dev": "next dev"}, "dependencies": {"next": "15"}}))
    from percivalhq.scanner import run_scan

    result = run_scan(tmp_path, offline=True)
    assert result.live == "failed"
    assert any("npm install" in n for n in result.notes)


def test_forced_sandbox_without_docker_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr("percivalhq.scanner.docker_available", lambda: False)
    from percivalhq.scanner import run_scan

    result = run_scan(tmp_path, offline=True, runner="sandbox")
    assert result.live == "failed" and any("Docker is not running" in n for n in result.notes)


def test_local_command_binds_loopback():
    cfg = Config()
    assert local_command(Stack("node", "next", "npm run dev -- -H 0.0.0.0", "npm ci", 3000), cfg, 4100) == \
        "npm run dev -- -p 4100 -H localhost"
    assert local_command(Stack("node", "vite", "npm run dev -- --host 0.0.0.0", "npm ci", 5173), cfg, 4100) == \
        "npm run dev -- --port 4100 --strictPort --host 127.0.0.1"
    assert local_command(Stack("python", "fastapi", "uvicorn main:app --host 0.0.0.0 --port 8000", "", 8000), cfg,
                         4100) == "uvicorn main:app --host 127.0.0.1 --port 4100"


def test_app_environment_drops_shell_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "x")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "y")
    monkeypatch.setenv("DATABASE_URL", "z")
    env = app_environment(tmp_path, Stack("node"), {"DATABASE_URL": "postgres://prcv_x"}, 4100)
    assert "OPENAI_API_KEY" not in env and "AWS_SECRET_ACCESS_KEY" not in env
    assert env["DATABASE_URL"] == "postgres://prcv_x"  # canary wins over the shell value
    assert env["PATH"] == os.environ["PATH"] and env["PORT"] == "4100"


def test_registry_answers_are_cached(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"react": "19", "left-padz-ai": "1"}}))
    calls = []

    def handler(request):
        calls.append(str(request.url))
        if "left-padz-ai" in str(request.url):
            return httpx.Response(404)
        if "downloads" in str(request.url):
            return httpx.Response(200, json={"downloads": 10_000_000})
        return httpx.Response(200, json={"name": "react"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    first = scan_packages(tmp_path, client=client)
    n = len(calls)
    second = scan_packages(tmp_path, client=client)
    assert len(calls) == n  # nothing fetched the second time
    assert [f.id for f in first] == [f.id for f in second]


def test_static_results_print_before_the_attack_scan(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("percivalhq.scanner.docker_available", lambda: False)
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "app.js").write_text('k="sk-' + "ant-" + "c" * 40 + '"')
    order = []
    import percivalhq.scanner as scanner

    real = scanner.run_locally

    def spy(*args, **kwargs):
        order.append("live started")
        return real(*args, **kwargs)

    monkeypatch.setattr(scanner, "run_locally", spy)
    monkeypatch.setattr("percivalhq.cli.print_finding", lambda f: order.append(f"printed {f.rule}"))
    main(["scan", str(tmp_path), "--offline"])
    assert order.index("printed secrets.anthropic-key") < order.index("live started")


@pytest.mark.skipif(not docker_available() or os.environ.get("PERCIVAL_SKIP_DOCKER") == "1", reason="needs Docker")
def test_sandbox_reuses_installed_dependencies(tmp_path, capsys):
    root = _vuln_project(tmp_path, '[app]\ninstall = "pip install -r requirements.txt"\nstart = "python server.py"\nport = 8000\n')
    subprocess.run(["git", "init", "-q"], cwd=root)
    main(["scan", str(root), "--offline", "--mode", "sandbox"])
    first = capsys.readouterr().err
    assert "installing dependencies" in first
    (root / "server.py").write_text((root / "server.py").read_text() + "\n# code change\n")
    main(["scan", str(root), "--offline", "--mode", "sandbox", "--json"])
    second = capsys.readouterr()
    assert json.loads(second.out)["summary"]["live"] == "sandbox"
    (root / "requirements.txt").write_text("# deps changed\n")
    main(["scan", str(root), "--offline", "--mode", "sandbox"])
    assert "installing dependencies" in capsys.readouterr().err
    leftover = subprocess.run(["docker", "ps", "-aq", "--filter", "label=percivalhq=1"], capture_output=True, text=True)
    assert leftover.stdout.strip() == ""
    from percivalhq.sandbox import _project_id

    label = f"label=percivalhq.project={_project_id(root.resolve())}"
    images = subprocess.run(["docker", "images", "-q", "--filter", label], capture_output=True, text=True)
    assert len(set(images.stdout.split())) == 1  # the outdated dependency image was removed
    subprocess.run(["docker", "rmi", "-f", *set(images.stdout.split())], capture_output=True)


def test_srv_connection_string_canary_has_no_port():
    from percivalhq.sandbox import canary_value

    fake = canary_value("MONGODB_URL", "mongodb+srv://" + "u:p@cluster0.example.net/app")
    assert fake.startswith("mongodb+srv://prcv_") and ":5432" not in fake and fake.count(".") >= 2
    assert ":5432/" in canary_value("DATABASE_URL", "postgres" + "://u:p@db.example.com/app")


def test_auto_mode_falls_back_to_local_when_the_sandbox_fails(tmp_path, capsys, monkeypatch):
    """Docker runs but the container cannot install dependencies (a proxy, a private registry): use local mode."""
    from contextlib import contextmanager

    from percivalhq.sandbox import SandboxError

    @contextmanager
    def broken_boot(*_args, **_kwargs):
        raise SandboxError("Installing dependencies failed. Last log lines:\nnpm error network")
        yield

    monkeypatch.setattr("percivalhq.scanner.docker_available", lambda: True)
    monkeypatch.setattr("percivalhq.scanner.boot", broken_boot)
    root = _vuln_project(tmp_path, '[app]\nstart = "python server.py"\n')
    main(["scan", str(root), "--offline", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert out["summary"]["live"] == "local", out["summary"]["notes"]
    assert any("Docker sandbox failed" in n and "Installing dependencies" in n for n in out["summary"]["notes"])
    assert "idor.cross-user" in {f["rule"] for f in out["findings"]}


def test_retest_does_not_call_idor_fixed_when_test_logins_stop_working(tmp_path, capsys, monkeypatch):
    """After a fix changes the JWT secret, old test tokens fail. That must not read as 'IDOR fixed'."""
    monkeypatch.setattr("percivalhq.scanner.docker_available", lambda: False)
    root = _vuln_project(tmp_path, '[app]\nstart = "python server.py"\n')
    main(["scan", str(root), "--offline", "--json"])
    capsys.readouterr()
    toml = (root / "percival.toml").read_text()
    (root / "percival.toml").write_text(toml.replace("session=alice", "session=expired").replace("session=bob", "session=gone"))
    main(["retest", "--path", str(root), "--json"])
    out = json.loads(capsys.readouterr().out)
    from percivalhq.findings import load_scan
    idor_ids = {f.id for f in load_scan(root)["findings"] if f.check == "idor"}
    assert idor_ids and idor_ids <= set(out["not_verified"])
    assert not idor_ids & set(out["fixed"])
    assert any("IDOR) check did not run" in n for n in out["notes"])
