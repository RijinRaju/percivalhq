import json
import os
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from percivalhq.checks.probes import Prober
from percivalhq.cli import main
from percivalhq.project import load_config
from percivalhq.sandbox import docker_available

HERE = Path(__file__).parent
CANARY = "sk_test_prcv_canary123"
REAL_LOOKING = "sk_" + "live_" + "REALKEYTHATMUSTNOTLEAVE1234"
CONFIG = """
[[users]]
name = "alice"
cookie = "session=alice"
owns = ["/api/notes/1"]

[[users]]
name = "bob"
cookie = "session=bob"
owns = ["/api/notes/2"]
"""


@pytest.fixture
def running_app(monkeypatch):
    sys.path.insert(0, str(HERE))
    import vuln_app

    monkeypatch.setenv("STRIPE_SECRET_KEY", CANARY)
    server = vuln_app.make_server(0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def _project(tmp_path):
    (tmp_path / "percival.toml").write_text(CONFIG)
    shutil.copy(HERE / "vuln_app.py", tmp_path / "server.py")
    return tmp_path


def test_prober_finds_idor_exposure_traces_and_canary(tmp_path, running_app):
    root = _project(tmp_path)
    prober = Prober(running_app, load_config(root), canaries={"STRIPE_SECRET_KEY": CANARY})
    findings = prober.run(["/api/notes/{id}", "/api/users", "/api/orders/{orderId}", "/api/debug"])
    rules = {f.rule for f in findings}
    assert {"idor.cross-user", "exposure.anonymous-data", "errors.stack-trace", "canary.secret-in-response"} <= rules
    idor = [f for f in findings if f.rule == "idor.cross-user"]
    assert len(idor) == 2  # alice->bob and bob->alice
    assert all("session=" not in f.proof for f in idor)  # attacker cookie is not echoed into the report


def test_cli_url_scan_and_retest(tmp_path, running_app, capsys):
    root = _project(tmp_path)
    code = main(["scan", str(root), "--url", running_app, "--offline", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert code == 1
    assert out["summary"]["live"] == "url"
    assert out["summary"]["by_severity"]["critical"] == 2

    code = main(["retest", "--path", str(root), "--json"])
    report = json.loads(capsys.readouterr().out)
    assert code == 1 and not report["fixed"] and len(report["still_open"]) == len(out["findings"])


def test_static_only_exit_code(tmp_path, capsys):
    (tmp_path / "ok.js").write_text("console.log('hi')\n")
    assert main(["scan", str(tmp_path), "--static-only", "--offline"]) == 0
    assert "No issues found" in capsys.readouterr().out


@pytest.mark.skipif(not docker_available() or os.environ.get("PERCIVAL_SKIP_DOCKER") == "1", reason="needs Docker")
def test_sandbox_end_to_end(tmp_path, capsys):
    root = _project(tmp_path)
    (root / "requirements.txt").write_text("")
    (root / "percival.toml").write_text('[app]\ninstall = "true"\nstart = "python server.py"\nport = 8000\n' + CONFIG
                                       + '\n[routes]\nextra = ["/api/debug", "/api/users"]\n')
    (root / ("." + "env")).write_text(f"STRIPE_SECRET_KEY={REAL_LOOKING}\n")
    code = main(["scan", str(root), "--offline", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert out["summary"]["live"] == "sandbox", out["summary"]["notes"]
    rules = {f["rule"] for f in out["findings"]}
    assert "canary.secret-in-response" in rules and "idor.cross-user" in rules
    assert "REALKEYTHATMUSTNOTLEAVE" not in json.dumps(out)
    assert code == 1
    leftover = subprocess.run(["docker", "ps", "-aq", "--filter", "label=percivalhq=1"], capture_output=True, text=True)
    assert leftover.stdout.strip() == ""
