import json

import pytest

from percivalhq import cli, telemetry


@pytest.fixture
def sent(monkeypatch):
    """Capture what would be posted, and turn telemetry on for the test."""
    calls = []
    monkeypatch.delenv("PERCIVAL_TELEMETRY", raising=False)
    for var in telemetry.CI_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(telemetry, "_send", lambda body: calls.append(body))
    return calls


def test_scan_sends_counts_only(tmp_path, sent, capsys):
    (tmp_path / "app.js").write_text("const x = 1;\n")
    cli.main(["scan", str(tmp_path), "--static-only", "--offline"])
    telemetry.flush()
    assert len(sent) == 1
    payload = sent[0]["payload"]
    assert sent[0]["type"] == "event" and payload["name"] == "scan"
    assert payload["hostname"] == telemetry.HOSTNAME and payload["url"] == "/cli/scan"
    assert len(payload["id"]) == 32 and payload["id"] == telemetry.install_id()
    data = payload["data"]
    assert data["mode"] == "skipped" and data["via"] == "cli" and data["ci"] is False
    blob = json.dumps(sent)
    assert str(tmp_path) not in blob and "app.js" not in blob
    assert "anonymous usage counts" in capsys.readouterr().err


def test_install_id_is_stable_and_notice_shows_once(tmp_path, sent, capsys):
    first = telemetry.install_id()
    assert telemetry.install_id() == first
    telemetry.notice_once()
    telemetry.notice_once()
    assert capsys.readouterr().err.count("anonymous usage counts") == 1


@pytest.mark.parametrize("env", [("DO_NOT_TRACK", "1"), ("PERCIVAL_TELEMETRY", "0"), ("PERCIVAL_TELEMETRY", "off")])
def test_env_opt_out(sent, monkeypatch, env):
    monkeypatch.setenv(*env)
    assert telemetry.track("scan") is False
    assert sent == []


def test_telemetry_off_command(sent, capsys):
    cli.main(["telemetry", "off"])
    assert not telemetry.enabled()
    assert telemetry.track("scan") is False
    assert "off" in capsys.readouterr().out
    cli.main(["telemetry", "on"])
    assert telemetry.enabled()


def test_ci_is_flagged(sent, monkeypatch):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    telemetry.track("scan", wait=True)
    assert sent[0]["payload"]["data"]["ci"] is True
    assert not telemetry.should_ask_signup(interactive=True)


def test_signup_links_email_to_install(sent, capsys):
    assert cli.main(["signup", "dev@example.com"]) == 0
    identify = [b for b in sent if b["type"] == "identify"][0]["payload"]
    assert identify["id"] == telemetry.install_id()
    assert identify["data"]["email"] == "dev@example.com"
    assert telemetry.signed_up() == "dev@example.com"
    assert not telemetry.should_ask_signup(interactive=True)


def test_signup_is_sent_even_with_counts_off(sent, monkeypatch):
    monkeypatch.setenv("DO_NOT_TRACK", "1")
    telemetry.signup("dev@example.com")
    assert any(b["type"] == "identify" for b in sent)


def test_bad_email_is_rejected(sent, capsys):
    assert cli.main(["signup", "not-an-email"]) == 2
    assert sent == []


def test_signup_prompt_only_once_and_only_interactive(sent):
    assert not telemetry.should_ask_signup(interactive=False)
    assert telemetry.should_ask_signup(interactive=True)
    telemetry.mark_signup_asked()
    assert not telemetry.should_ask_signup(interactive=True)


def test_send_failure_never_raises(monkeypatch):
    monkeypatch.setattr(telemetry, "ENDPOINT", "http://127.0.0.1:9/api/send")
    monkeypatch.delenv("PERCIVAL_TELEMETRY_URL", raising=False)
    telemetry._send({"type": "event", "payload": {}})  # connection refused, swallowed
