from pathlib import Path

import httpx

from percivalhq import cli, crash


def _boom():
    raise ValueError(f"bad file {Path.cwd() / 'app.py'} in {Path.home()}")


def test_report_scrubs_paths_and_keeps_versions():
    try:
        _boom()
    except ValueError as exc:
        report = crash.build_report(exc)
    assert report["source"] == "cli" and report["version"]
    assert report["title"] == "CLI crash: ValueError in _boom"
    assert str(Path.cwd()) not in report["details"]
    assert "<project>/app.py" in report["details"]


def test_non_interactive_never_sends(monkeypatch, capsys):
    monkeypatch.setattr(crash, "ENDPOINT", "https://example.invalid/report")
    monkeypatch.setattr(crash, "_interactive", lambda: False)
    monkeypatch.setattr(httpx, "post", lambda *a, **k: (_ for _ in ()).throw(AssertionError("sent")))
    assert crash.handle(RuntimeError("x")) == 1
    assert "percivalhq.dev/#report" in capsys.readouterr().err


def test_sends_only_after_yes(monkeypatch, capsys):
    sent = []

    class Res:
        status_code = 201
        headers = {"content-type": "application/json"}

        def json(self):
            return {"ok": True, "number": 5}

    monkeypatch.setattr(crash, "ENDPOINT", "https://example.invalid/report")
    monkeypatch.setattr(crash, "_interactive", lambda: True)
    monkeypatch.setattr(httpx, "post", lambda url, json, timeout: sent.append(json) or Res())
    monkeypatch.setattr("builtins.input", lambda prompt: "n")
    crash.handle(RuntimeError("x"))
    assert sent == []
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    crash.handle(RuntimeError("x"))
    assert len(sent) == 1 and "issue #5" in capsys.readouterr().err


def test_cli_routes_unexpected_errors(monkeypatch):
    monkeypatch.setattr(crash, "handle", lambda exc: 42)
    monkeypatch.setattr(cli, "cmd_init", lambda args: _boom())
    assert cli.main(["init"]) == 42
