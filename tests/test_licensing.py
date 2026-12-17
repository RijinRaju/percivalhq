import base64
import json
import time

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from percivalhq import licensing
from percivalhq.cli import main
from percivalhq.scanner import run_scan

DAY = 24 * 3600


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


@pytest.fixture
def signing_key(monkeypatch, tmp_path):
    """A throwaway key pair; the public half is injected like a release build would embed it."""
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    monkeypatch.setenv("PERCIVAL_LICENSE_PUBKEY", _b64(public))
    monkeypatch.setenv("PERCIVAL_HOME", str(tmp_path / "home"))
    return key


def issue(key, **payload) -> str:
    body = _b64(json.dumps(payload).encode())
    return f"{body}.{_b64(key.sign(body.encode()))}"


def test_verify_rejects_tampering_and_expiry(signing_key):
    good = issue(signing_key, plan="pro", exp=time.time() + DAY, iat=time.time())
    assert licensing.verify_token(good)["plan"] == "pro"

    body, sig = good.split(".")
    forged = _b64(json.dumps({"plan": "pro", "exp": time.time() + 999 * DAY}).encode())
    with pytest.raises(licensing.LicenseError):
        licensing.verify_token(f"{forged}.{sig}")
    with pytest.raises(licensing.LicenseError):
        licensing.verify_token(issue(Ed25519PrivateKey.generate(), plan="pro", exp=time.time() + DAY))
    with pytest.raises(licensing.LicenseError):
        licensing.verify_token(issue(signing_key, plan="pro", exp=time.time() - 1))


def test_free_plan_allows_three_attack_scans_a_month(signing_key, tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    for expected_left in (2, 1, 0):
        allowed, plan, message = licensing.check_attack_scan_allowed(project)
        assert allowed and plan.name == "free" and f"{expected_left} attack scans left" in message
        licensing.record_attack_scan()
    allowed, _, message = licensing.check_attack_scan_allowed(project)
    assert not allowed and "Launch Pass" in message


def test_launch_pass_is_locked_to_one_project(signing_key, tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir(), b.mkdir()
    token = issue(signing_key, plan="launch", exp=time.time() + 14 * DAY, iat=time.time(),
                  project_hash=licensing.project_hash(a))
    licensing.activate(token, a)
    assert licensing.current_plan(a).name == "launch"
    other = licensing.current_plan(b)
    assert other.name == "free" and "different project" in other.note


def test_pro_token_refreshes_weekly(signing_key):
    old = issue(signing_key, plan="pro", exp=time.time() + 5 * DAY, iat=time.time() - 8 * DAY)
    fresh = issue(signing_key, plan="pro", exp=time.time() + 37 * DAY, iat=time.time())
    calls = []

    def handler(request):
        calls.append(json.loads(request.content))
        return httpx.Response(200, json={"token": fresh})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    assert licensing.maybe_refresh(old, client=client) == fresh
    assert calls == [{"token": old}]
    assert licensing.load_token() == fresh
    assert licensing.maybe_refresh(fresh, client=client) is None  # not due yet
    assert len(calls) == 1


def test_activate_exchanges_purchase_key(signing_key, tmp_path):
    token = issue(signing_key, plan="pro", exp=time.time() + 30 * DAY, iat=time.time())

    def handler(request):
        body = json.loads(request.content)
        assert request.url.path == "/api/license/activate" and body["license_key"] == "LS-KEY-123"
        assert len(body["project_hash"]) == 32  # only a hash leaves the machine
        return httpx.Response(200, json={"token": token})

    payload = licensing.activate("LS-KEY-123", tmp_path, client=httpx.Client(transport=httpx.MockTransport(handler)))
    assert payload["plan"] == "pro"


def test_scan_falls_back_to_static_when_free_limit_used(signing_key, tmp_path, monkeypatch):
    monkeypatch.setattr("percivalhq.scanner.docker_available", lambda: False)
    for _ in range(3):
        licensing.record_attack_scan()
    result = run_scan(tmp_path, live=True, offline=True)
    assert result.live == "limit"
    assert any("free attack scans" in n for n in result.notes)


def test_plan_command(signing_key, tmp_path, capsys):
    assert main(["plan", "--path", str(tmp_path)]) == 0
    assert "Plan: Free" in capsys.readouterr().out
