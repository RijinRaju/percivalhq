import json
import sys
import time

import httpx
import pytest

from percivalhq import licensing
from percivalhq.cli import main
from percivalhq.scanner import run_scan

ORG = "11111111-1111-1111-1111-111111111111"
DAY = 24 * 3600


@pytest.fixture(autouse=True)
def polar_org(monkeypatch):
    monkeypatch.setenv("PERCIVAL_POLAR_ORG", ORG)


class FakePolar:
    """Mimics Polar's public customer-portal licence API for one Launch key and one Pro key."""

    def __init__(self):
        self.calls = []
        self.revoked = set()
        self.activations = {}  # key -> (activation_id, conditions)
        self.down = False

    def _key(self, key):
        expires = None
        if key == "LAUNCH-1":
            expires = "2099-01-01T00:00:00Z"
        return {"id": "k-" + key, "benefit_id": "b", "key": key, "status": "granted", "expires_at": expires}

    def handler(self, request):
        if self.down:
            raise httpx.ConnectError("offline")
        body = json.loads(request.content)
        action = request.url.path.rsplit("/", 1)[-1]
        self.calls.append((action, body))
        assert body["organization_id"] == ORG
        key = body["key"]
        if key not in ("LAUNCH-1", "PRO-1") or key in self.revoked:
            return httpx.Response(404, json={"error": "ResourceNotFound", "detail": "License key not found"})
        if action == "activate":
            if key in self.activations:
                return httpx.Response(403, json={"error": "NotPermitted", "detail": "License key activation limit reached"})
            self.activations[key] = ("act-1", body.get("conditions"))
            return httpx.Response(200, json={"id": "act-1", "license_key": self._key(key)})
        if body.get("activation_id"):
            act = self.activations.get(key)
            if not act or act[0] != body["activation_id"] or act[1] != body.get("conditions"):
                return httpx.Response(404, json={"error": "ResourceNotFound", "detail": "activation mismatch"})
        return httpx.Response(200, json=self._key(key))

    def client(self):
        return httpx.Client(transport=httpx.MockTransport(self.handler))


@pytest.fixture
def polar():
    return FakePolar()


def test_free_plan_allows_three_attack_scans_a_month(tmp_path):
    for expected_left in (2, 1, 0):
        allowed, plan, message = licensing.check_attack_scan_allowed(tmp_path)
        assert allowed and plan.name == "free" and f"{expected_left} attack scans left" in message
        licensing.record_attack_scan()
    allowed, _, message = licensing.check_attack_scan_allowed(tmp_path)
    assert not allowed and "Launch Pass" in message


def test_launch_pass_locks_to_one_project(tmp_path, polar):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir(), b.mkdir()
    record = licensing.activate("LAUNCH-1", a, client=polar.client())
    assert record["plan"] == "launch" and record["activation_id"] == "act-1"
    assert polar.activations["LAUNCH-1"][1] == {"project_hash": licensing.project_hash(a)}
    assert licensing.current_plan(a, client=polar.client()).name == "launch"
    other = licensing.current_plan(b, client=polar.client())
    assert other.name == "free" and "different project" in other.note
    # A second machine or project cannot activate the same pass.
    with pytest.raises(licensing.LicenseError, match="another project"):
        licensing.activate("LAUNCH-1", b, client=polar.client())


def test_pro_needs_no_activation(tmp_path, polar):
    record = licensing.activate("PRO-1", tmp_path, client=polar.client())
    assert record["plan"] == "pro" and record["expires_at"] is None
    assert [c[0] for c in polar.calls] == ["validate"]
    assert licensing.check_attack_scan_allowed(tmp_path)[0]


def test_unknown_key_is_rejected(tmp_path, polar):
    with pytest.raises(licensing.LicenseError, match="does not recognise"):
        licensing.activate("NOPE", tmp_path, client=polar.client())
    assert licensing.load_license() is None


def test_cancelled_subscription_falls_back_to_free(tmp_path, polar):
    licensing.activate("PRO-1", tmp_path, client=polar.client())
    record = licensing.load_license()
    record["validated_at"] -= 2 * DAY
    licensing.save_license(record)
    polar.revoked.add("PRO-1")
    plan = licensing.current_plan(tmp_path, client=polar.client())
    assert plan.name == "free" and "no longer active" in plan.note
    assert licensing.load_license() is None


def test_offline_grace_is_seven_days(tmp_path, polar):
    licensing.activate("PRO-1", tmp_path, client=polar.client())
    polar.down = True
    record = licensing.load_license()
    record["validated_at"] = time.time() - 3 * DAY
    licensing.save_license(record)
    assert licensing.current_plan(tmp_path, client=polar.client()).name == "pro"
    record["validated_at"] = time.time() - 8 * DAY
    licensing.save_license(record)
    plan = licensing.current_plan(tmp_path, client=polar.client())
    assert plan.name == "free" and "7 days" in plan.note


def test_expired_launch_pass(tmp_path, polar):
    licensing.activate("LAUNCH-1", tmp_path, client=polar.client())
    record = licensing.load_license()
    record["expires_at"] = time.time() - 1
    licensing.save_license(record)
    plan = licensing.current_plan(tmp_path, online=False)
    assert plan.name == "free" and "expired" in plan.note


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no POSIX file modes; the file sits in the user profile")
def test_license_file_is_private(tmp_path, polar):
    licensing.activate("PRO-1", tmp_path, client=polar.client())
    assert (licensing.config_dir() / "license.json").stat().st_mode & 0o077 == 0


def test_scan_falls_back_to_static_when_free_limit_used(tmp_path, monkeypatch):
    monkeypatch.setattr("percivalhq.scanner.docker_available", lambda: False)
    for _ in range(3):
        licensing.record_attack_scan()
    result = run_scan(tmp_path, live=True, offline=True)
    assert result.live == "limit"
    assert any("free attack scans" in n for n in result.notes)


def test_plan_command(tmp_path, capsys):
    assert main(["plan", "--path", str(tmp_path)]) == 0
    assert "Plan: Free" in capsys.readouterr().out
