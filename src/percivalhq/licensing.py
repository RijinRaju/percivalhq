"""Plans and licence keys, sold and issued by Polar (polar.sh). No Percival server is involved.

Free:        static checks and retests always; 3 attack scans (sandbox or --url) per calendar month,
             counted on this machine.
Launch Pass: $9 one-time. Polar key that expires 14 days after purchase, with one activation, which
             Percival locks to this project's hash.
Pro:         $12/mo or $99/yr. Polar key with no expiry date; Polar revokes it when the subscription ends.

The CLI talks to Polar's public customer-portal licence API (no secret token needed). It re-checks the
key at most once a day and keeps working offline for up to 7 days after the last successful check.
Only the licence key and a hash of the project are sent; never code or paths.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import httpx

# Public identifiers from the Polar dashboard (safe to ship). Overridable for testing against
# Polar's sandbox with PERCIVAL_POLAR_API=https://sandbox-api.polar.sh and PERCIVAL_POLAR_ORG=<id>.
POLAR_ORGANIZATION_ID = "1ba47509-bd46-4f5e-8c32-300a47b3e7c2"
POLAR_LAUNCH_BENEFIT_ID = "b5563e29-4504-4560-b630-0c78aeb12a62"  # if empty, a key with an expiry date counts as Launch
POLAR_PRO_BENEFIT_ID = "4bea0f6b-9332-4c8a-b97a-ba855140df8c"
FREE_ATTACK_SCANS_PER_MONTH = 3
REVALIDATE_AFTER = 24 * 3600
OFFLINE_GRACE = 7 * 24 * 3600
UPGRADE_URL = "https://percivalhq.dev/#pricing"


class LicenseError(ValueError):
    pass


def _api() -> str:
    return os.environ.get("PERCIVAL_POLAR_API", "https://api.polar.sh").rstrip("/")


def _org() -> str:
    org = os.environ.get("PERCIVAL_POLAR_ORG") or POLAR_ORGANIZATION_ID
    if not org:
        raise LicenseError("Paid plans are not open yet in this version of Percival.")
    return org


def config_dir() -> Path:
    base = os.environ.get("PERCIVAL_HOME")
    if base:
        return Path(base)
    xdg = os.environ.get("XDG_CONFIG_HOME")
    return Path(xdg) / "percival" if xdg else Path.home() / ".config" / "percival"


def project_hash(root: Path) -> str:
    """Stable id for a project that reveals nothing about it: the hash of its first git commit,
    or of its folder path when it is not a git repo. Only this hash is ever sent."""
    ident = ""
    try:
        out = subprocess.run(["git", "rev-list", "--max-parents=0", "HEAD"], cwd=root,
                             capture_output=True, text=True, timeout=10)
        if out.returncode == 0 and out.stdout.strip():
            ident = "git:" + sorted(out.stdout.split())[0]
    except (OSError, subprocess.TimeoutExpired):
        pass
    if not ident:
        ident = "path:" + str(root.resolve())
    return hashlib.sha256(f"percival:{ident}".encode()).hexdigest()[:32]


def _parse_time(value: str | None) -> float | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def plan_for(key_info: dict) -> str:
    benefit = key_info.get("benefit_id")
    launch_id = os.environ.get("PERCIVAL_POLAR_LAUNCH_BENEFIT") or POLAR_LAUNCH_BENEFIT_ID
    pro_id = os.environ.get("PERCIVAL_POLAR_PRO_BENEFIT") or POLAR_PRO_BENEFIT_ID
    if launch_id and benefit == launch_id:
        return "launch"
    if pro_id and benefit == pro_id:
        return "pro"
    return "launch" if key_info.get("expires_at") else "pro"


# --- local state -------------------------------------------------------------

def _license_path() -> Path:
    return config_dir() / "license.json"


def _usage_path() -> Path:
    return config_dir() / "usage.json"


def save_license(data: dict) -> None:
    path = _license_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)


def load_license() -> dict | None:
    try:
        return json.loads(_license_path().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def remove_license() -> None:
    _license_path().unlink(missing_ok=True)


def _month() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m")


def attack_scans_used() -> int:
    try:
        data = json.loads(_usage_path().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return 0
    return int(data.get(_month(), 0))


def record_attack_scan() -> None:
    path = _usage_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        data = {}
    month = _month()
    path.write_text(json.dumps({month: int(data.get(month, 0)) + 1}), encoding="utf-8")  # keep only this month


# --- Polar calls -------------------------------------------------------------

def _post(client: httpx.Client, path: str, body: dict) -> httpx.Response:
    try:
        return client.post(f"{_api()}/v1/customer-portal/license-keys/{path}", json=body)
    except httpx.HTTPError as exc:
        raise ConnectionError(str(exc)) from exc


def _error(resp: httpx.Response) -> str:
    try:
        return str(resp.json().get("detail", resp.text))
    except ValueError:
        return resp.text


def activate(key: str, root: Path, client: httpx.Client | None = None) -> dict:
    """Check a purchase key with Polar, lock a Launch Pass to this project, and save it."""
    key = key.strip()
    own = client is None
    client = client or httpx.Client(timeout=15)
    try:
        org = _org()
        resp = _post(client, "validate", {"key": key, "organization_id": org})
        if resp.status_code == 404:
            raise LicenseError("Polar does not recognise this key, or it has expired or been revoked.")
        if resp.status_code != 200:
            raise LicenseError(f"Polar refused the key: {_error(resp)}")
        info = resp.json()
        plan = plan_for(info)
        record = {
            "key": key,
            "plan": plan,
            "expires_at": _parse_time(info.get("expires_at")),
            "validated_at": time.time(),
            "activation_id": None,
            "project_hash": None,
        }
        if plan == "launch":
            phash = project_hash(root)
            act = _post(client, "activate", {
                "key": key, "organization_id": org, "label": f"project {phash[:8]}",
                "conditions": {"project_hash": phash},
            })
            if act.status_code == 403:
                raise LicenseError(
                    "This Launch Pass is already used on another project (one project per pass). "
                    f"Polar says: {_error(act)}"
                )
            if act.status_code != 200:
                raise LicenseError(f"Polar refused the activation: {_error(act)}")
            record["activation_id"] = act.json()["id"]
            record["project_hash"] = phash
        save_license(record)
        return record
    except ConnectionError as exc:
        raise LicenseError(f"Could not reach Polar to check the key: {exc}") from exc
    finally:
        if own:
            client.close()


def revalidate(record: dict, client: httpx.Client | None = None) -> dict | None:
    """Re-check a saved key with Polar. Returns the updated record, None if Polar says it is no longer
    valid, and the unchanged record if Polar cannot be reached."""
    body = {"key": record["key"], "organization_id": _org()}
    if record.get("activation_id"):
        body["activation_id"] = record["activation_id"]
        body["conditions"] = {"project_hash": record["project_hash"]}
    own = client is None
    client = client or httpx.Client(timeout=8)
    try:
        resp = _post(client, "validate", body)
    except ConnectionError:
        return record
    finally:
        if own:
            client.close()
    if resp.status_code == 404:
        return None
    if resp.status_code != 200:
        return record
    info = resp.json()
    record = {**record, "expires_at": _parse_time(info.get("expires_at")), "validated_at": time.time(),
              "plan": plan_for(info)}
    save_license(record)
    return record


# --- plan resolution -----------------------------------------------------------

@dataclass
class Plan:
    name: str  # free | launch | pro
    expires_at: float | None = None
    note: str = ""

    @property
    def unlimited(self) -> bool:
        return self.name in ("launch", "pro")


def current_plan(root: Path, online: bool = True, client: httpx.Client | None = None) -> Plan:
    record = load_license()
    if not record:
        return Plan("free")
    now = time.time()
    if online and os.environ.get("PERCIVAL_OFFLINE") != "1" and now - record.get("validated_at", 0) > REVALIDATE_AFTER:
        try:
            updated = revalidate(record, client)
        except LicenseError:
            updated = record
        if updated is None:
            remove_license()
            return Plan("free", note="Your licence is no longer active (expired, refunded or cancelled). "
                                     "Using the Free plan.")
        record = updated
    if record.get("expires_at") and record["expires_at"] < now:
        return Plan("free", note="Your Launch Pass has expired. Using the Free plan.")
    if now - record.get("validated_at", 0) > OFFLINE_GRACE:
        return Plan("free", note="Percival could not check your licence for 7 days. Connect to the internet "
                                 "once to restore your plan.")
    if record["plan"] == "launch" and record.get("project_hash") != project_hash(root):
        return Plan("free", note="Your Launch Pass is for a different project. Using the Free plan here.")
    return Plan(record["plan"], record.get("expires_at"))


def check_attack_scan_allowed(root: Path) -> tuple[bool, Plan, str]:
    """Decide whether an attack scan may run. Returns (allowed, plan, message)."""
    plan = current_plan(root)
    if plan.unlimited:
        return True, plan, plan.note
    prefix = plan.note + " " if plan.note else ""
    used = attack_scans_used()
    if used < FREE_ATTACK_SCANS_PER_MONTH:
        left = FREE_ATTACK_SCANS_PER_MONTH - used - 1
        return True, plan, prefix + f"Free plan: {left} attack scans left this month."
    return False, plan, prefix + (
        f"You've used the {FREE_ATTACK_SCANS_PER_MONTH} free attack scans this month, so only the static checks "
        f"ran. Get unlimited scans with a $9 Launch Pass or Pro: {UPGRADE_URL}"
    )
