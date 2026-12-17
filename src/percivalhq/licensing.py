"""Plans and offline licence checks.

Free:        static checks always; 3 attack scans (sandbox or --url) per calendar month, counted locally.
Launch Pass: signed token, expires 14 days after purchase, locked to one project (project_hash).
Pro:         signed token, expires at billing_period_end + 7 days grace; refreshed weekly in the background.

Tokens are `<base64url(payload json)>.<base64url(Ed25519 signature)>` and are verified offline with the
public key below. Only the licence server holds the private key. Retests never count toward the limit.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# Ed25519 public key (raw 32 bytes, base64url). Empty until the production key pair is generated;
# while empty, no paid token verifies and everyone gets the Free plan.
PUBLIC_KEY_B64 = ""
API_BASE = os.environ.get("PERCIVAL_API", "https://api.percivalhq.dev")
FREE_ATTACK_SCANS_PER_MONTH = 3
REFRESH_EVERY_SECONDS = 7 * 24 * 3600
UPGRADE_URL = "https://percivalhq.dev/#pricing"


def config_dir() -> Path:
    base = os.environ.get("PERCIVAL_HOME")
    if base:
        return Path(base)
    xdg = os.environ.get("XDG_CONFIG_HOME")
    return Path(xdg) / "percival" if xdg else Path.home() / ".config" / "percival"


def _b64d(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def _public_key() -> Ed25519PublicKey | None:
    raw = os.environ.get("PERCIVAL_LICENSE_PUBKEY") or PUBLIC_KEY_B64
    if not raw:
        return None
    return Ed25519PublicKey.from_public_bytes(_b64d(raw))


class LicenseError(ValueError):
    pass


def verify_token(token: str, now: float | None = None) -> dict:
    """Return the payload of a valid, unexpired token, or raise LicenseError."""
    key = _public_key()
    if key is None:
        raise LicenseError("This build has no licence key configured.")
    try:
        body, sig = token.strip().split(".")
        key.verify(_b64d(sig), body.encode())
        payload = json.loads(_b64d(body))
    except (ValueError, InvalidSignature, json.JSONDecodeError) as exc:
        raise LicenseError("Licence token is not valid.") from exc
    if payload.get("plan") not in ("launch", "pro"):
        raise LicenseError("Licence token has an unknown plan.")
    if float(payload.get("exp", 0)) < (now or time.time()):
        raise LicenseError("Licence token has expired.")
    return payload


def project_hash(root: Path) -> str:
    """Stable id for a project that reveals nothing about it: the hash of its first git commit,
    or of its folder path when it is not a git repo. Computed locally; only the hash is ever shared."""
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


# --- local state -------------------------------------------------------------

def _token_path() -> Path:
    return config_dir() / "license.token"


def _usage_path() -> Path:
    return config_dir() / "usage.json"


def save_token(token: str) -> None:
    path = _token_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(token.strip() + "\n")
    path.chmod(0o600)


def load_token() -> str | None:
    path = _token_path()
    return path.read_text().strip() if path.exists() else None


def _month() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m")


def attack_scans_used() -> int:
    try:
        data = json.loads(_usage_path().read_text())
    except (OSError, json.JSONDecodeError):
        return 0
    return int(data.get(_month(), 0))


def record_attack_scan() -> None:
    path = _usage_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        data = {}
    month = _month()
    data = {month: int(data.get(month, 0)) + 1}  # keep only the current month
    path.write_text(json.dumps(data))


# --- plan resolution -----------------------------------------------------------

@dataclass
class Plan:
    name: str  # free | launch | pro
    expires_at: float | None = None
    project_hash: str | None = None
    note: str = ""

    @property
    def unlimited(self) -> bool:
        return self.name in ("launch", "pro")


def current_plan(root: Path, refresh: bool = True) -> Plan:
    token = load_token()
    if not token:
        return Plan("free")
    if refresh:
        token = maybe_refresh(token) or token
    try:
        payload = verify_token(token)
    except LicenseError as exc:
        return Plan("free", note=f"{exc} Using the Free plan.")
    if payload["plan"] == "launch":
        locked = payload.get("project_hash")
        if locked and locked != project_hash(root):
            return Plan("free", note="Your Launch Pass is locked to a different project. Using the Free plan here.")
    return Plan(payload["plan"], float(payload["exp"]), payload.get("project_hash"))


def check_attack_scan_allowed(root: Path) -> tuple[bool, Plan, str]:
    """Decide whether an attack scan may run. Returns (allowed, plan, message)."""
    plan = current_plan(root)
    if plan.unlimited:
        return True, plan, plan.note
    used = attack_scans_used()
    if used < FREE_ATTACK_SCANS_PER_MONTH:
        left = FREE_ATTACK_SCANS_PER_MONTH - used - 1
        return True, plan, (plan.note + " " if plan.note else "") + f"Free plan: {left} attack scans left this month."
    return False, plan, (
        (plan.note + " " if plan.note else "")
        + f"You've used the {FREE_ATTACK_SCANS_PER_MONTH} free attack scans this month, so only the static checks "
        f"ran. Get unlimited scans with a $9 Launch Pass or Pro: {UPGRADE_URL}"
    )


# --- talking to the licence server -------------------------------------------

def activate(key_or_token: str, root: Path, client: httpx.Client | None = None) -> dict:
    """Accept a signed token directly, or exchange a purchase licence key for one."""
    value = key_or_token.strip()
    if value.count(".") == 1 and len(value) > 80:
        payload = verify_token(value)
        save_token(value)
        return payload
    own = client is None
    client = client or httpx.Client(timeout=15)
    try:
        resp = client.post(f"{API_BASE}/api/license/activate",
                           json={"license_key": value, "project_hash": project_hash(root)})
    except httpx.HTTPError as exc:
        raise LicenseError(f"Could not reach the licence server: {exc}") from exc
    finally:
        if own:
            client.close()
    if resp.status_code != 200:
        try:
            message = resp.json().get("error", resp.text)
        except ValueError:
            message = resp.text
        raise LicenseError(f"Activation failed: {message}")
    token = resp.json()["token"]
    payload = verify_token(token)
    save_token(token)
    return payload


def maybe_refresh(token: str, client: httpx.Client | None = None) -> str | None:
    """Pro tokens: at most once a week, ask the server for a fresh token. Never raises."""
    try:
        body = json.loads(_b64d(token.split(".")[0]))
    except (ValueError, IndexError, json.JSONDecodeError):
        return None
    if body.get("plan") != "pro" or time.time() - float(body.get("iat", 0)) < REFRESH_EVERY_SECONDS:
        return None
    if os.environ.get("PERCIVAL_OFFLINE") == "1":
        return None
    own = client is None
    client = client or httpx.Client(timeout=5)
    try:
        resp = client.post(f"{API_BASE}/api/license/refresh", json={"token": token})
        if resp.status_code != 200:
            return None
        fresh = resp.json()["token"]
        verify_token(fresh)
        save_token(fresh)
        return fresh
    except (httpx.HTTPError, LicenseError, KeyError, ValueError):
        return None
    finally:
        if own:
            client.close()
