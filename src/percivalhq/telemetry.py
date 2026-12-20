"""Anonymous usage counts and the optional email signup.

Why: PyPI download numbers are mostly mirrors, CI caches and bots. A count of machines that actually ran
a scan tells us how many real people use Percival.

What is sent, only after a command finishes:
  - a random install id made on this machine (not derived from anything about you or your project)
  - the command (scan, retest), whether it came from the CLI or a coding agent over MCP
  - Percival, Python and OS versions, whether it ran in CI, the stack kind (node / python) and framework name
  - how the attack scan ran (sandbox / local / url / static) and the number of findings per severity

Never sent: code, file names, paths, project names, URLs, the contents of findings, or environment values.
The analytics service sees the connection like any web request, but Percival sends no IP or host name.

Turn it off with `percivalhq telemetry off`, DO_NOT_TRACK=1 or PERCIVAL_TELEMETRY=0.
Events go to Umami Cloud, the same privacy-friendly, cookie-free analytics the website uses.
"""

from __future__ import annotations

import json
import os
import platform
import re
import sys
import threading
import uuid
from pathlib import Path

import httpx

from percivalhq import __version__

ENDPOINT = "https://gateway.umami.is/api/send"
# Umami website that receives CLI events. Public id, safe to ship.
WEBSITE_ID = "f9bb66a2-b641-4eef-b996-7d9be3f3c8c2"
HOSTNAME = "cli.percivalhq.dev"  # filter on this hostname in Umami to see only CLI usage
TIMEOUT = 2.0
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")
CI_VARS = ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "CIRCLECI", "JENKINS_URL", "TF_BUILD",
           "TEAMCITY_VERSION", "BITBUCKET_BUILD_NUMBER", "CODEBUILD_BUILD_ID", "VERCEL", "NETLIFY")
NOTICE = ("Percival sends anonymous usage counts (command, versions, number of findings; never code, paths or "
          "secrets) so we can tell real users from download bots. Turn off: `percivalhq telemetry off` "
          "or DO_NOT_TRACK=1.")

_pending: list[threading.Thread] = []


def config_dir() -> Path:
    base = os.environ.get("PERCIVAL_HOME")
    if base:
        return Path(base)
    xdg = os.environ.get("XDG_CONFIG_HOME")
    return Path(xdg) / "percival" if xdg else Path.home() / ".config" / "percival"


def _state_path() -> Path:
    return config_dir() / "telemetry.json"


def _load() -> dict:
    try:
        return json.loads(_state_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save(state: dict) -> None:
    path = _state_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(state, indent=2), encoding="utf-8")
        os.chmod(path, 0o600)
    except OSError:
        pass


def _falsy(value: str | None) -> bool:
    return (value or "").strip().lower() in ("0", "false", "off", "no")


def enabled() -> bool:
    if os.environ.get("DO_NOT_TRACK", "").strip() not in ("", "0", "false"):
        return False
    if _falsy(os.environ.get("PERCIVAL_TELEMETRY")):
        return False
    return _load().get("enabled", True)


def set_enabled(on: bool) -> None:
    state = _load()
    state["enabled"] = on
    state["notice_shown"] = True
    _save(state)


def install_id() -> str:
    state = _load()
    if not state.get("install_id"):
        state["install_id"] = uuid.uuid4().hex
        _save(state)
    return state["install_id"]


def in_ci() -> bool:
    return any(os.environ.get(v) for v in CI_VARS)


def notice_once(stream=None) -> None:
    """Tell the user about telemetry the first time it would send anything."""
    if not enabled():
        return
    state = _load()
    if state.get("notice_shown"):
        return
    state["notice_shown"] = True
    _save(state)
    try:
        print(NOTICE, file=stream or sys.stderr)
    except (OSError, ValueError):
        pass


def _send(body: dict) -> None:
    headers = {"User-Agent": f"Mozilla/5.0 ({platform.system() or 'Unknown'}) percivalhq/{__version__}",
               "Content-Type": "application/json"}
    try:
        httpx.post(os.environ.get("PERCIVAL_TELEMETRY_URL", ENDPOINT), json=body, headers=headers, timeout=TIMEOUT)
    except Exception:  # never let analytics break a scan
        pass


def _dispatch(body: dict, wait: bool) -> None:
    if wait:
        _send(body)
        return
    t = threading.Thread(target=_send, args=(body,), daemon=True)
    t.start()
    _pending.append(t)


def flush(timeout: float = TIMEOUT) -> None:
    """Give background sends a moment to finish before the process exits."""
    while _pending:
        _pending.pop().join(timeout)


def track(event: str, data: dict | None = None, via: str = "cli", wait: bool = False) -> bool:
    """Record one event. Returns False (and sends nothing) when telemetry is off."""
    if not enabled():
        return False
    props = {
        "version": __version__,
        "via": via,
        "os": platform.system().lower() or "unknown",
        "python": f"{sys.version_info.major}.{sys.version_info.minor}",
        "ci": in_ci(),
    }
    props.update({k: v for k, v in (data or {}).items() if v not in (None, "")})
    body = {"type": "event", "payload": {
        "website": WEBSITE_ID, "hostname": HOSTNAME, "url": f"/{via}/{event}", "name": event,
        "id": install_id(), "data": props,
    }}
    _dispatch(body, wait)
    return True


def scan_data(result, stack=None) -> dict:
    """Counts only: how the scan ran and how many findings per severity."""
    data = {"mode": result.live, "findings": len(result.findings)}
    for severity, n in result.summary()["by_severity"].items():
        data[severity] = n
    if stack is not None:
        data["stack"] = stack.kind
        data["framework"] = stack.framework
    return data


# ---- optional email signup -------------------------------------------------------------------------

def valid_email(email: str) -> bool:
    return bool(EMAIL_RE.match(email.strip())) and len(email) <= 254


def signed_up() -> str:
    return _load().get("email", "")


def signup(email: str) -> None:
    """Link an email to this install, so we can tell you about new checks and paid features.
    Sent even when anonymous counts are off, because you asked for it."""
    email = email.strip()
    if not valid_email(email):
        raise ValueError(f"{email!r} doesn't look like an email address.")
    state = _load()
    state["email"] = email
    state["signup_asked"] = True
    _save(state)
    body = {"type": "identify", "payload": {
        "website": WEBSITE_ID, "hostname": HOSTNAME, "url": "/cli/signup", "id": install_id(),
        "data": {"email": email, "version": __version__},
    }}
    _send(body)
    payload = dict(body["payload"], name="signup", data={"version": __version__})
    _send({"type": "event", "payload": payload})


def should_ask_signup(interactive: bool) -> bool:
    if not interactive or in_ci():
        return False
    state = _load()
    return not state.get("signup_asked") and not state.get("email")


def mark_signup_asked() -> None:
    state = _load()
    state["signup_asked"] = True
    _save(state)
