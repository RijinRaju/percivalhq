"""Throwaway Docker sandbox for the live probes.

The app is copied into a fresh container (no bind mount of your folder), every env value that could be a
secret is replaced with a canary (fake secret prefixed prcv_; plain flags, numbers and JSON lists are kept so
the app can still parse its settings), the port is published on 127.0.0.1 only, and the container
and copy are destroyed afterwards. Real keys never enter the sandbox.
"""

from __future__ import annotations

import json
import re
import secrets as _random
import shutil
import socket
import subprocess
import tempfile
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from percivalhq.checks.leaked_keys import JWT_RE, PATTERNS, PUBLIC_OK_RE, PUBLIC_PREFIXES, SECRET_NAME_RE
from percivalhq.project import ENV_PREFIX, SKIP_DIRS, Config, detect_stack, is_env_file

ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
COPY_IGNORE = SKIP_DIRS | {".next", "dist", "build", "out"}
# Names that may hold a credential even when the value looks harmless; their values are always replaced.
SECRET_HINT_RE = re.compile(r"KEY|TOKEN|SECRET|PASS|PWD|AUTH|CREDENTIAL|PRIVATE|SALT|SIGN|CERT|DSN|URL|URI|CONN")
SECRET_SUFFIX_RE = re.compile(r"(?:KEY|TOKEN|SECRET|PASS|PASSWORD|PWD|PIN|CODE|OTP)$")
BOOL_RE = re.compile(r"^(?:true|false|yes|no|on|off)$", re.IGNORECASE)
SHORT_NUMBER_RE = re.compile(r"^-?\d{1,6}(?:\.\d+)?$")
# Keep the shape of well-known keys so SDKs accept the format, but always as invalid test-mode values.
SHAPE_PREFIXES = [
    ("sk_live_", "sk_test_"), ("sk_test_", "sk_test_"), ("rk_live_", "rk_test_"), ("pk_live_", "pk_test_"),
    ("pk_test_", "pk_test_"), ("whsec_", "whsec_"), ("sk-ant-", "sk-ant-"), ("sk-proj-", "sk-proj-"),
    ("sk-", "sk-"), ("ghp_", "ghp_"), ("re_", "re_"),
]


class SandboxError(RuntimeError):
    pass


def docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def canary_value(name: str, original: str) -> str:
    token = f"prcv_{_random.token_hex(10)}"
    for real, fake in SHAPE_PREFIXES:
        if original.startswith(real):
            return f"{fake}{token}"
    if re.match(r"^[a-z][a-z0-9+.-]*://", original):  # connection strings and URLs
        scheme = original.split("://", 1)[0]
        return f"{scheme}://{token}:{token}@{token}.invalid:5432/{token}"
    return token


def is_plain_setting(name: str, value: str) -> bool:
    """True for config values that cannot be a credential: flags, numbers and JSON lists such as CORS origins.

    Replacing these with a canary breaks apps that parse them (pydantic-settings fails on `ALLOWED_ORIGINS=prcv_...`
    for a list[str] field), so the sandbox keeps them. Anything whose name or value hints at a secret is still replaced.
    """
    upper = name.upper()
    if BOOL_RE.match(value):
        return True  # a flag carries no secret, whatever its name
    if SHORT_NUMBER_RE.match(value):
        # Durations, ports and counts (ACCESS_TOKEN_EXPIRE_MINUTES=60). A number named like a key or PIN is replaced.
        return not SECRET_SUFFIX_RE.search(upper)
    if SECRET_HINT_RE.search(upper):
        return False
    if any(p.search(value) for _, _, p, _ in PATTERNS) or JWT_RE.search(value):
        return False
    if value[:1] in "[{":
        try:
            json.loads(value)
        except ValueError:
            return False
        return "@" not in value  # no user:pass@host inside
    return False


def build_canary_env(root: Path) -> tuple[dict[str, str], dict[str, str]]:
    """Return (env for the sandbox, canaries planted). Public non-secret values are kept as is."""
    env: dict[str, str] = {}
    canaries: dict[str, str] = {}
    for path in sorted(root.iterdir()):
        if not path.is_file() or not is_env_file(path) or path.name.endswith((".example", ".sample", ".template")):
            continue
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            m = ENV_LINE_RE.match(line)
            if not m:
                continue
            name, value = m.group(1), m.group(2).strip().strip("'\"")
            prefix = next((p for p in PUBLIC_PREFIXES if name.startswith(p)), None)
            bare = name[len(prefix):] if prefix else name
            looks_secret = SECRET_NAME_RE.search(bare) and not PUBLIC_OK_RE.search(bare)
            if prefix and not looks_secret and not value.startswith(("sk_", "rk_", "sk-")):
                env[name] = value  # already public in the browser bundle, keeps the client working
                continue
            if not looks_secret and is_plain_setting(name, value):
                env[name] = value  # a flag, number or list the app must be able to parse
                continue
            if name in canaries:
                continue
            fake = canary_value(name, value)
            env[name] = fake
            canaries[name] = fake
    return env, canaries


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _docker(*args: str, timeout: int = 600, check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise SandboxError(f"docker {args[0]} failed: {proc.stderr.strip()[-800:]}")
    return proc


@dataclass
class Sandbox:
    url: str
    container: str
    canaries: dict[str, str] = field(default_factory=dict)

    def logs(self, tail: int = 60) -> str:
        proc = _docker("logs", "--tail", str(tail), self.container, check=False)
        return (proc.stdout + proc.stderr)[-6000:]


@contextmanager
def boot(root: Path, config: Config, log=print):
    """Boot the app in a sandbox and yield a Sandbox. Always destroys it on exit."""
    root = root.resolve()
    stack = detect_stack(root)
    start = config.start or stack.start_cmd
    install = config.install or stack.install_cmd
    port = config.port or stack.port
    image = config.image or {"node": "node:22-slim", "python": "python:3.12-slim"}.get(stack.kind, "")
    if not start or not image:
        raise SandboxError(
            "Could not tell how to start this app. Add [app] start = \"...\" and port to percival.toml, "
            "or run the app yourself and pass --url."
        )

    env, canaries = build_canary_env(root)
    workdir = Path(tempfile.mkdtemp(prefix="percival-"))
    name = f"percival-{uuid.uuid4().hex[:10]}"
    host_port = _free_port()
    try:
        app_copy = workdir / "app"
        shutil.copytree(root, app_copy, ignore=lambda d, names: [
            n for n in names if n in COPY_IGNORE or n == ENV_PREFIX or n.startswith(ENV_PREFIX + ".")
        ])
        # The app reads the same dotenv file names it expects, filled with canaries.
        env_text = "".join(f"{k}={v}\n" for k, v in env.items())
        for path in root.iterdir():
            if path.is_file() and is_env_file(path) and not path.name.endswith((".example", ".sample", ".template")):
                (app_copy / path.name).write_text(env_text, encoding="utf-8")
        env_file = workdir / "sandbox.env"
        env_file.write_text(env_text + f"PORT={port}\nHOST=0.0.0.0\nHOSTNAME=0.0.0.0\n", encoding="utf-8")

        log(f"  booting {stack.framework or stack.kind} app in {image} (container {name})")
        _docker(
            "create", "--name", name,
            "--label", "percivalhq=1",
            "-p", f"127.0.0.1:{host_port}:{port}",
            "--env-file", str(env_file),
            # Only what package managers need to unpack files as root inside the container.
            "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER",
            "--cap-add", "SETUID", "--cap-add", "SETGID",
            "--security-opt", "no-new-privileges",
            "--memory", "3g", "--pids-limit", "1024",
            "-w", "/app", image, "sh", "-c", f"{install} && {start}",
            timeout=300,
        )
        _docker("cp", f"{app_copy}/.", f"{name}:/app", timeout=300)
        _docker("start", name)
        url = f"http://127.0.0.1:{host_port}"
        sandbox = Sandbox(url=url, container=name, canaries=canaries)
        _wait_until_up(sandbox, config.boot_timeout, log)
        yield sandbox
    finally:
        _docker("rm", "-f", "-v", name, check=False, timeout=120)
        shutil.rmtree(workdir, ignore_errors=True)
        log("  sandbox destroyed")


def _wait_until_up(sandbox: Sandbox, timeout: int, log) -> None:
    deadline = time.time() + timeout
    last_note = 0.0
    while time.time() < deadline:
        state = _docker("inspect", "-f", "{{.State.Running}}", sandbox.container, check=False).stdout.strip()
        if state == "false":
            raise SandboxError("The app exited during boot. Last log lines:\n" + sandbox.logs())
        try:
            httpx.get(sandbox.url, timeout=5)
            return
        except httpx.HTTPError:
            pass
        if time.time() - last_note > 30:
            log("  waiting for the app to install and start…")
            last_note = time.time()
        time.sleep(2)
    raise SandboxError(f"The app did not answer on its port within {timeout}s. Last log lines:\n" + sandbox.logs())
