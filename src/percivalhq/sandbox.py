"""Throwaway Docker sandbox for the live probes.

The app is copied into a fresh container (no bind mount of your folder), every env value that could be a
secret is replaced with a canary (fake secret prefixed prcv_; plain flags, numbers and JSON lists are kept so
the app can still parse its settings), the port is published on 127.0.0.1 only, and the container
and copy are destroyed afterwards. Real keys never enter the sandbox.
"""

from __future__ import annotations

import hashlib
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
        if scheme.endswith("+srv"):  # SRV URIs take no port and need a host with at least three labels
            return f"{scheme}://{token}:{token}@{token}.db.invalid/{token}"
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


LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}
DB_SCHEMES = re.compile(r"^(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|mssql|sqlserver|amqp|cockroachdb)"
                        r"(?:\+\w+)?://", re.IGNORECASE)
DB_NAME_RE = re.compile(r"DATABASE|(?:^|_)DB(?:_|$)|MONGO|POSTGRES|(?:^|_)PG(?:_|$)|MYSQL|REDIS|SQL", re.IGNORECASE)


def _url_host(value: str) -> str:
    try:
        rest = value.split("://", 1)[1].split("/", 1)[0].split("?", 1)[0]
    except IndexError:
        return ""
    hostport = rest.rsplit("@", 1)[-1].split(",")[0]
    if hostport.startswith("["):
        return hostport[1:].split("]")[0]
    return hostport.split(":")[0].lower()


def is_local_database_url(value: str) -> bool:
    """A connection string to a database on this machine (a dev database, not a production credential)."""
    return bool(DB_SCHEMES.match(value)) and _url_host(value) in LOCAL_HOSTS


def _for_container(value: str) -> str:
    """Point localhost at the host machine, so the app in the sandbox reaches a database running on it."""
    return re.sub(r"(@|://|,)(localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)(?=[:/,?]|$)", r"\1host.docker.internal", value)


def build_canary_env(root: Path, keep: tuple[str, ...] | list[str] = (), container: bool = False
                     ) -> tuple[dict[str, str], dict[str, str]]:
    """Return (env for the app, canaries planted). Public non-secret values are kept as is.

    Kept unchanged too: connection strings to a database on this machine (localhost), so an app that needs its dev
    database can start, and any variable listed in [app] keep_env. In the container, localhost becomes the host."""
    env: dict[str, str] = {}
    canaries: dict[str, str] = {}
    keep_set = set(keep)
    fix = _for_container if container else (lambda v: v)
    for path in sorted(root.iterdir()):
        if not path.is_file() or not is_env_file(path) or path.name.endswith((".example", ".sample", ".template")):
            continue
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            m = ENV_LINE_RE.match(line)
            if not m:
                continue
            name, value = m.group(1), m.group(2).strip().strip("'\"")
            if name in keep_set or is_local_database_url(value):
                env[name] = fix(value)
                canaries.pop(name, None)
                continue
            prefix = next((p for p in PUBLIC_PREFIXES if name.startswith(p)), None)
            bare = name[len(prefix):] if prefix else name
            looks_secret = SECRET_NAME_RE.search(bare) and not PUBLIC_OK_RE.search(bare)
            if prefix and not looks_secret and not value.startswith(("sk_", "rk_", "sk-")):
                env[name] = value  # already public in the browser bundle, keeps the client working
                continue
            if not looks_secret and value.lower() in LOCAL_HOSTS and not SECRET_HINT_RE.search(name.upper()):
                env[name] = fix(value)  # DB_HOST=localhost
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


def database_note(canaries: dict[str, str]) -> str:
    """A hint when the app's database settings were replaced with fake values (it probably can't reach its data)."""
    names = sorted(n for n in canaries if DB_NAME_RE.search(n))
    if not names:
        return ""
    shown = ", ".join(names[:4])
    return (f"Your database settings ({shown}) were replaced with fake values, so the app could not reach its data "
            "and data routes may have shown only errors. To test with data, point them at a local or throwaway "
            f"database and list them in percival.toml: [app] keep_env = [\"{names[0]}\"]. Never use production.")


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
    callback_host: str = "host.docker.internal"  # how the container reaches Percival's SSRF listener

    def logs(self, tail: int = 60) -> str:
        proc = _docker("logs", "--tail", str(tail), self.container, check=False)
        return (proc.stdout + proc.stderr)[-6000:]


DEP_FILES = [
    "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb",
    "requirements.txt", "requirements-dev.txt", "pyproject.toml", "poetry.lock", "uv.lock", "Pipfile.lock",
    "prisma/schema.prisma",
]
SANDBOX_FLAGS = [
    # Only what package managers need to unpack files as root inside the container.
    "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER",
    "--cap-add", "SETUID", "--cap-add", "SETGID",
    "--security-opt", "no-new-privileges",
    "--memory", "3g", "--pids-limit", "1024",
]


def deps_fingerprint(root: Path, image: str, install: str) -> str:
    """Hash of everything that decides the installed dependencies. Code changes don't change it."""
    digest = hashlib.sha256(f"{image}\n{install}\n".encode())
    for name in DEP_FILES:
        path = root / name
        if path.is_file():
            digest.update(name.encode() + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()[:16]


def _project_id(root: Path) -> str:
    return hashlib.sha256(str(root).encode()).hexdigest()[:12]


def _copy_app(root: Path, dest: Path, env_text: str) -> None:
    shutil.copytree(root, dest, ignore=lambda d, names: [
        n for n in names if n in COPY_IGNORE or n == ENV_PREFIX or n.startswith(ENV_PREFIX + ".")
    ])
    # The app reads the same dotenv file names it expects, filled with canaries.
    for path in root.iterdir():
        if path.is_file() and is_env_file(path) and not path.name.endswith((".example", ".sample", ".template")):
            (dest / path.name).write_text(env_text, encoding="utf-8")


def _image_exists(tag: str) -> bool:
    return _docker("image", "inspect", tag, check=False).returncode == 0


def _build_deps_image(root: Path, app_copy: Path, env_file: Path, image: str, install: str, tag: str,
                      timeout: int, log) -> None:
    """Install dependencies once in a throwaway container and save the result as a local image.
    Later scans start from it and skip the install unless a manifest or lockfile changed."""
    name = f"percival-build-{uuid.uuid4().hex[:10]}"
    log(f"  installing dependencies in {image} (first run for this dependency set, cached afterwards)")
    try:
        _docker("create", "--name", name, "--label", "percivalhq=1", "--env-file", str(env_file),
                *SANDBOX_FLAGS, "-w", "/app", image, "sh", "-c", install, timeout=300)
        _docker("cp", f"{app_copy}/.", f"{name}:/app", timeout=300)
        _docker("start", name)
        try:
            code = _docker("wait", name, timeout=timeout).stdout.strip()
        except subprocess.TimeoutExpired as exc:
            raise SandboxError(f"Installing dependencies took longer than {timeout}s.") from exc
        if code != "0":
            logs = _docker("logs", "--tail", "40", name, check=False)
            raise SandboxError("Installing dependencies failed. Last log lines:\n" + (logs.stdout + logs.stderr)[-4000:])
        project = _project_id(root)
        _docker("commit", "--change", f"LABEL percivalhq.project={project}", name, tag, timeout=600)
        # Drop older dependency images of this project so the cache does not pile up.
        old = _docker("images", "-q", "--filter", f"label=percivalhq.project={project}", check=False).stdout.split()
        new_id = _docker("image", "inspect", "-f", "{{.Id}}", tag, check=False).stdout.strip()
        for image_id in set(old):
            if not new_id.endswith(image_id) and image_id not in new_id:
                _docker("rmi", image_id, check=False)
    finally:
        _docker("rm", "-f", "-v", name, check=False, timeout=120)


@contextmanager
def boot(root: Path, config: Config, log=print):
    """Boot the app in a sandbox and yield a Sandbox. Always destroys the container on exit.

    Dependencies are installed once per dependency set and kept as a local image
    (percivalhq-cache:<project>-<fingerprint>), so repeat scans only copy the code and start the app."""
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

    env, canaries = build_canary_env(root, config.keep_env, container=True)
    workdir = Path(tempfile.mkdtemp(prefix="percival-"))
    name = f"percival-{uuid.uuid4().hex[:10]}"
    host_port = _free_port()
    try:
        env_text = "".join(f"{k}={v}\n" for k, v in env.items())
        app_copy = workdir / "app"
        _copy_app(root, app_copy, env_text)
        env_file = workdir / "sandbox.env"
        env_file.write_text(env_text + f"PORT={port}\nHOST=0.0.0.0\nHOSTNAME=0.0.0.0\n", encoding="utf-8")

        run_image, command = image, start
        if install and install.strip() not in ("true", ":"):
            tag = f"percivalhq-cache:{_project_id(root)}-{deps_fingerprint(root, image, install)}"
            if _image_exists(tag):
                log("  reusing installed dependencies (no manifest or lockfile changed)")
            else:
                _build_deps_image(root, app_copy, env_file, image, install, tag, max(config.boot_timeout, 600), log)
            run_image = tag

        log(f"  starting {stack.framework or stack.kind} app (container {name})")
        _docker(
            "create", "--name", name,
            "--label", "percivalhq=1",
            "-p", f"127.0.0.1:{host_port}:{port}",
            "--add-host", "host.docker.internal:host-gateway",
            "--env-file", str(env_file),
            *SANDBOX_FLAGS,
            "-w", "/app", run_image, "sh", "-c", command,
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
            httpx.get(sandbox.url, timeout=3)
            return
        except httpx.HTTPError:
            pass
        if time.time() - last_note > 30:
            log("  waiting for the app to install and start…")
            last_note = time.time()
        time.sleep(0.5)
    raise SandboxError(f"The app did not answer on its port within {timeout}s. Last log lines:\n" + sandbox.logs())
