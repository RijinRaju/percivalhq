"""No-Docker mode: start the app the normal way (npm run dev, uvicorn ...) on 127.0.0.1 with fake keys.

Used when Docker is not installed or not running. The app runs as you, like `npm run dev` does, so this is
not isolation. What still holds:
- every key from your env files is replaced with a canary in the app's environment, and frameworks
  (Next.js, Vite, dotenv, python-dotenv) never let an env file override a variable that is already set;
- secret-looking variables inherited from your shell (OPENAI_API_KEY, AWS_SECRET_ACCESS_KEY ...) are removed;
- the probes only send GET requests, and the app is stopped (with its child processes) afterwards.
Your dependencies must already be installed: Percival does not run npm install or pip install on your machine.
"""

from __future__ import annotations

import os
import signal
import subprocess
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from percivalhq.project import Config, Stack, detect_stack
from percivalhq.sandbox import SECRET_HINT_RE, SandboxError, _free_port, build_canary_env

# Inherited variables a dev server legitimately needs even though the name matches SECRET_HINT_RE.
KEEP_INHERITED = {"PATH", "PATHEXT", "SSH_AUTH_SOCK", "XDG_RUNTIME_DIR", "USERPROFILE", "APPDATA", "LOCALAPPDATA"}


@dataclass
class LocalApp:
    url: str
    process: subprocess.Popen
    canaries: dict[str, str] = field(default_factory=dict)
    callback_host: str = "127.0.0.1"
    log_path: Path | None = None

    def logs(self, limit: int = 4000) -> str:
        if not self.log_path or not self.log_path.exists():
            return ""
        return self.log_path.read_text(encoding="utf-8", errors="replace")[-limit:]


def local_host(stack: Stack) -> str:
    """Loopback name the app binds to and the probes use.

    Next.js dev proxies requests internally to `localhost`. Bound to 127.0.0.1, that proxy fails on machines where
    localhost resolves to ::1 first (Windows), every page hangs with "Failed to proxy ... socket hang up", and the
    app never answers. Binding Next.js to `localhost` keeps it on loopback and lets the proxy reach it.
    """
    return "localhost" if stack.framework == "next" else "127.0.0.1"


def local_command(stack: Stack, config: Config, port: int) -> str:
    """The start command, bound to 127.0.0.1 on the given port."""
    if config.start:
        return config.start
    cmd = stack.start_cmd
    if stack.framework == "next":
        return cmd.replace("-- -H 0.0.0.0", f"-- -p {port} -H {local_host(stack)}")
    if stack.framework == "vite":
        return cmd.replace("-- --host 0.0.0.0", f"-- --port {port} --strictPort --host 127.0.0.1")
    if stack.framework in ("fastapi", "flask"):
        return cmd.replace("--host 0.0.0.0 --port 8000", f"--host 127.0.0.1 --port {port}")
    return cmd  # Express and friends read PORT from the environment


def missing_dependencies(root: Path, stack: Stack) -> str | None:
    if stack.kind == "node" and not (root / "node_modules").is_dir():
        install = stack.install_cmd.replace("corepack enable && ", "").replace(" ci", " install")
        return f"Dependencies are not installed. Run `{install}` in {root}, then scan again."
    return None


def _python_venv_bin(root: Path) -> Path | None:
    for name in (".venv", "venv", "env"):
        bindir = root / name / ("Scripts" if os.name == "nt" else "bin")
        if bindir.is_dir():
            return bindir
    return None


def app_environment(root: Path, stack: Stack, env: dict[str, str], port: int) -> dict[str, str]:
    base = {
        k: v for k, v in os.environ.items()
        if k.upper() in KEEP_INHERITED or not SECRET_HINT_RE.search(k.upper())
    }
    base.update(env)
    host = local_host(stack)
    base.update({"PORT": str(port), "HOST": host, "HOSTNAME": host, "BROWSER": "none",
                 "NEXT_TELEMETRY_DISABLED": "1", "PYTHONUNBUFFERED": "1"})
    base.setdefault("NODE_ENV", "development")
    if stack.kind == "python":
        bindir = _python_venv_bin(root)
        if bindir:
            base["PATH"] = str(bindir) + os.pathsep + base.get("PATH", "")
            base["VIRTUAL_ENV"] = str(bindir.parent)
    return base


def _stop(process: subprocess.Popen) -> None:
    if process.poll() is not None:
        return
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(process.pid)], capture_output=True, timeout=30)
        else:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
    except (OSError, subprocess.TimeoutExpired):
        process.kill()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


@contextmanager
def run_locally(root: Path, config: Config, log=print):
    """Start the app on this machine with canary env values and yield a LocalApp. Always stops it."""
    root = root.resolve()
    stack = detect_stack(root)
    if not (config.start or stack.start_cmd):
        raise SandboxError(
            "Could not tell how to start this app. Add [app] start = \"...\" and port to percival.toml, "
            "or run the app yourself and pass --url."
        )
    problem = missing_dependencies(root, stack)
    if problem and not config.start:
        raise SandboxError(problem)

    port = config.port or _free_port()
    command = local_command(stack, config, port)
    env, canaries = build_canary_env(root)
    log_file = tempfile.NamedTemporaryFile(prefix="percival-app-", suffix=".log", delete=False)
    log_path = Path(log_file.name)
    kwargs: dict = {}
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP  # type: ignore[attr-defined]
    else:
        kwargs["start_new_session"] = True
    log(f"  starting {stack.framework or stack.kind} app on this machine: {command}")
    process = subprocess.Popen(
        command, shell=True, cwd=root, env=app_environment(root, stack, env, port),
        stdout=log_file, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, **kwargs,
    )
    app = LocalApp(url=f"http://{local_host(stack)}:{port}", process=process, canaries=canaries, log_path=log_path)
    try:
        _wait_until_up(app, config.boot_timeout, log)
        yield app
    finally:
        _stop(process)
        log_file.close()
        try:
            log_path.unlink()
        except OSError:
            pass
        log("  app stopped")


def _wait_until_up(app: LocalApp, timeout: int, log) -> None:
    deadline = time.time() + timeout
    last_note = time.time()
    while time.time() < deadline:
        if app.process.poll() is not None:
            raise SandboxError("The app exited during start. Last log lines:\n" + app.logs())
        try:
            httpx.get(app.url, timeout=3)
            return
        except httpx.HTTPError:
            pass
        if time.time() - last_note > 20:
            log("  waiting for the app to start…")
            last_note = time.time()
        time.sleep(0.3)
    raise SandboxError(f"The app did not answer on {app.url} within {timeout}s. Last log lines:\n" + app.logs())
