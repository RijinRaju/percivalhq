"""Project layout: file walking, stack detection, API route discovery and percival.toml."""

from __future__ import annotations

import json
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

SKIP_DIRS = {
    "node_modules", ".git", ".venv", "venv", "env", "__pycache__", ".percival", ".turbo",
    ".vercel", ".cache", "coverage", ".pytest_cache", ".mypy_cache", ".svelte-kit",
}
# Built client output: anything here is shipped to every visitor's browser.
CLIENT_BUILD_DIRS = [".next/static", "dist", "build", "out", "public"]
SOURCE_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".vue", ".svelte", ".json", ".html"}
ENV_PREFIX = "." + "env"  # dotenv files: .env, .env.local, .env.production ...
MAX_FILE_BYTES = 3_000_000


def is_env_file(path: Path) -> bool:
    return path.name == ENV_PREFIX or path.name.startswith(ENV_PREFIX + ".")


def iter_files(root: Path, include_build: bool = True):
    """Yield project files worth scanning, skipping dependencies and VCS data.

    Uses os.walk and prunes skipped folders before descending, so node_modules and virtualenvs
    (often 100k+ files) are never listed at all."""
    root_str = str(root)
    for dirpath, dirnames, filenames in os.walk(root_str):
        rel_dir = os.path.relpath(dirpath, root_str).replace(os.sep, "/")
        rel_dir = "" if rel_dir == "." else rel_dir
        keep = []
        for d in dirnames:
            if d in SKIP_DIRS:
                continue
            rel = f"{rel_dir}/{d}" if rel_dir else d
            if rel == ".next" and not include_build:
                continue
            if rel.startswith(".next/") and not (rel == ".next/static" or rel.startswith(".next/static/")):
                continue  # server bundles and caches are not shipped to the browser
            keep.append(d)
        dirnames[:] = keep
        if rel_dir == ".next":
            continue
        for name in filenames:
            path = Path(dirpath) / name
            if path.suffix not in SOURCE_EXTS and not is_env_file(path):
                continue
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield path


def is_client_file(root: Path, path: Path) -> bool:
    """True if the file ends up in the browser (build output or a client component)."""
    rel = path.relative_to(root).as_posix()
    if any(rel == d or rel.startswith(d + "/") for d in CLIENT_BUILD_DIRS):
        return True
    if path.suffix in {".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte"}:
        try:
            head = path.read_text(encoding="utf-8", errors="ignore")[:200]
        except OSError:
            return False
        if re.match(r"\s*['\"]use client['\"]", head):
            return True
        if path.suffix in {".vue", ".svelte"}:
            return True
    return False


@dataclass
class Stack:
    kind: str  # node | python | unknown
    framework: str = ""
    start_cmd: str = ""
    install_cmd: str = ""
    port: int = 3000


def detect_stack(root: Path) -> Stack:
    pkg = root / "package.json"
    if pkg.exists():
        try:
            data = json.loads(pkg.read_text(encoding="utf-8-sig"))
        except json.JSONDecodeError:
            data = {}
        deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
        scripts = data.get("scripts", {})
        framework = next((f for f in ("next", "vite", "express", "fastify", "hono", "react-scripts") if f in deps), "")
        port = {"vite": 5173}.get(framework, 3000)
        if (root / "pnpm-lock.yaml").exists():
            install, runner = "corepack enable && pnpm install --frozen-lockfile", "pnpm"
        elif (root / "yarn.lock").exists():
            install, runner = "corepack enable && yarn install --frozen-lockfile", "yarn"
        elif (root / "package-lock.json").exists():
            install, runner = "npm ci", "npm run"
        else:
            install, runner = "npm install", "npm run"
        if "dev" in scripts:
            start = f"{runner} dev"
        elif "start" in scripts:
            start = f"{runner} start"
        else:
            start = "node index.js"
        if framework == "vite":
            start += " -- --host 0.0.0.0"
        elif framework == "next":
            start += " -- -H 0.0.0.0"
        return Stack("node", framework, start, install, port)

    reqs = root / "requirements.txt"
    pyproject = root / "pyproject.toml"
    if reqs.exists() or pyproject.exists():
        text = (reqs.read_text(encoding="utf-8") if reqs.exists() else "") + (pyproject.read_text(encoding="utf-8") if pyproject.exists() else "")
        lowered = text.lower()
        framework = "fastapi" if "fastapi" in lowered else ("flask" if "flask" in lowered else "")
        install = "pip install -r requirements.txt" if reqs.exists() else "pip install ."
        module = _guess_app_module(root)
        if framework == "fastapi":
            start = f"uvicorn {module}:app --host 0.0.0.0 --port 8000"
        elif framework == "flask":
            start = f"flask --app {module} run --host 0.0.0.0 --port 8000"
        else:
            start = "python main.py"
        return Stack("python", framework, start, install, 8000)
    return Stack("unknown")


MANIFESTS = ("package.json", "requirements.txt", "pyproject.toml")


def nested_apps(root: Path) -> list[str]:
    """Subfolders holding an app when the root holds none (a backend/ + frontend/ monorepo), else []."""
    if any((root / m).exists() for m in MANIFESTS):
        return []
    found = []
    for sub in sorted(root.iterdir()):
        if sub.is_dir() and sub.name not in SKIP_DIRS and not sub.name.startswith("."):
            if any((sub / m).exists() for m in MANIFESTS):
                found.append(sub.name)
    return found


def _guess_app_module(root: Path) -> str:
    for candidate in ("main.py", "app.py", "app/main.py", "src/main.py", "api/main.py"):
        if (root / candidate).exists():
            return candidate[:-3].replace("/", ".")
    return "main"


# --- route discovery -------------------------------------------------------

_EXPRESS_RE = re.compile(r"\b(?:app|router|server|api)\.(get|post|put|patch|delete)\(\s*['\"`](/[^'\"`]*)")
_FASTAPI_RE = re.compile(r"@\w+\.(get|post|put|patch|delete|api_route|route)\(\s*['\"](/[^'\"]*)['\"]([^)]*)\)?")


def discover_routes(root: Path) -> list[str]:
    """Best-effort list of GET-able API paths, with dynamic segments kept as {param}."""
    routes: set[str] = set()
    for base in ("app", "src/app"):
        app_dir = root / base
        if app_dir.is_dir():
            for f in app_dir.rglob("route.*"):
                if any(p in SKIP_DIRS for p in f.parts):
                    continue
                routes.add(_next_path(f.parent.relative_to(app_dir).as_posix()))
    for base in ("pages/api", "src/pages/api"):
        api_dir = root / base
        if api_dir.is_dir():
            for f in api_dir.rglob("*.[jt]s*"):
                rel = f.relative_to(api_dir).with_suffix("").as_posix()
                rel = re.sub(r"(^|/)index$", "", rel)
                routes.add(_next_path(f"api/{rel}".rstrip("/")))
    for f in iter_files(root, include_build=False):
        if f.suffix not in {".js", ".ts", ".mjs", ".cjs", ".py"}:
            continue
        rel = f.relative_to(root).as_posix()
        if any(rel.startswith(d + "/") for d in CLIENT_BUILD_DIRS):
            continue
        text = f.read_text(encoding="utf-8", errors="ignore")
        pattern = _FASTAPI_RE if f.suffix == ".py" else _EXPRESS_RE
        for found in pattern.findall(text):
            method, path = found[0], found[1]
            rest = found[2] if len(found) > 2 else ""
            if method == "route" and "methods" in rest and "GET" not in rest:
                continue
            if method in ("get", "api_route", "route"):
                routes.add(_flask_path(re.sub(r":(\w+)", r"{\1}", path)))
    return sorted(r for r in routes if r)


def _flask_path(path: str) -> str:
    return re.sub(r"<(?:\w+:)?(\w+)>", r"{\1}", path)  # Flask <int:id> -> {id}


# --- query parameter discovery ---------------------------------------------

_JS_PARAM_RES = [
    re.compile(r"\b(?:req|request|ctx\.request|c\.req)\.query\.(\w+)"),
    re.compile(r"\b(?:req|request|ctx\.request)\.query\[\s*['\"](\w+)['\"]"),
    re.compile(r"\bsearchParams\.get\(\s*['\"](\w+)['\"]"),
    re.compile(r"\bc\.req\.query\(\s*['\"](\w+)['\"]"),
    re.compile(r"\bquery\.get\(\s*['\"](\w+)['\"]"),
]
_JS_DESTRUCTURE_RE = re.compile(r"(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(?:req|request)\.query\b")
_PY_PARAM_RES = [
    re.compile(r"\brequest\.(?:args|GET|query_params)\.get\(\s*['\"](\w+)['\"]"),
    re.compile(r"\brequest\.(?:args|GET|query_params)\[\s*['\"](\w+)['\"]"),
]
_PY_SIGNATURE_RE = re.compile(r"(?:async\s+)?def\s+\w+\(([^)]*)\)", re.S)
_PY_SKIP_ARGS = {"self", "request", "req", "db", "session", "response", "background_tasks", "user", "current_user"}
# Calls like fetch(`/api/search?q=${...}`) in front-end code name the parameters an API reads.
_CLIENT_QUERY_RE = re.compile(r"(/api/[\w\-/]*)\?([^'\"`\s]+)")


def _js_params(text: str) -> set[str]:
    names: set[str] = set()
    for rx in _JS_PARAM_RES:
        names.update(rx.findall(text))
    for group in _JS_DESTRUCTURE_RE.findall(text):
        for part in group.split(","):
            name = part.split(":")[0].split("=")[0].strip()
            if re.fullmatch(r"\w+", name):
                names.add(name)
    return names


def _py_params(text: str, path: str) -> set[str]:
    names: set[str] = set()
    for rx in _PY_PARAM_RES:
        names.update(rx.findall(text))
    sig = _PY_SIGNATURE_RE.search(text)
    if sig:  # FastAPI: plain function arguments that are not path parameters are query parameters
        path_params = set(re.findall(r"\{(\w+)", path))
        for arg in sig.group(1).split(","):
            name = arg.split(":")[0].split("=")[0].strip().lstrip("*")
            if not re.fullmatch(r"[a-z_]\w*", name) or name in path_params or name in _PY_SKIP_ARGS:
                continue
            if "Depends(" in arg or "Request" in arg or "Session" in arg or "Body(" in arg or "BaseModel" in arg:
                continue
            ann = arg.split(":", 1)[1] if ":" in arg else ""
            if ann and not re.search(r"\b(str|int|float|bool|Optional|Query|None|list)\b", ann):
                continue  # a pydantic model or another dependency, not a query parameter
            names.add(name)
    return names


def discover_params(root: Path) -> dict[str, list[str]]:
    """Map each GET route to the query parameter names its handler reads (best effort)."""
    found: dict[str, set[str]] = {}

    def add(route: str, names: set[str]) -> None:
        if route and names:
            found.setdefault(route, set()).update(n for n in names if len(n) < 40)

    for base in ("app", "src/app"):
        app_dir = root / base
        if app_dir.is_dir():
            for f in app_dir.rglob("route.*"):
                if any(p in SKIP_DIRS for p in f.parts):
                    continue
                add(_next_path(f.parent.relative_to(app_dir).as_posix()),
                    _js_params(f.read_text(encoding="utf-8", errors="ignore")))
    for base in ("pages/api", "src/pages/api"):
        api_dir = root / base
        if api_dir.is_dir():
            for f in api_dir.rglob("*.[jt]s*"):
                rel = re.sub(r"(^|/)index$", "", f.relative_to(api_dir).with_suffix("").as_posix())
                add(_next_path(f"api/{rel}".rstrip("/")), _js_params(f.read_text(encoding="utf-8", errors="ignore")))
    for f in iter_files(root, include_build=False):
        rel = f.relative_to(root).as_posix()
        if any(rel.startswith(d + "/") for d in CLIENT_BUILD_DIRS) or f.suffix not in SOURCE_EXTS:
            continue
        text = f.read_text(encoding="utf-8", errors="ignore")
        for api_path, query in _CLIENT_QUERY_RE.findall(text):
            names = {m for m in re.findall(r"(?:^|&)(\w+)=", query)}
            add(re.sub(r"\$\{[^}]*\}", "{id}", api_path.rstrip("/")) or api_path, names)
        if f.suffix not in {".js", ".ts", ".mjs", ".cjs", ".py"}:
            continue
        pattern = _FASTAPI_RE if f.suffix == ".py" else _EXPRESS_RE
        matches = list(pattern.finditer(text))
        for i, m in enumerate(matches):  # the handler is the text up to the next route definition
            if m.group(1) not in ("get", "api_route", "route"):
                continue
            segment = text[m.end(): matches[i + 1].start() if i + 1 < len(matches) else len(text)]
            route = _flask_path(re.sub(r":(\w+)", r"{\1}", m.group(2)))
            add(route, _py_params(segment, route) if f.suffix == ".py" else _js_params(segment))
    return {route: sorted(names) for route, names in found.items()}


def _next_path(rel: str) -> str:
    segments = []
    for seg in rel.split("/"):
        if not seg or (seg.startswith("(") and seg.endswith(")")):
            continue  # route groups do not appear in the URL
        seg = re.sub(r"^\[\[?\.\.\.(\w+)\]?\]$", r"{\1}", seg)
        seg = re.sub(r"^\[(\w+)\]$", r"{\1}", seg)
        segments.append(seg)
    return "/" + "/".join(segments)


# --- percival.toml ---------------------------------------------------------

@dataclass
class TestUser:
    name: str
    headers: dict[str, str] = field(default_factory=dict)
    owns: list[str] = field(default_factory=list)  # URLs of objects only this user should see


@dataclass
class Config:
    start: str = ""
    install: str = ""
    port: int = 0
    url: str = ""
    image: str = ""
    boot_timeout: int = 240
    users: list[TestUser] = field(default_factory=list)
    extra_routes: list[str] = field(default_factory=list)


def load_config(root: Path) -> Config:
    path = root / "percival.toml"
    if not path.exists():
        return Config()
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    app = data.get("app", {})
    users = []
    for u in data.get("users", []):
        headers = dict(u.get("headers", {}))
        if u.get("cookie"):
            headers["Cookie"] = u["cookie"]
        if u.get("bearer"):
            headers["Authorization"] = f"Bearer {u['bearer']}"
        users.append(TestUser(name=u["name"], headers=headers, owns=list(u.get("owns", []))))
    return Config(
        start=app.get("start", ""),
        install=app.get("install", ""),
        port=int(app.get("port", 0)),
        url=app.get("url", ""),
        image=app.get("image", ""),
        boot_timeout=int(app.get("boot_timeout", 240)),
        users=users,
        extra_routes=list(data.get("routes", {}).get("extra", [])),
    )


CONFIG_TEMPLATE = """\
# percival.toml: optional settings for `uvx percivalhq scan`.
# Never put real production credentials here. Use test accounts on a local or staging database.

[app]
# Leave these out and Percival guesses from package.json / requirements.txt.
# start = "npm run dev -- -H 0.0.0.0"
# install = "npm ci"
# port = 3000
# Point at an app you already run yourself instead of booting the sandbox:
# url = "http://127.0.0.1:3000"

# Two test users unlock the cross-user (IDOR) check: Percival requests each
# user's objects with the other user's session and reports any that leak.
# [[users]]
# name = "alice"
# cookie = "sb-access-token=..."        # or: bearer = "eyJ..."
# owns = ["/api/notes/1", "/api/invoices/10"]
#
# [[users]]
# name = "bob"
# cookie = "sb-access-token=..."
# owns = ["/api/notes/2"]

# [routes]
# extra = ["/api/admin/users"]
"""
