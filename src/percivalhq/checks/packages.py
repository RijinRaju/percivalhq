"""Fake and slopsquatted package check.

AI coding agents sometimes install packages that do not exist (an attacker can register the name later)
or that are one typo away from a popular package. This check reads package.json and requirements files
and asks the public npm and PyPI registries about each dependency. Only package names are sent.
"""

from __future__ import annotations

import json
import os
import re
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import httpx

from percivalhq.findings import Finding

NEW_PACKAGE_DAYS = 30
LOW_WEEKLY_DOWNLOADS = 200

# Popular names that squatters copy. Kept short on purpose: a typo target must be popular.
POPULAR_NPM = [
    "react", "react-dom", "next", "express", "axios", "lodash", "zod", "prisma", "@prisma/client", "stripe",
    "openai", "@anthropic-ai/sdk", "@supabase/supabase-js", "tailwindcss", "typescript", "dotenv", "jsonwebtoken",
    "bcrypt", "bcryptjs", "mongoose", "cors", "helmet", "nodemailer", "uuid", "dayjs", "moment", "vite",
    "webpack", "eslint", "prettier", "jest", "vitest", "socket.io", "redis", "ioredis", "pg", "mysql2",
    "sequelize", "drizzle-orm", "next-auth", "firebase", "firebase-admin", "clsx", "framer-motion",
    "react-router-dom", "@tanstack/react-query", "swr", "chalk", "commander", "yargs", "multer", "sharp",
    "resend", "langchain", "ai", "lucide-react", "date-fns", "body-parser", "cookie-parser", "passport",
]
POPULAR_PYPI = [
    "requests", "fastapi", "flask", "django", "uvicorn", "pydantic", "sqlalchemy", "numpy", "pandas", "httpx",
    "openai", "anthropic", "stripe", "boto3", "python-dotenv", "pyjwt", "bcrypt", "passlib", "celery", "redis",
    "psycopg2", "psycopg2-binary", "asyncpg", "pymongo", "supabase", "langchain", "aiohttp", "beautifulsoup4",
    "selenium", "pillow", "cryptography", "jinja2", "gunicorn", "starlette", "alembic", "pytest", "click",
    "typer", "rich", "scipy", "matplotlib", "torch", "transformers", "tiktoken", "python-multipart",
]

# Real, established packages whose names sit close to a popular one.
KNOWN_LEGIT = {"preact", "psycopg", "psycopg-binary", "request", "redux", "nestjs", "axios-retry", "jose",
               "fastapi-users", "click-repl", "typed", "flask-cors", "uvloop", "stripe-node", "zx"}


@dataclass
class Dep:
    ecosystem: str  # npm | pypi
    name: str
    source: str  # manifest file


def _normalise_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def read_dependencies(root: Path) -> list[Dep]:
    deps: list[Dep] = []
    pkg = root / "package.json"
    if pkg.exists():
        try:
            data = json.loads(pkg.read_text(encoding="utf-8-sig"))
        except json.JSONDecodeError:
            data = {}
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            for name, spec in data.get(section, {}).items():
                if isinstance(spec, str) and spec.startswith(("file:", "link:", "workspace:", "git", "http", "github:")):
                    continue
                deps.append(Dep("npm", name, "package.json"))
    for req in sorted(root.glob("requirements*.txt")):
        for line in req.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.split("#", 1)[0].strip()
            if not line or line.startswith(("-", "git+", "http")) or "://" in line:
                continue
            m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", line)
            if m:
                deps.append(Dep("pypi", _normalise_pypi(m.group(1)), req.name))
    pyproject = root / "pyproject.toml"
    if pyproject.exists():
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError:
            data = {}
        for spec in data.get("project", {}).get("dependencies", []):
            m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", spec)
            if m:
                deps.append(Dep("pypi", _normalise_pypi(m.group(1)), "pyproject.toml"))
    unique = {(d.ecosystem, d.name): d for d in deps}
    return list(unique.values())


def edit_distance(a: str, b: str) -> int:
    """Optimal string alignment distance: a swapped pair of letters ("axois") counts as one edit."""
    rows = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        rows[i][0] = i
    for j in range(len(b) + 1):
        rows[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            rows[i][j] = min(rows[i - 1][j] + 1, rows[i][j - 1] + 1, rows[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                rows[i][j] = min(rows[i][j], rows[i - 2][j - 2] + 1)
    return rows[-1][-1]


def typo_target(dep: Dep) -> str | None:
    """Return the popular package this name imitates, if any."""
    popular = POPULAR_NPM if dep.ecosystem == "npm" else POPULAR_PYPI
    name = dep.name.lower()
    if name in popular or name in KNOWN_LEGIT:
        return None
    bare = name.split("/")[-1]
    for target in popular:
        t_bare = target.split("/")[-1]
        if len(t_bare) < 5:
            continue
        distance = edit_distance(bare, t_bare)
        if distance == 1 or (distance == 2 and len(t_bare) >= 8):
            return target
        if bare.replace("-", "") == t_bare.replace("-", "") and bare != t_bare:
            return target
    return None


@dataclass
class RegistryInfo:
    exists: bool
    created: datetime | None = None
    weekly_downloads: int | None = None
    error: str = ""


CACHE_TTL = 24 * 3600  # registry facts for real packages barely change in a day
MISSING_TTL = 3600  # a missing name can be registered by anyone, so re-check it sooner


class RegistryCache:
    """On-disk cache of registry answers (~/.cache/percival/registry.json). Only lookups that succeeded are kept."""

    def __init__(self, data: dict) -> None:
        self.data = data
        self.memory: dict[str, RegistryInfo] = {}  # failed lookups: used for this scan, never saved

    @staticmethod
    def path() -> Path:
        base = os.environ.get("PERCIVAL_CACHE") or os.environ.get("XDG_CACHE_HOME")
        return (Path(base) if base else Path.home() / ".cache") / "percival" / "registry.json"

    @classmethod
    def load(cls) -> "RegistryCache":
        try:
            return cls(json.loads(cls.path().read_text(encoding="utf-8")))
        except (OSError, ValueError):
            return cls({})

    def save(self) -> None:
        try:
            path = self.path()
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(self.data), encoding="utf-8")
        except OSError:
            pass  # a cache that cannot be written only costs speed

    def get(self, dep: "Dep") -> "RegistryInfo | None":
        key = f"{dep.ecosystem}:{dep.name}"
        if key in self.memory:
            return self.memory[key]
        entry = self.data.get(key)
        if not entry:
            return None
        ttl = CACHE_TTL if entry["exists"] else MISSING_TTL
        if time.time() - entry["at"] > ttl:
            return None
        created = datetime.fromisoformat(entry["created"]) if entry.get("created") else None
        return RegistryInfo(entry["exists"], created, entry.get("downloads"))

    def put(self, dep: "Dep", info: "RegistryInfo") -> None:
        key = f"{dep.ecosystem}:{dep.name}"
        if info.error:
            self.data.pop(key, None)
            self.memory[key] = info
            return
        self.data[key] = {
            "exists": info.exists,
            "created": info.created.isoformat() if info.created else None,
            "downloads": info.weekly_downloads,
            "at": time.time(),
        }


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def lookup(dep: Dep, client: httpx.Client) -> RegistryInfo:
    try:
        if dep.ecosystem == "npm":
            quoted = dep.name.replace("/", "%2F")
            # The abbreviated document is small even for huge packages and answers "does it exist".
            r = client.get(
                f"https://registry.npmjs.org/{quoted}",
                headers={"Accept": "application/vnd.npm.install-v1+json"},
            )
            if r.status_code == 404:
                return RegistryInfo(False)
            r.raise_for_status()
            downloads = None
            d = client.get(f"https://api.npmjs.org/downloads/point/last-week/{dep.name}")
            if d.status_code == 200:
                downloads = d.json().get("downloads")
            created = None
            if downloads is None or downloads < LOW_WEEKLY_DOWNLOADS:
                # Only small packages need their age; their full document is small too.
                full = client.get(f"https://registry.npmjs.org/{quoted}")
                if full.status_code == 200:
                    created = _parse_time(full.json().get("time", {}).get("created"))
            return RegistryInfo(True, created, downloads)
        r = client.get(f"https://pypi.org/pypi/{dep.name}/json")
        if r.status_code == 404:
            return RegistryInfo(False)
        r.raise_for_status()
        uploads = [
            _parse_time(f.get("upload_time_iso_8601"))
            for files in r.json().get("releases", {}).values()
            for f in files
        ]
        uploads = [u for u in uploads if u]
        return RegistryInfo(True, min(uploads) if uploads else None, None)
    except (httpx.HTTPError, ValueError) as exc:
        return RegistryInfo(True, error=str(exc))


def scan_packages(root: Path, client: httpx.Client | None = None, use_cache: bool = True) -> list[Finding]:
    deps = read_dependencies(root)
    if not deps:
        return []
    cache = RegistryCache.load() if use_cache else RegistryCache({})
    todo = [d for d in deps if cache.get(d) is None]
    if todo:
        own_client = client is None
        client = client or httpx.Client(
            timeout=10, headers={"User-Agent": "percivalhq-scanner"}, limits=httpx.Limits(max_connections=32)
        )
        try:
            with ThreadPoolExecutor(max_workers=16) as pool:
                for dep, info in zip(todo, pool.map(lambda d: lookup(d, client), todo)):
                    cache.put(dep, info)
        finally:
            if own_client:
                client.close()
        if use_cache:
            cache.save()
    infos = [cache.get(d) for d in deps]

    now = datetime.now(timezone.utc)
    findings: list[Finding] = []
    for dep, info in zip(deps, infos):
        install = f"npm view {dep.name}" if dep.ecosystem == "npm" else f"curl -s https://pypi.org/pypi/{dep.name}/json"
        target = typo_target(dep)
        if not info.exists:
            findings.append(
                Finding(
                    check="packages",
                    rule="packages.does-not-exist",
                    severity="critical",
                    title=f"Dependency '{dep.name}' does not exist on {dep.ecosystem}",
                    location=f"{dep.source}: {dep.name}",
                    evidence="registry returned 404" + (f"; looks like '{target}'" if target else ""),
                    proof=install,
                    fix=f"Remove '{dep.name}' from {dep.source}. This name was probably invented by an AI assistant; "
                        "anyone can register it and ship malware to your next install."
                        + (f" You probably meant '{target}'." if target else ""),
                )
            )
            continue
        if info.error:
            continue
        young = info.created is not None and (now - info.created).days < NEW_PACKAGE_DAYS
        unpopular = info.weekly_downloads is not None and info.weekly_downloads < LOW_WEEKLY_DOWNLOADS
        if target and (young or unpopular):
            findings.append(
                Finding(
                    check="packages",
                    rule="packages.typosquat",
                    severity="high",
                    title=f"'{dep.name}' looks like a copy of '{target}'",
                    location=f"{dep.source}: {dep.name}",
                    evidence=_describe(info, now),
                    proof=install,
                    fix=f"Check whether you meant '{target}'. If so, replace '{dep.name}' with '{target}', reinstall, "
                        "and review what the wrong package ran during install.",
                )
            )
        elif young and unpopular:
            findings.append(
                Finding(
                    check="packages",
                    rule="packages.new-and-unknown",
                    severity="medium",
                    title=f"'{dep.name}' is brand new and barely used",
                    location=f"{dep.source}: {dep.name}",
                    evidence=_describe(info, now),
                    proof=install,
                    fix=f"Confirm '{dep.name}' is the package you intended and read its source before shipping.",
                )
            )
    return findings


def _describe(info: RegistryInfo, now: datetime) -> str:
    parts = []
    if info.created:
        parts.append(f"first published {(now - info.created).days} days ago")
    if info.weekly_downloads is not None:
        parts.append(f"{info.weekly_downloads} downloads last week")
    return ", ".join(parts)
