"""Known vulnerabilities (CVEs / GitHub advisories) in the exact dependency versions the project installs.

Versions come from lockfiles (package-lock.json, pnpm-lock.yaml, yarn.lock, poetry.lock, uv.lock,
Pipfile.lock), pinned requirements, or installed node_modules. Advisories come from the same public
sources `npm audit` and `pip-audit` use: the npm bulk advisory endpoint and PyPI's JSON API (OSV data).
Only package names and versions are sent.
"""

from __future__ import annotations

import json
import os
import re
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import httpx

from percivalhq.findings import SEVERITIES, Finding

NPM_BULK = "https://registry.npmjs.org/-/npm/v1/security/advisories/bulk"
PYPI_VERSION = "https://pypi.org/pypi/{name}/{version}/json"
CACHE_TTL = 12 * 3600
NPM_SEVERITY = {"low": "low", "moderate": "medium", "medium": "medium", "high": "high", "critical": "critical"}
# PyPI's advisory feed has no severity, so it is inferred conservatively from the text.
CRITICAL_WORDS = re.compile(r"remote code execution|arbitrary code execution|execute arbitrary code|command injection|"
                            r"authentication bypass|SQL injection", re.I)
LOW_WORDS = re.compile(r"denial of service|ReDoS|regular expression|resource exhaustion|DoS\b", re.I)


@dataclass(frozen=True)
class Pkg:
    ecosystem: str  # npm | pypi
    name: str
    version: str
    source: str
    direct: bool
    dev: bool = False  # only used while developing (devDependencies), not shipped to production


def _norm_py(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


# --- reading installed versions ----------------------------------------------

def _npm_direct(root: Path) -> dict[str, str]:
    try:
        data = json.loads((root / "package.json").read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}
    out: dict[str, str] = {}
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            if isinstance(spec, str):
                out[name] = spec
    return out


def _npm_dev(root: Path) -> set[str]:
    try:
        data = json.loads((root / "package.json").read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return set()
    return set(data.get("devDependencies") or {}) - set(data.get("dependencies") or {})


def _npm_packages(root: Path) -> list[Pkg]:
    direct = _npm_direct(root)
    found: dict[tuple[str, str], Pkg] = {}

    dev_direct = _npm_dev(root)

    def add(name: str, version: str, source: str, dev: bool | None = None) -> None:
        version = version.strip().lstrip("v")
        if name and re.match(r"^\d+\.\d+\.\d+", version):
            is_dev = dev if dev is not None else (name in dev_direct)
            found.setdefault((name, version), Pkg("npm", name, version, source, name in direct, is_dev))

    lock = root / "package-lock.json"
    if lock.exists():
        try:
            data = json.loads(lock.read_text(encoding="utf-8-sig"))
        except ValueError:
            data = {}
        for key, info in (data.get("packages") or {}).items():
            if key and "node_modules/" in key and isinstance(info, dict) and not info.get("link"):
                add(key.rsplit("node_modules/", 1)[-1], str(info.get("version", "")), "package-lock.json",
                    bool(info.get("dev") or info.get("devOptional")))

        def walk(deps: dict) -> None:  # lockfile v1
            for name, info in (deps or {}).items():
                if isinstance(info, dict):
                    add(name, str(info.get("version", "")), "package-lock.json")
                    walk(info.get("dependencies") or {})
        if not data.get("packages"):
            walk(data.get("dependencies") or {})
    pnpm = root / "pnpm-lock.yaml"
    if pnpm.exists():
        text = pnpm.read_text(encoding="utf-8", errors="ignore")
        for m in re.finditer(r"^\s{2}['\"]?/?((?:@[\w.\-]+/)?[\w.\-]+)[@/](\d+\.\d+\.\d+[\w.\-+]*)(?:\([^)]*\))*['\"]?:\s*$",
                             text, re.M):
            add(m.group(1), m.group(2), "pnpm-lock.yaml")
    yarn = root / "yarn.lock"
    if yarn.exists():
        text = yarn.read_text(encoding="utf-8", errors="ignore")
        for m in re.finditer(r"^\"?((?:@[\w.\-]+/)?[\w.\-]+)@[^\n]*:\n(?:\s+[^\n]*\n)*?\s+version:?\s+\"?([\w.\-+]+)\"?",
                             text, re.M):
            add(m.group(1), m.group(2), "yarn.lock")
    if not found:
        for name, spec in direct.items():
            installed = root / "node_modules" / name / "package.json"
            try:
                add(name, json.loads(installed.read_text(encoding="utf-8")).get("version", ""), "node_modules")
                continue
            except (OSError, ValueError):
                pass
            m = re.match(r"^[\^~=v]*\s*(\d+\.\d+\.\d+)$", spec.strip())
            if m:  # no lockfile and nothing installed: the lowest version the range allows
                add(name, m.group(1), "package.json")
    return list(found.values())


def _py_packages(root: Path) -> list[Pkg]:
    found: dict[tuple[str, str], Pkg] = {}
    direct: set[str] = set()
    reqs = sorted(root.glob("requirements*.txt"))
    for req in reqs:
        for line in req.read_text(encoding="utf-8", errors="ignore").splitlines():
            m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)(?:\[[^\]]*\])?\s*(==|>=|~=)?\s*([\w.]+)?", line.split("#")[0])
            if m:
                direct.add(_norm_py(m.group(1)))
    pyproject = root / "pyproject.toml"
    pyproj: dict = {}
    if pyproject.exists():
        try:
            pyproj = data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError:
            data = {}
        for spec in data.get("project", {}).get("dependencies", []):
            m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._\-]*)", spec)
            if m:
                direct.add(_norm_py(m.group(1)))
        for name in (data.get("tool", {}).get("poetry", {}).get("dependencies") or {}):
            direct.add(_norm_py(name))

    def add(name: str, version: str, source: str) -> None:
        name = _norm_py(name)
        if name != "python" and re.match(r"^\d", version or ""):
            found.setdefault((name, version), Pkg("pypi", name, version, source, name in direct))

    for lockname in ("poetry.lock", "uv.lock", "pdm.lock"):
        lock = root / lockname
        if lock.exists():
            try:
                data = tomllib.loads(lock.read_text(encoding="utf-8"))
            except tomllib.TOMLDecodeError:
                continue
            for package in data.get("package", []):
                if isinstance(package.get("source"), dict) and ("editable" in package["source"] or "virtual" in package["source"]):
                    continue
                add(str(package.get("name", "")), str(package.get("version", "")), lockname)
    pipfile = root / "Pipfile.lock"
    if pipfile.exists():
        try:
            data = json.loads(pipfile.read_text(encoding="utf-8"))
        except ValueError:
            data = {}
        for section in ("default", "develop"):
            for name, info in (data.get(section) or {}).items():
                add(name, str(info.get("version", "")).lstrip("="), "Pipfile.lock")
    for req in reqs:
        for line in req.read_text(encoding="utf-8", errors="ignore").splitlines():
            m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)(?:\[[^\]]*\])?\s*===?\s*([\w.]+)", line.split("#")[0])
            if m:
                add(m.group(1), m.group(2), req.name)
    if pyproj:
        for spec in pyproj.get("project", {}).get("dependencies", []):
            m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._\-]*)(?:\[[^\]]*\])?\s*==\s*([\w.]+)", spec)
            if m:
                add(m.group(1), m.group(2), "pyproject.toml")
    return list(found.values())


def read_installed(root: Path) -> list[Pkg]:
    pkgs: list[Pkg] = []
    if (root / "package.json").exists():
        pkgs += _npm_packages(root)
    pkgs += _py_packages(root)
    return pkgs


# --- npm semver ranges (enough for advisory ranges like ">=3.7.0 <4.17.19 || 5.0.0") ----------------------

def _ver(v: str) -> tuple:
    m = re.match(r"^\s*v?(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?(?:-([\w.\-]+))?", v)
    if not m:
        return (0, 0, 0, 1, "")
    nums = [int(x) if x and x.isdigit() else 0 for x in m.groups()[:3]]
    return (*nums, 0 if m.group(4) else 1, m.group(4) or "")


def in_range(version: str, spec: str) -> bool:
    v = _ver(version)
    for alt in spec.split("||"):
        alt = alt.strip()
        if alt in ("", "*"):
            return True
        ok = True
        for op, val in re.findall(r"(<=|>=|<|>|=)?\s*(v?\d[\w.\-]*)", alt):
            target = _ver(val)
            if not ((op == "<" and v < target) or (op == "<=" and v <= target) or (op == ">" and v > target)
                    or (op == ">=" and v >= target) or (op in ("", "=") and v[:3] == target[:3])):
                ok = False
                break
        if ok:
            return True
    return False


def first_fixed(spec: str) -> str | None:
    """Lowest upper bound in a vulnerable range: upgrading to it (or later) leaves the range."""
    bounds = re.findall(r"<\s*(v?\d[\w.\-]*)", spec)
    return max(bounds, key=_ver) if bounds and "<=" not in spec else None


# --- advisory lookups ----------------------------------------------------------

class _Cache:
    def __init__(self) -> None:
        base = os.environ.get("PERCIVAL_CACHE") or os.environ.get("XDG_CACHE_HOME")
        self.path = (Path(base) if base else Path.home() / ".cache") / "percival" / "advisories.json"
        try:
            self.data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.data = {}

    def get(self, key: str):
        entry = self.data.get(key)
        if entry and time.time() - entry["at"] < CACHE_TTL:
            return entry["v"]
        return None

    def put(self, key: str, value) -> None:
        self.data[key] = {"at": time.time(), "v": value}

    def save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self.data), encoding="utf-8")
        except OSError:
            pass


def _npm_advisories(pkgs: list[Pkg], client: httpx.Client, cache: _Cache) -> dict[Pkg, list[dict]]:
    out: dict[Pkg, list[dict]] = {}
    todo = []
    for p in pkgs:
        hit = cache.get(f"npm:{p.name}@{p.version}")
        if hit is None:
            todo.append(p)
        elif hit:
            out[p] = hit
    for i in range(0, len(todo), 300):
        chunk = todo[i:i + 300]
        body: dict[str, list[str]] = {}
        for p in chunk:
            body.setdefault(p.name, []).append(p.version)
        try:
            r = client.post(NPM_BULK, json=body)
            r.raise_for_status()
            data = r.json()
        except (httpx.HTTPError, ValueError):
            continue  # not cached, so the next scan tries again
        for p in chunk:
            matching = [
                {"id": a.get("url", "").rsplit("/", 1)[-1] or str(a.get("id")), "url": a.get("url", ""),
                 "title": a.get("title", ""), "severity": NPM_SEVERITY.get(a.get("severity", ""), "medium"),
                 "fixed": first_fixed(a.get("vulnerable_versions", "")), "range": a.get("vulnerable_versions", "")}
                for a in data.get(p.name, []) if in_range(p.version, a.get("vulnerable_versions", ""))
            ]
            cache.put(f"npm:{p.name}@{p.version}", matching)
            if matching:
                out[p] = matching
    return out


def _pypi_one(p: Pkg, client: httpx.Client) -> list[dict] | None:
    try:
        r = client.get(PYPI_VERSION.format(name=p.name, version=p.version))
        if r.status_code == 404:
            return []
        r.raise_for_status()
        vulns = r.json().get("vulnerabilities") or []
    except (httpx.HTTPError, ValueError):
        return None
    out = []
    for v in vulns:
        if v.get("withdrawn"):
            continue
        text = f"{v.get('summary') or ''} {v.get('details') or ''}"
        severity = "medium" if LOW_WORDS.search(text) else ("critical" if CRITICAL_WORDS.search(text) else "high")
        cve = next((a for a in v.get("aliases", []) if a.startswith("CVE-")), None)
        fixed = sorted(v.get("fixed_in") or [], key=_ver)
        later = [f for f in fixed if _ver(f) > _ver(p.version)]
        out.append({"id": cve or v.get("id", ""), "url": v.get("link", ""),
                    "title": (v.get("summary") or next((line.strip() for line in (v.get("details") or "").splitlines()
                                                        if line.strip() and not line.startswith("#")), ""))[:140],
                    "severity": severity, "fixed": later[0] if later else (fixed[-1] if fixed else None)})
    return out


def _pypi_advisories(pkgs: list[Pkg], client: httpx.Client, cache: _Cache) -> dict[Pkg, list[dict]]:
    out: dict[Pkg, list[dict]] = {}
    todo = []
    for p in pkgs:
        hit = cache.get(f"pypi:{p.name}@{p.version}")
        if hit is None:
            todo.append(p)
        elif hit:
            out[p] = hit
    with ThreadPoolExecutor(max_workers=16) as pool:
        for p, result in zip(todo, pool.map(lambda p: _pypi_one(p, client), todo)):
            if result is None:
                continue
            cache.put(f"pypi:{p.name}@{p.version}", result)
            if result:
                out[p] = result
    return out


def scan_cves(root: Path, client: httpx.Client | None = None, use_cache: bool = True) -> list[Finding]:
    pkgs = read_installed(root.resolve())
    if not pkgs:
        return []
    cache = _Cache() if use_cache else _Cache.__new__(_Cache)
    if not use_cache:
        cache.data, cache.path = {}, None
    own = client is None
    client = client or httpx.Client(timeout=20, headers={"User-Agent": "percivalhq-scanner"},
                                    limits=httpx.Limits(max_connections=32))
    try:
        hits = _npm_advisories([p for p in pkgs if p.ecosystem == "npm"], client, cache)
        hits.update(_pypi_advisories([p for p in pkgs if p.ecosystem == "pypi"], client, cache))
    finally:
        if own:
            client.close()
    if use_cache:
        cache.save()
    findings = []
    for p, advisories in hits.items():
        advisories = sorted(advisories, key=lambda a: -SEVERITIES.index(a["severity"]))
        worst = max((a["severity"] for a in advisories), key=SEVERITIES.index)
        if p.dev:  # build tools and test runners never run in production
            worst = "low"
        elif not p.direct and worst in ("critical", "high"):  # reachable only through another package
            worst = SEVERITIES[SEVERITIES.index(worst) - 1]
        fixes = [a["fixed"] for a in advisories if a.get("fixed")]
        target = max(fixes, key=_ver) if fixes else None
        ids = ", ".join(dict.fromkeys(a["id"] for a in advisories))
        if p.ecosystem == "npm":
            how = (f"`npm install {p.name}@{target}`" if target else f"`npm install {p.name}@latest`") if p.direct else \
                (f"it comes in through another package: run `npm audit fix`, update the package that depends on it, "
                 f"or pin it with `\"overrides\": {{\"{p.name}\": \"{target or 'latest'}\"}}` in package.json")
        else:
            how = f"`pip install -U '{p.name}>={target}'` and update your lockfile / requirements pin" if target else \
                f"`pip install -U {p.name}` and update your lockfile / requirements pin"
            if not p.direct:
                how += " (it comes in through another package)"
        findings.append(Finding(
            check="cves", rule="cves.known-vulnerability", severity=worst,
            title=f"{p.name} {p.version} has {len(advisories)} known "
                  f"vulnerabilit{'y' if len(advisories) == 1 else 'ies'}" + (" (dev dependency)" if p.dev else "" if p.direct else " (indirect dependency)"),
            location=f"{p.source}: {p.name}@{p.version}",
            evidence="; ".join(f"{a['id']} ({a['severity']}): {a['title']}" for a in advisories[:3])
                     + (f"; and {len(advisories) - 3} more" if len(advisories) > 3 else ""),
            proof=", ".join(a["url"] for a in advisories[:3] if a.get("url")) or ids,
            fix=f"Upgrade {p.name} to {target} or later: {how}." if target else f"Upgrade {p.name}: {how}.",
        ))
    return findings
