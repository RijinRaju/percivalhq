"""Runs the checks and records the result. Shared by the CLI and the MCP server."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from percivalhq import __version__
from percivalhq.checks.code_patterns import scan_code
from percivalhq.checks.cves import scan_cves
from percivalhq.checks.keyfiles import scan_key_files
from percivalhq.checks.leaked_keys import scan_leaked_keys
from percivalhq.checks.packages import scan_packages
from percivalhq.checks.probes import Prober
from percivalhq import licensing
from percivalhq.findings import Finding, load_scan, save_scan, sort_findings
from percivalhq.project import discover_params, discover_routes, load_config, nested_apps, routes_from_openapi
from percivalhq.local import run_locally
from percivalhq.sandbox import SandboxError, boot, database_note, docker_available

STATIC_CHECKS = {"secrets", "packages", "cves", "keyfiles", "code"}
LIVE_CHECKS = {"idor", "exposure", "errors", "canary", "injection", "headers", "cors", "cookies", "jwt"}
NETWORK_CHECKS = {"packages", "cves"}  # static checks that ask public registries (names and versions only)


def _with_openapi(url: str, routes: list[str], params: dict[str, list[str]], log) -> tuple[list[str], dict]:
    """Add the routes the running app declares in its OpenAPI schema (exact paths, with router prefixes)."""
    api_routes, api_params = routes_from_openapi(url)
    if not api_routes:
        return routes, params
    merged = dict(params)
    for route, names in api_params.items():
        merged[route] = sorted(set(merged.get(route, [])) | set(names))
    log(f"read {len(api_routes)} routes from the app's OpenAPI schema")
    return sorted(set(routes) | set(api_routes)), merged


@dataclass
class ScanResult:
    findings: list[Finding]
    notes: list[str] = field(default_factory=list)
    live: str = "skipped"  # skipped | sandbox | local | url | failed | limit

    def summary(self) -> dict:
        counts: dict[str, int] = {}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return {"total": len(self.findings), "by_severity": counts, "live": self.live, "notes": self.notes}


def run_scan(
    path: Path,
    url: str | None = None,
    live: bool = True,
    offline: bool = False,
    checks: set[str] | None = None,
    log=lambda *_: None,
    save: bool = True,
    metered: bool = True,
    runner: str = "auto",
    on_static=None,
) -> ScanResult:
    """Static checks first (seconds), then the live probes.

    runner: "auto" uses the Docker sandbox when Docker is running and otherwise starts the app on this
    machine with fake keys; "sandbox" or "local" forces one. A url (or [app] url) skips both.
    on_static: called with the static findings as soon as they are ready, before any app is started."""
    root = path.resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"{root} is not a folder")
    config = load_config(root)
    wanted = checks or (STATIC_CHECKS | LIVE_CHECKS)
    findings: list[Finding] = []
    notes: list[str] = []
    apps = nested_apps(root)
    if apps:
        notes.append(
            "No package.json, requirements.txt or pyproject.toml at the top of this folder, so the package check and "
            f"the sandbox had nothing to work with. Apps found in: {', '.join(apps)}. Scan each one, e.g. "
            f"`uvx percivalhq scan {apps[0]}`."
        )

    if "secrets" in wanted:
        log("checking for leaked keys")
        findings += scan_leaked_keys(root)
    if "keyfiles" in wanted:
        findings += scan_key_files(root)
    if "code" in wanted:
        log("checking code for injection, XSS, SSRF, CSRF, CORS, session and JWT mistakes")
        findings += scan_code(root)
    if offline and wanted & NETWORK_CHECKS:
        notes.append("Package and known-vulnerability (CVE) checks skipped (--offline).")
    elif wanted & NETWORK_CHECKS:
        log("checking dependencies against npm and PyPI (fake packages and known CVEs)")
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = []
            if "packages" in wanted:
                jobs.append(pool.submit(scan_packages, root))
            if "cves" in wanted:
                jobs.append(pool.submit(scan_cves, root))
            for job in jobs:
                findings += job.result()

    if on_static is not None:
        on_static(sort_findings([f for f in findings if f.check in wanted]))

    mode = "skipped"
    quota_note = ""
    if live and wanted & LIVE_CHECKS and metered:
        allowed, _plan, message = licensing.check_attack_scan_allowed(root)
        if message and not allowed:
            notes.append(message)
        elif message:
            quota_note = message  # shown only if the attack scan really runs and is counted
        if not allowed:
            live = False
            mode = "limit"
    if live and wanted & LIVE_CHECKS:
        target = url or config.url
        routes = discover_routes(root)
        params = discover_params(root)
        if target:
            routes, params = _with_openapi(target, routes, params, log)
            log(f"probing {target} ({len(routes)} routes found)")
            host = urlsplit(target).hostname or ""
            local_target = host in ("127.0.0.1", "localhost", "::1", "0.0.0.0")
            findings += Prober(target, config, callback_host="127.0.0.1" if local_target else None).run(routes, params)
            if not local_target:
                notes.append("The SSRF check needs the app on this machine, so it did not run against a remote URL.")
            mode = "url"
            notes.append("Probed an app you started yourself, so the canary-secret check did not run.")
        else:
            use_docker = runner == "sandbox" or (runner == "auto" and docker_available())
            if runner == "sandbox" and not docker_available():
                mode = "failed"
                notes.append("Docker is not running. Start Docker, or drop --mode sandbox to run without it.")
            else:
                attempts = [(boot, "sandbox")] if use_docker else [(run_locally, "local")]
                if use_docker and runner == "auto":
                    attempts.append((run_locally, "local"))  # e.g. the container could not install dependencies
                log("starting the sandbox" if use_docker else (
                    "starting the app on this machine" if runner == "local"
                    else "Docker is not running: starting the app on this machine instead"))
                errors: list[str] = []
                for starter, mode_name in attempts:
                    if errors:
                        log("the sandbox failed: starting the app on this machine instead")
                    try:
                        with starter(root, config, log=log) as app:
                            routes, params = _with_openapi(app.url, routes, params, log)
                            log(f"probing {app.url} ({len(routes)} routes found)")
                            findings += Prober(app.url, config, canaries=app.canaries,
                                               callback_host=app.callback_host).run(routes, params)
                            db_note = database_note(app.canaries)
                    except SandboxError as exc:
                        errors.append(f"{'Docker sandbox' if mode_name == 'sandbox' else 'On this machine'}: {exc}")
                        continue
                    mode = mode_name
                    if db_note:
                        notes.append(db_note)
                    if mode_name == "local":
                        notes.append(("The Docker sandbox failed, so " if errors else "Ran without Docker: ")
                                     + "the app ran on this machine with fake keys instead of in an isolated "
                                     "container." + (f" Sandbox error: {errors[0][16:][:600]}" if errors else
                                                     " Install Docker for full isolation."))
                    break
                else:
                    mode = "failed"
                    notes.append("Live checks did not run: " + ("\n".join(errors) if len(errors) > 1
                                                                 else errors[0].split(": ", 1)[1]))
        if mode in ("sandbox", "local", "url") and not [u for u in config.users if u.owns]:
            notes.append("Add two test users to percival.toml (`uvx percivalhq init`) to run the cross-user IDOR check.")

    if metered and mode in ("sandbox", "local", "url"):
        licensing.record_attack_scan()
        if quota_note:
            notes.append(quota_note)

    findings = [f for f in findings if f.check in wanted]
    findings = sort_findings(list({f.id: f for f in findings}.values()))
    if save:
        save_scan(root, findings, {"version": __version__, "live": mode, "url": url or config.url})
    return ScanResult(findings, notes, mode)


def run_retest(path: Path, finding_id: str | None = None, url: str | None = None, log=lambda *_: None) -> dict:
    """Re-run only the checks behind the last scan's findings and report which are fixed."""
    root = path.resolve()
    previous = load_scan(root)
    if previous is None:
        raise RuntimeError("No previous scan found. Run a scan first.")
    old: list[Finding] = previous["findings"]
    if finding_id:
        old = [f for f in old if f.id == finding_id]
        if not old:
            raise KeyError(f"No finding {finding_id} in the last scan.")
    checks = {f.check for f in old}
    needs_live = bool(checks & LIVE_CHECKS)
    result = run_scan(
        root,
        url=url or previous["meta"].get("url") or None,
        live=needs_live,
        runner="local" if previous["meta"].get("live") == "local" else "auto",
        checks=checks or None,
        log=log,
        save=False,
        metered=False,  # retests are free on every plan
    )
    kept = [f for f in previous["findings"] if f.check not in checks]
    if needs_live and result.live in ("skipped", "failed"):
        kept += [f for f in previous["findings"] if f.check in checks & LIVE_CHECKS]
    save_scan(root, sort_findings(kept + result.findings), previous["meta"])
    still = {f.id for f in result.findings}
    if needs_live and result.live in ("skipped", "failed"):
        unverified = [f.id for f in old if f.check in LIVE_CHECKS]
    else:
        unverified = []
    return {
        "fixed": [f.id for f in old if f.id not in still and f.id not in unverified],
        "still_open": [f.to_dict() for f in result.findings if f.id in {o.id for o in old}],
        "new": [f.to_dict() for f in result.findings if f.id not in {o.id for o in old}],
        "not_verified": unverified,
        "notes": result.notes,
    }
