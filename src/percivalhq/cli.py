"""Command line: `uvx percivalhq scan`, `retest`, `init`, `mcp`."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from percivalhq import __version__
from percivalhq.findings import SEVERITIES, Finding, severity_rank

COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}
RESET, BOLD, DIM = "\033[0m", "\033[1m", "\033[2m"


def _color() -> bool:
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _c(code: str, text: str) -> str:
    return f"{code}{text}{RESET}" if _color() else text


def print_finding(f: Finding) -> None:
    label = _c(COLORS[f.severity], f"{f.severity.upper():<8}")
    print(f"{label} {_c(BOLD, f.title)}  {_c(DIM, f.id)}")
    print(f"         {f.location}")
    if f.evidence:
        print(f"         {_c(DIM, f.evidence)}")
    if f.proof:
        print(f"         proof: {f.proof}")
    if f.fix:
        print(f"         fix:   {f.fix}")
    print()


def cmd_scan(args: argparse.Namespace) -> int:
    from percivalhq.scanner import run_scan

    log = (lambda *_: None) if args.json else (lambda msg: print(_c(DIM, f"· {msg}"), file=sys.stderr))
    result = run_scan(Path(args.path), url=args.url, live=not args.static_only, offline=args.offline, log=log)
    if args.json:
        print(json.dumps({"summary": result.summary(), "findings": [f.to_dict() for f in result.findings]}, indent=2))
    else:
        print()
        if not result.findings:
            print(_c(BOLD, "No issues found by the checks that ran."))
        for f in result.findings:
            print_finding(f)
        counts = result.summary()["by_severity"]
        line = ", ".join(f"{counts[s]} {s}" for s in reversed(SEVERITIES) if counts.get(s))
        print(_c(BOLD, f"{len(result.findings)} findings" + (f" ({line})" if line else "")))
        for note in result.notes:
            print(_c(DIM, f"note: {note}"))
        if result.findings:
            print(_c(DIM, "Fix them with your coding agent: add the MCP server (`uvx percivalhq mcp`) and ask it to "
                          "fix the Percival findings, or paste this report. Then run `uvx percivalhq retest`."))
    threshold = severity_rank(args.fail_on)
    return 1 if any(severity_rank(f.severity) >= threshold for f in result.findings) else 0


def cmd_retest(args: argparse.Namespace) -> int:
    from percivalhq.scanner import run_retest

    log = (lambda *_: None) if args.json else (lambda msg: print(_c(DIM, f"· {msg}"), file=sys.stderr))
    try:
        report = run_retest(Path(args.path), args.finding, url=args.url, log=log)
    except (RuntimeError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for fid in report["fixed"]:
            print(_c("\033[32m", f"FIXED    {fid}"))
        for f in report["still_open"]:
            print_finding(Finding.from_dict(f))
        for f in report["new"]:
            print(_c(BOLD, "NEW"))
            print_finding(Finding.from_dict(f))
        for fid in report["not_verified"]:
            print(_c(DIM, f"UNCHECKED {fid} (live checks could not run)"))
        for note in report["notes"]:
            print(_c(DIM, f"note: {note}"))
    return 1 if report["still_open"] or report["new"] else 0


def cmd_init(args: argparse.Namespace) -> int:
    from percivalhq.project import CONFIG_TEMPLATE

    target = Path(args.path) / "percival.toml"
    if target.exists():
        print(f"{target} already exists; leaving it alone.")
        return 0
    target.write_text(CONFIG_TEMPLATE, encoding="utf-8")
    print(f"Wrote {target}. Fill in two test users to turn on the cross-user check.")
    return 0


def cmd_activate(args: argparse.Namespace) -> int:
    from percivalhq import licensing

    try:
        payload = licensing.activate(args.key, Path(args.path).resolve())
    except licensing.LicenseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if payload["expires_at"]:
        print(f"Activated {_plan_label(payload['plan'])} for this project, valid until {_date(payload['expires_at'])}.")
    else:
        print(f"Activated {_plan_label(payload['plan'])}. It stays active while your subscription does.")
    return 0


def cmd_plan(args: argparse.Namespace) -> int:
    from percivalhq import licensing

    plan = licensing.current_plan(Path(args.path).resolve())
    print(f"Plan: {_plan_label(plan.name)}")
    if plan.unlimited:
        until = f" until {_date(plan.expires_at)}" if plan.expires_at else ""
        print(f"Unlimited attack scans{until}.")
    else:
        left = max(0, licensing.FREE_ATTACK_SCANS_PER_MONTH - licensing.attack_scans_used())
        print(f"Attack scans left this month: {left} of {licensing.FREE_ATTACK_SCANS_PER_MONTH}. "
              f"Static checks and retests are unlimited.")
    if plan.note:
        print(plan.note)
    return 0


def _plan_label(name: str) -> str:
    return {"free": "Free", "launch": "Launch Pass", "pro": "Pro"}.get(name, name)


def _date(ts) -> str:
    from datetime import datetime

    return datetime.fromtimestamp(float(ts)).strftime("%d %b %Y")


def cmd_mcp(args: argparse.Namespace) -> int:
    from percivalhq.mcp_server import serve

    serve()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="percivalhq",
        description="Find and fix security holes in AI-built apps before you deploy.",
    )
    parser.add_argument("--version", action="version", version=f"percivalhq {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a project (default: current folder)")
    scan.add_argument("path", nargs="?", default=".")
    scan.add_argument("--url", help="probe an app you already run (e.g. http://127.0.0.1:3000) instead of booting the sandbox")
    scan.add_argument("--static-only", action="store_true", help="skip the sandbox and live probes")
    scan.add_argument("--offline", action="store_true", help="skip the npm/PyPI package lookups")
    scan.add_argument("--json", action="store_true", help="machine-readable output")
    scan.add_argument("--fail-on", choices=SEVERITIES, default="high", help="exit 1 at or above this severity (default: high)")
    scan.set_defaults(func=cmd_scan)

    retest = sub.add_parser("retest", help="re-check the findings from the last scan")
    retest.add_argument("finding", nargs="?", help="a single finding id, e.g. PRC-1a2b3c4d")
    retest.add_argument("--path", default=".")
    retest.add_argument("--url")
    retest.add_argument("--json", action="store_true")
    retest.set_defaults(func=cmd_retest)

    init = sub.add_parser("init", help="write a percival.toml template")
    init.add_argument("path", nargs="?", default=".")
    init.set_defaults(func=cmd_init)

    act = sub.add_parser("activate", help="activate a Launch Pass or Pro licence key from your Polar receipt")
    act.add_argument("key")
    act.add_argument("--path", default=".", help="project to lock a Launch Pass to (default: current folder)")
    act.set_defaults(func=cmd_activate)

    plan = sub.add_parser("plan", help="show your plan and attack scans left")
    plan.add_argument("--path", default=".")
    plan.set_defaults(func=cmd_plan)

    mcp = sub.add_parser("mcp", help="run the MCP server over stdio for Claude Code, Cursor and others")
    mcp.set_defaults(func=cmd_mcp)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
