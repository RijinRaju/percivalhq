"""Command line: `uvx percivalhq scan`, `retest`, `init`, `signup`, `telemetry`, `mcp`."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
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
    shown: set[str] = set()
    started = time.monotonic()

    def show_static(findings: list[Finding]) -> None:
        # Static results print right away; the attack scan keeps running after this.
        if args.json or args.static_only:
            return
        print()
        print(_c(BOLD, f"Static checks ({time.monotonic() - started:.1f}s): {len(findings)} findings"))
        print()
        for f in findings:
            print_finding(f)
            shown.add(f.id)

    result = run_scan(Path(args.path), url=args.url, live=not args.static_only, offline=args.offline, log=log,
                      runner=args.mode, on_static=show_static)
    if args.json:
        print(json.dumps({"summary": result.summary(), "findings": [f.to_dict() for f in result.findings]}, indent=2))
    else:
        live_findings = [f for f in result.findings if f.id not in shown]
        if result.live != "skipped" or not shown:
            print()
            if shown:
                print(_c(BOLD, f"Attack scan: {len(live_findings)} findings"))
                print()
            for f in live_findings:
                print_finding(f)
        if not result.findings:
            print(_c(BOLD, "No issues found by the checks that ran."))
        counts = result.summary()["by_severity"]
        line = ", ".join(f"{counts[s]} {s}" for s in reversed(SEVERITIES) if counts.get(s))
        print(_c(BOLD, f"{len(result.findings)} findings in {time.monotonic() - started:.0f}s"
                 + (f" ({line})" if line else "")))
        for note in result.notes:
            print(_c(DIM, f"note: {note}"))
        if result.findings:
            print(_c(DIM, "Fix them with your coding agent: add the MCP server (`uvx percivalhq mcp`) and ask it to "
                          "fix the Percival findings, or paste this report. Then run `uvx percivalhq retest`."))
    from percivalhq import telemetry
    from percivalhq.project import detect_stack

    _after_command("scan", args, telemetry.scan_data(result, detect_stack(Path(args.path).resolve())))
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
    _after_command("retest", args, {"fixed": len(report["fixed"]), "still_open": len(report["still_open"]),
                                    "new": len(report["new"])})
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


def cmd_telemetry(args: argparse.Namespace) -> int:
    from percivalhq import telemetry

    if args.action in ("on", "off"):
        telemetry.set_enabled(args.action == "on")
    state = "on" if telemetry.enabled() else "off"
    print(f"Anonymous usage counts are {state}.")
    if state == "on":
        print("Sent after each scan or retest: a random install id, the command, Percival/Python/OS versions, "
              "whether it ran in CI, the stack kind and the number of findings per severity. Never code, paths, "
              "URLs or secrets. Turn off with `percivalhq telemetry off` or DO_NOT_TRACK=1.")
    if os.environ.get("DO_NOT_TRACK") or os.environ.get("PERCIVAL_TELEMETRY"):
        print("(DO_NOT_TRACK / PERCIVAL_TELEMETRY in your environment take priority.)")
    return 0


def cmd_signup(args: argparse.Namespace) -> int:
    from percivalhq import telemetry

    email = args.email
    if not email:
        if not sys.stdin.isatty():
            print("error: give your email: percivalhq signup you@example.com", file=sys.stderr)
            return 2
        email = input("Email for Percival updates and early access: ").strip()
    try:
        telemetry.signup(email)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print("Thanks! You're on the list. We'll only email about Percival (new checks, early access), and you can "
          "reply to any email to be removed.")
    return 0


def _after_command(event: str, args: argparse.Namespace, data: dict) -> None:
    """Anonymous usage count, then (once, interactive terminals only) offer the email signup."""
    from percivalhq import telemetry

    if not args.json:
        telemetry.notice_once()
    telemetry.track(event, data)
    interactive = sys.stdin.isatty() and sys.stdout.isatty() and not args.json
    if telemetry.should_ask_signup(interactive):
        telemetry.mark_signup_asked()
        try:
            print()
            email = input("Percival is free. Want an email when new checks or team features land? "
                          "Your email (Enter to skip): ").strip()
        except (EOFError, KeyboardInterrupt):
            email = ""
            print()
        if email:
            try:
                telemetry.signup(email)
                print("Thanks, you're on the list. `percivalhq signup` changes it later.")
            except ValueError as exc:
                print(f"Skipped: {exc} Run `percivalhq signup you@example.com` to try again.")
    telemetry.flush()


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
    scan.add_argument("--mode", choices=["auto", "sandbox", "local"], default="auto",
                      help="where the app runs for the attack scan: auto (Docker sandbox if Docker is running, "
                           "otherwise on this machine with fake keys), sandbox, or local")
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

    signup = sub.add_parser("signup", help="optional: leave your email for updates and early access")
    signup.add_argument("email", nargs="?")
    signup.set_defaults(func=cmd_signup)

    tel = sub.add_parser("telemetry", help="show, or turn on/off, the anonymous usage counts")
    tel.add_argument("action", nargs="?", choices=["on", "off", "status"], default="status")
    tel.set_defaults(func=cmd_telemetry)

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
    except Exception as exc:  # unexpected crash: ask before sending a report
        from percivalhq import crash
        return crash.handle(exc)


if __name__ == "__main__":
    raise SystemExit(main())
