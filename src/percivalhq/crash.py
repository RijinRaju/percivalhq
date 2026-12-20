"""Ask-first crash reports.

When the CLI crashes, Percival asks before sending anything. A report holds only the
error trace (with your home folder and project path replaced) plus Percival, Python and
OS versions. It never includes code, findings, environment values or files.
Reports become public GitHub issues on RijinRaju/percival-scan.
"""

from __future__ import annotations

import os
import platform
import sys
import traceback
from pathlib import Path

import httpx

from percivalhq import __version__

# Issue-reporter worker (percival-scan/worker). Empty = only point people to the website form.
ENDPOINT = "https://percival-issues.rijinraj856.workers.dev/report"
REPORT_PAGE = "https://percivalhq.dev/#report"
MAX_TRACE = 4000


def _endpoint() -> str:
    return os.environ.get("PERCIVAL_REPORT_URL", ENDPOINT).strip()


def scrub(text: str) -> str:
    """Hide the user's project path and home folder in the trace."""
    for path, label in ((Path.cwd(), "<project>"), (Path.home(), "~")):
        p = str(path)
        if len(p) > 1:
            text = text.replace(p, label)
    return text


def build_report(exc: BaseException) -> dict:
    trace = scrub("".join(traceback.format_exception(type(exc), exc, exc.__traceback__)))
    if len(trace) > MAX_TRACE:
        trace = "...\n" + trace[-MAX_TRACE:]
    tb = traceback.extract_tb(exc.__traceback__)
    where = f" in {tb[-1].name}" if tb else ""
    fenced = trace.replace("```", "'''")
    return {
        "source": "cli",
        "kind": "bug",
        "title": f"CLI crash: {type(exc).__name__}{where}"[:120],
        "details": (
            f"The CLI crashed and the user chose to send this report.\n\n"
            f"Python {platform.python_version()} on {platform.system()} {platform.release()}\n\n"
            f"```\n{fenced}\n```"
        ),
        "version": __version__,
    }


def _interactive() -> bool:
    return sys.stdin.isatty() and sys.stderr.isatty() and not os.environ.get("CI")


def handle(exc: BaseException) -> int:
    """Print the crash, offer to report it, return the exit code."""
    traceback.print_exception(type(exc), exc, exc.__traceback__, file=sys.stderr)
    err = sys.stderr
    print("\nPercival crashed. Sorry about that.", file=err)
    endpoint = _endpoint()
    if not endpoint or not _interactive():
        print(f"Please tell us what happened at {REPORT_PAGE}", file=err)
        return 1
    print("We can send a crash report with only the error trace above and your Percival,\n"
          "Python and OS versions. No code, findings or files. It becomes a public GitHub issue.", file=err)
    try:
        answer = input("Send a crash report? [y/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        answer = ""
    if answer not in ("y", "yes"):
        print(f"Not sent. You can also report it at {REPORT_PAGE}", file=err)
        return 1
    try:
        res = httpx.post(endpoint, json=build_report(exc), timeout=10)
        data = res.json() if res.headers.get("content-type", "").startswith("application/json") else {}
        if res.status_code < 300:
            num = data.get("number")
            print(f"Thanks, sent{f' as issue #{num}' if num else ''}.", file=err)
        else:
            print(f"Couldn't send it ({data.get('error') or res.status_code}). Please use {REPORT_PAGE}", file=err)
    except httpx.HTTPError:
        print(f"Couldn't reach our server. Please use {REPORT_PAGE}", file=err)
    return 1
