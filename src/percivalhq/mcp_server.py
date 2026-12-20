"""stdio MCP server: lets the user's own coding agent scan, read findings, fix, and retest.

Percival never calls an LLM. The agent that is already editing the code does the fixing.
"""

from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path

from mcp.server.mcpserver import MCPServer

from percivalhq import telemetry
from percivalhq.findings import load_scan
from percivalhq.project import detect_stack
from percivalhq.scanner import run_retest, run_scan

INSTRUCTIONS = """\
Percival finds security holes in the app in the current project and verifies fixes.
Workflow: call `scan`, fix each finding in the code (most severe first) using its `fix` and `proof`
fields, then call `retest` to confirm. Never paste real secrets into the conversation. When a finding
says a key was exposed, tell the user to rotate that key; code changes alone do not make it safe."""

server = MCPServer(name="percival", instructions=INSTRUCTIONS)


def _root(path: str | None) -> Path:
    return Path(path or os.environ.get("PERCIVAL_PROJECT") or os.getcwd()).resolve()


@server.tool()
async def scan(path: str | None = None, url: str | None = None, static_only: bool = False,
               mode: str = "auto") -> dict:
    """Scan the project. Static: leaked keys, private key files, fake or typosquatted packages, known CVEs in
    dependencies, and code patterns for SQL/NoSQL injection, XSS, SSRF, CSRF, CORS, sessions and JWT. Live, with
    the app running on fake secrets (Docker sandbox, or this machine when Docker is missing): SQL/NoSQL
    injection, reflected XSS, SSRF, open redirects, CORS, security headers, session cookies, JWT forgery,
    cross-user data leaks, unauthenticated endpoints, stack traces and secrets in responses.

    Args:
        path: project folder; defaults to the current working directory.
        url: an already running local app to probe instead of booting the sandbox.
        static_only: skip the sandbox and live probes (fast, no Docker needed).
        mode: "auto" (Docker sandbox if Docker is running, otherwise start the app on this machine with fake
            keys), "sandbox" or "local".
    """
    if mode not in ("auto", "sandbox", "local"):
        return {"error": "mode must be auto, sandbox or local"}
    root = _root(path)
    result = await asyncio.to_thread(run_scan, root, url, not static_only, runner=mode)
    telemetry.track("scan", telemetry.scan_data(result, detect_stack(root)), via="mcp")
    return {"summary": result.summary(), "findings": [f.to_dict() for f in result.findings]}


@server.tool()
async def list_findings(path: str | None = None) -> dict:
    """Return the findings from the last scan without scanning again."""
    record = load_scan(_root(path))
    if record is None:
        return {"findings": [], "note": "No scan yet. Call scan first."}
    return {"scanned_at": record["scanned_at"], "findings": [f.to_dict() for f in record["findings"]]}


@server.tool()
async def retest(finding_id: str | None = None, path: str | None = None, url: str | None = None) -> dict:
    """Re-run the checks behind the last scan's findings (or one finding) and report fixed, still open and new.

    Args:
        finding_id: e.g. PRC-1a2b3c4d; omit to retest everything from the last scan.
        path: project folder; defaults to the current working directory.
        url: an already running local app to probe instead of booting the sandbox.
    """
    try:
        report = await asyncio.to_thread(run_retest, _root(path), finding_id, url)
    except (RuntimeError, KeyError) as exc:
        return {"error": str(exc)}
    telemetry.track("retest", {"fixed": len(report["fixed"]), "still_open": len(report["still_open"]),
                               "new": len(report["new"])}, via="mcp")
    return report


def serve() -> None:
    # Hundreds of probe requests would otherwise each log a line into the agent's MCP log.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    telemetry.notice_once()  # stderr only: stdout carries the MCP protocol
    server.run()
