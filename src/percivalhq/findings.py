"""Finding model and the on-disk scan record (.percival/last-scan.json)."""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

SEVERITIES = ["info", "low", "medium", "high", "critical"]


def severity_rank(severity: str) -> int:
    return SEVERITIES.index(severity)


@dataclass
class Finding:
    check: str  # which check produced it: secrets | packages | idor | exposure | canary
    rule: str  # specific rule id, e.g. secrets.stripe-live-key
    severity: str
    title: str
    location: str  # file:line, package name or URL
    evidence: str = ""  # masked, never a full secret
    proof: str = ""  # reproduction, usually a curl command
    fix: str = ""  # what the coding agent should change
    id: str = field(default="")

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity {self.severity!r}")
        if not self.id:
            digest = hashlib.sha1(f"{self.rule}|{self.location}".encode()).hexdigest()
            self.id = f"PRC-{digest[:8]}"

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        return cls(**data)


def mask(secret: str) -> str:
    """Show only enough of a secret to recognise it."""
    if len(secret) <= 10:
        return secret[:2] + "…"
    return f"{secret[:6]}…{secret[-4:]}"


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-severity_rank(f.severity), f.check, f.location))


def state_dir(project: Path) -> Path:
    return project / ".percival"


def save_scan(project: Path, findings: list[Finding], meta: dict) -> Path:
    directory = state_dir(project)
    directory.mkdir(exist_ok=True)
    (directory / ".gitignore").write_text("*\n", encoding="utf-8")
    path = directory / "last-scan.json"
    record = {"scanned_at": int(time.time()), "meta": meta, "findings": [f.to_dict() for f in findings]}
    path.write_text(json.dumps(record, indent=2), encoding="utf-8")
    return path


def load_scan(project: Path) -> dict | None:
    path = state_dir(project) / "last-scan.json"
    if not path.exists():
        return None
    record = json.loads(path.read_text(encoding="utf-8"))
    record["findings"] = [Finding.from_dict(f) for f in record["findings"]]
    return record
