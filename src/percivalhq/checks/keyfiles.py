"""Private key and certificate-store files in the project: .pem, .key, SSH keys, .p12/.pfx, .jks, service accounts.

A key file is reported when it holds a private key (certificates alone are public) and it is committed to
git, served to browsers, or not covered by .gitignore. No network calls.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

from percivalhq.findings import Finding
from percivalhq.project import CLIENT_BUILD_DIRS, SKIP_DIRS

KEY_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".ppk", ".asc", ".gpg", ".der", ".p8"}
KEY_NAMES = {"id_" + kind for kind in ("rsa", "dsa", "ecdsa", "ed25519")}  # default SSH key file names
BINARY_STORES = {".p12", ".pfx", ".jks", ".keystore"}
_PK = "PRIVATE" + " KEY"  # split so this file is not itself mistaken for a key
PRIVATE_RE = re.compile(rf"-----BEGIN (?:[A-Z]+ )?{_PK}-----|-----BEGIN PGP {_PK} BLOCK-----|PuTTY-User-Key-File")
SKIP_FILE_RE = re.compile(r"(^|/)(test|tests|fixtures|testdata|__tests__)/")


def _git(root: Path, *args: str, stdin: str | None = None) -> str | None:
    try:
        out = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, timeout=20, input=stdin)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return out.stdout if out.returncode in (0, 1) else None


def _candidates(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = Path(dirpath) / name
            lower = name.lower()
            if path.suffix.lower() in KEY_SUFFIXES or lower in KEY_NAMES or (
                    lower.endswith(".json") and any(k in lower for k in (
                        "service-account", "serviceaccount", "firebase-adminsdk", "credentials"))):
                yield path


def _holds_private_key(path: Path) -> bool:
    try:
        if path.stat().st_size > 2_000_000:
            return False
        data = path.read_bytes()
    except OSError:
        return False
    if path.suffix.lower() in BINARY_STORES:
        return True  # keystores exist to hold private keys
    text = data.decode("utf-8", errors="ignore")
    if path.suffix.lower() == ".json":
        try:
            doc = json.loads(text)
        except ValueError:
            return False
        return isinstance(doc, dict) and bool(doc.get("private_key"))
    return bool(PRIVATE_RE.search(text))


def scan_key_files(root: Path) -> list[Finding]:
    root = root.resolve()
    files = [p for p in _candidates(root) if not SKIP_FILE_RE.search(p.relative_to(root).as_posix())]
    files = [p for p in files if _holds_private_key(p)]
    if not files:
        return []
    rels = [p.relative_to(root).as_posix() for p in files]
    in_repo = _git(root, "rev-parse", "--is-inside-work-tree")
    tracked = ignored = None
    if in_repo and in_repo.strip() == "true":
        tracked = set((_git(root, "ls-files") or "").splitlines())
        ignored = set((_git(root, "check-ignore", "--stdin", stdin="\n".join(rels) + "\n") or "").splitlines())
    findings = []
    for rel in rels:
        if any(rel == d or rel.startswith(d + "/") for d in CLIENT_BUILD_DIRS):
            severity, title, proof = ("critical", f"Private key file {rel} is served to every visitor",
                                      f"Files in {rel.split('/')[0]}/ are public: anyone can download it.")
        elif tracked is not None and rel in tracked:
            severity, title, proof = ("critical", f"Private key file {rel} is committed to git",
                                      f"`git ls-files` lists {rel}, so everyone with the repo (and its history) has "
                                      "the key.")
        elif tracked is not None and rel not in ignored:
            severity, title, proof = ("medium", f"Private key file {rel} is not in .gitignore",
                                      "The next `git add .` commits it.")
        elif tracked is None:
            severity, title, proof = ("medium", f"Private key file {rel} sits in the project folder",
                                      "This folder is not a git repo, so the key ships with any copy or upload of it.")
        else:
            continue  # ignored and untracked: the right way to keep a local key
        fix = (f"Move {rel} out of the project and load it from a secret manager or an env var, and add the pattern "
               "(e.g. `*.pem`, `*.key`) to .gitignore")
        if severity == "critical":
            fix += f". Run `git rm --cached {rel}` and generate a new key: the old one is already exposed"
        findings.append(Finding(check="keyfiles", rule="keyfiles.private-key", severity=severity, title=title,
                                location=rel, evidence="file contains a private key", proof=proof, fix=fix + "."))
    return findings
