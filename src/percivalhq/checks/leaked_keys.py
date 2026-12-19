"""Leaked-key check: keys in client bundles, public env vars and committed dotenv files.

Deterministic regexes plus a JWT decode for Supabase service_role keys. No network calls.
"""

from __future__ import annotations

import base64
import json
import re
import subprocess
from pathlib import Path

from percivalhq.findings import Finding, mask
from percivalhq.project import is_client_file, is_env_file, iter_files

# (rule, title, regex, severity when found in server-only code)
PATTERNS: list[tuple[str, str, re.Pattern[str], str]] = [
    ("stripe-live-secret", "Stripe live secret key", re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}"), "high"),
    ("anthropic-key", "Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}"), "high"),
    ("openai-key", "OpenAI API key", re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}"), "high"),
    ("aws-access-key", "AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "high"),
    ("github-token", "GitHub token", re.compile(r"\b(?:ghp|gho|ghs|ghu)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}"), "high"),
    ("slack-token", "Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}"), "high"),
    ("resend-key", "Resend API key", re.compile(r"\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{16,}"), "high"),
    ("private-key", "Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "high"),
]
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")

PUBLIC_PREFIXES = ("NEXT_PUBLIC_", "VITE_", "REACT_APP_", "EXPO_PUBLIC_", "NUXT_PUBLIC_", "PUBLIC_")
SECRET_NAME_RE = re.compile(r"SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|OPENAI|ANTHROPIC|_TOKEN$|WEBHOOK|DATABASE_URL|SK_LIVE")
PUBLIC_OK_RE = re.compile(r"ANON_KEY|PUBLISHABLE|_PK$|SITE_KEY|MEASUREMENT_ID|DSN$")
ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*(.*)$")
SUPABASE_FIX = (
    "The service_role key bypasses every Row Level Security policy. Use it only in server code, read it from a "
    "server-only env var, use the anon key in the browser, and rotate it in Supabase (Project Settings > API)."
)


def jwt_role(token: str) -> str | None:
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload)).get("role")
    except (ValueError, IndexError, json.JSONDecodeError, AttributeError):
        return None


def _git_tracked(root: Path) -> set[str] | None:
    try:
        out = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if out.returncode != 0:
        return None
    return set(out.stdout.splitlines())


def scan_leaked_keys(root: Path) -> list[Finding]:
    root = root.resolve()
    findings: list[Finding] = []
    tracked = _git_tracked(root)
    seen: set[tuple[str, str]] = set()

    for path in iter_files(root):
        rel = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        if is_env_file(path):
            findings += _scan_env_file(rel, text, tracked)
            continue

        client = is_client_file(root, path)
        for lineno, line in enumerate(text.splitlines(), 1):
            for rule, title, pattern, server_sev in PATTERNS:
                for match in pattern.finditer(line):
                    if (rule, match.group(0)) in seen:
                        continue
                    seen.add((rule, match.group(0)))
                    findings.append(_key_finding(rule, title, rel, lineno, match.group(0), client, server_sev))
            for match in JWT_RE.finditer(line):
                token = match.group(0)
                if jwt_role(token) != "service_role" or ("supabase", token) in seen:
                    continue
                seen.add(("supabase", token))
                findings.append(
                    _key_finding("supabase-service-role", "Supabase service_role key", rel, lineno, token,
                                 client, "high", fix=SUPABASE_FIX)
                )
    return findings


def _key_finding(rule, title, rel, lineno, value, client, server_sev, fix="") -> Finding:
    if client:
        return Finding(
            check="secrets",
            rule=f"secrets.{rule}",
            severity="critical",
            title=f"{title} shipped to the browser",
            location=f"{rel}:{lineno}",
            evidence=mask(value),
            proof=f"Anyone can open DevTools > Sources and read it from {rel}.",
            fix=fix or "Move this call to a server route or server action, read the key from a server-only env var "
                       "(no NEXT_PUBLIC_ or VITE_ prefix), rebuild, then rotate the key because it is already public.",
        )
    return Finding(
        check="secrets",
        rule=f"secrets.{rule}",
        severity=server_sev,
        title=f"Hardcoded {title} in source",
        location=f"{rel}:{lineno}",
        evidence=mask(value),
        proof=f"The key is written in {rel}, so it is also in your git history.",
        fix=fix or "Load the key from an environment variable, remove it from the code, and rotate it because it "
                   "is in git history.",
    )


def _scan_env_file(rel: str, text: str, tracked: set[str] | None) -> list[Finding]:
    findings: list[Finding] = []
    name_only = rel.rsplit("/", 1)[-1]
    if name_only.endswith((".example", ".sample", ".template")):
        return findings
    if tracked is not None and rel in tracked:
        findings.append(
            Finding(
                check="secrets",
                rule="secrets.dotenv-committed",
                severity="high",
                title="Env file with real values is committed to git",
                location=rel,
                proof=f"`git ls-files` lists {rel}, so anyone with access to the repo has every key in it.",
                fix=f"Add {name_only} to .gitignore, run `git rm --cached {rel}`, and rotate every key it holds.",
            )
        )
    for lineno, line in enumerate(text.splitlines(), 1):
        m = ENV_LINE_RE.match(line)
        if not m:
            continue
        name, value = m.group(1), m.group(2).strip().strip("'\"")
        prefix = next((p for p in PUBLIC_PREFIXES if name.startswith(p)), None)
        if not value or prefix is None:
            continue
        bare = name[len(prefix):]
        value_is_key = (JWT_RE.fullmatch(value) and jwt_role(value) == "service_role") or any(
            p.search(value) for _, _, p, _ in PATTERNS
        )
        if value_is_key or (SECRET_NAME_RE.search(bare) and not PUBLIC_OK_RE.search(bare)):
            findings.append(
                Finding(
                    check="secrets",
                    rule="secrets.public-env-secret",
                    severity="critical" if value_is_key else "high",
                    title=f"Secret exposed through a public env var ({name})",
                    location=f"{rel}:{lineno}",
                    evidence=f"{name}={mask(value)}",
                    proof=f"Variables starting with {prefix} are inlined into the client bundle at build time, so "
                          f"every visitor can read this value.",
                    fix=f"Rename it without the {prefix} prefix, use it only in server code, rebuild, and rotate "
                        f"the key.",
                )
            )
    return findings
