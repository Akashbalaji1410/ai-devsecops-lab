"""Bounded Bandit SAST adapter for synthetic, authorized Python file snapshots.

Does not execute snapshot code, include source excerpts, or return secrets.
"""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

MAX_BANDIT_FINDINGS = 100
BANDIT_TIMEOUT_SECONDS = 25
SEVERITIES = {"HIGH", "MEDIUM", "LOW"}

# Remediation guidance is static to avoid returning arbitrary scanner source excerpts.
REMEDIATION = {
    "B102": "Avoid exec(); use explicit parsing or a safe dispatcher.",
    "B103": "Restrict file permissions to the minimum required.",
    "B104": "Bind services to a restricted interface when possible.",
    "B105": "Move hardcoded credentials to a secrets manager or protected environment variables.",
    "B106": "Do not pass hardcoded credentials to functions.",
    "B107": "Do not use hardcoded credentials as default arguments.",
    "B108": "Use securely created temporary files and directories.",
    "B110": "Handle exceptions explicitly rather than silently ignoring failures.",
    "B113": "Set explicit connection and read timeouts for HTTP requests.",
    "B301": "Avoid unsafe deserialization of untrusted data.",
    "B303": "Use a modern cryptographic hash when security properties are required.",
    "B307": "Avoid eval(); use a safe parser or explicit validation.",
    "B311": "Use the secrets module for security-sensitive random values.",
    "B324": "Replace weak hashes with appropriate modern cryptographic algorithms.",
    "B602": "Avoid shell=True; use a fixed argument list and validate inputs.",
    "B603": "Review subprocess arguments and avoid untrusted executable paths.",
    "B604": "Avoid invoking subprocesses through a shell.",
    "B605": "Avoid shell command construction from untrusted data.",
    "B606": "Use a fixed executable and validated argument list.",
    "B607": "Use an explicit trusted executable path.",
    "B608": "Use parameterized database queries rather than string interpolation.",
    "B609": "Avoid untrusted wildcard expansion in shell commands.",
}


def installed() -> bool:
    return importlib.util.find_spec("bandit") is not None


def _relative_location(value: object, root: Path) -> str:
    path = str(value or "")
    prefix = str(root.resolve())
    if path.startswith(prefix + os.sep):
        path = path[len(prefix) + 1:]
    path = path.replace("\\", "/")
    if not path or path.startswith("/") or ".." in path.split("/") or ":" in path:
        return "[redacted path]"
    return path[:260]


def normalize_bandit(raw: object, root: Path) -> list[dict]:
    """Produce the same safe finding fields as existing Gitleaks/Trivy adapters."""
    if not isinstance(raw, dict) or not isinstance(raw.get("results"), list):
        raise ValueError("Bandit report must contain a results array")
    findings = []
    for issue in raw["results"][:MAX_BANDIT_FINDINGS]:
        if not isinstance(issue, dict):
            continue
        rule = str(issue.get("test_id") or "BANDIT")
        if not re.fullmatch(r"B\d{3,4}", rule):
            rule = "BANDIT"
        severity = str(issue.get("issue_severity") or "LOW").upper()
        if severity not in SEVERITIES:
            severity = "LOW"
        line = issue.get("line_number")
        findings.append({
            "scanner": "bandit",
            "severity": severity,
            "title": f"{rule}: Python security finding",
            "location": _relative_location(issue.get("filename"), root),
            "line": line if type(line) is int and line > 0 else None,
            "remediation": REMEDIATION.get(rule, "Review the flagged Python operation and apply secure coding practices."),
        })
    return findings


def run_bandit(root: Path, report: Path) -> tuple[dict, list[dict]]:
    """Run Python SAST without executing user code or invoking a shell."""
    if not any(root.rglob("*.py")):
        return {"ok": False, "message": "Not assessed: no Python .py files in the selected snapshot."}, []
    if not installed():
        return {"ok": False, "message": "Bandit is not installed in the worker Python environment."}, []

    report.unlink(missing_ok=True)
    command = [sys.executable, "-m", "bandit", "-r", str(root), "-f", "json", "-o", str(report), "-q"]
    clean_env = {k: v for k, v in os.environ.items() if k not in (
        "SCANNER_WORKER_SHARED_SECRET", "GITHUB_TOKEN", "GITLAB_TOKEN",
        "GITLAB_OAUTH_CLIENT_SECRET", "GITHUB_OAUTH_CLIENT_SECRET",
    )}
    try:
        completed = subprocess.run(
            command, shell=False, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env=clean_env, timeout=BANDIT_TIMEOUT_SECONDS, check=False,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "message": "Bandit timed out."}, []
    except OSError:
        return {"ok": False, "message": "Bandit failed to start."}, []

    # Bandit returns 1 when findings are present. Other return codes indicate errors.
    if completed.returncode not in (0, 1):
        return {"ok": False, "message": f"Bandit exited with code {completed.returncode}."}, []
    if not report.is_file():
        return {"ok": False, "message": "Bandit did not create a report."}, []
    try:
        raw = json.loads(report.read_text(encoding="utf-8-sig"))
        if not isinstance(raw, dict) or not isinstance(raw.get("errors"), list):
            raise ValueError("Bandit report missing errors list")
        if raw["errors"]:
            return {"ok": False, "message": "Bandit could not analyze one or more Python files."}, []
        findings = normalize_bandit(raw, root)
    except (ValueError, OSError, UnicodeError):
        return {"ok": False, "message": "Bandit report was invalid."}, []
    return {"ok": True, "message": "Completed; Python source snapshot only, no code execution."}, findings
