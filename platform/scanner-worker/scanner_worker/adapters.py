"""Adapted from uploaded run_gitleaks.py, run_trivy_all.py and normalize_all_findings.py.

Unlike the uploaded standalone scripts, these functions only scan a caller-supplied
snapshot directory. They never scan the worker host, local Docker images, or Git
history, and they never return detected credential values.
"""
from __future__ import annotations
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any

MAX_FINDINGS = 100
SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


def relative_location(path: Any, root: Path) -> str:
    """Strip worker temporary-directory prefixes from output paths."""
    value = str(path or "")
    prefix = str(root.resolve())
    if value.startswith(prefix + os.sep):
        value = value[len(prefix) + 1:]
    value = value.replace("\\", "/")
    if value.startswith("/") or ".." in value.split("/"):
        return "[redacted path]"
    return value[:260]


def normalize_gitleaks(raw: Any, root: Path) -> list[dict]:
    """Preserve user-provided Gitleaks normalizer's no-secret-values policy."""
    if not isinstance(raw, list):
        raise ValueError("Gitleaks report must be a JSON array")
    findings = []
    for item in raw[:MAX_FINDINGS]:
        if not isinstance(item, dict):
            continue
        rule = str(item.get("RuleID") or "unknown")[:80]
        findings.append({
            "scanner": "gitleaks", "severity": "HIGH",
            "title": "Potential secret: " + re.sub(r"[^a-zA-Z0-9_.-]", "", rule),
            "location": relative_location(item.get("File", ""), root),
            "line": item.get("StartLine") if isinstance(item.get("StartLine"), int) else None,
            "remediation": "Verify securely; revoke or rotate if real, then remove the credential from source and history.",
        })
    return findings


def normalize_trivy(raw: Any, root: Path) -> list[dict]:
    """Normalize vulnerabilities, misconfigurations, and secrets from Trivy JSON."""
    if not isinstance(raw, dict) or not isinstance(raw.get("Results"), list):
        raise ValueError("Trivy JSON must contain a Results array")
    findings = []
    for result in raw["Results"]:
        if not isinstance(result, dict):
            continue
        path = relative_location(result.get("Target", ""), root)
        for v in result.get("Vulnerabilities") or []:
            if not isinstance(v, dict):
                continue
            severity = str(v.get("Severity") or "INFO").upper()
            if severity not in SEVERITIES:severity="INFO"
            advisory = re.sub(r"[^A-Za-z0-9_.:-]", "", str(v.get("VulnerabilityID") or "Advisory"))[:100]
            package = str(v.get("PkgName") or "package")[:90]
            fixed = str(v.get("FixedVersion") or "")[:90]
            findings.append({"scanner":"trivy","severity":severity,
                             "title":advisory+": "+package,"location":path,"line":None,
                             "remediation":("Upgrade to fixed version "+fixed) if fixed else "Review advisory and upgrade or mitigate."})
        for m in result.get("Misconfigurations") or []:
            if not isinstance(m, dict):continue
            severity = str(m.get("Severity") or "INFO").upper()
            if severity not in SEVERITIES:severity="INFO"
            title = str(m.get("ID") or "Misconfiguration")[:70]
            loc = relative_location(m.get("FilePath") or result.get("Target", ""), root)
            line = (m.get("CauseMetadata") or {}).get("StartLine")
            findings.append({"scanner":"trivy","severity":severity,
                             "title":title+": "+str(m.get("Title") or "Configuration issue")[:110],
                             "location":loc,"line":line if isinstance(line,int) else None,
                             "remediation":"Review the configuration and apply least-privilege controls."})
        for s in result.get("Secrets") or []:
            if not isinstance(s, dict):continue
            severity = str(s.get("Severity") or "HIGH").upper()
            if severity not in SEVERITIES:severity="HIGH"
            findings.append({"scanner":"trivy","severity":severity,
                             "title":"Potential secret: "+str(s.get("RuleID") or "secret")[:90],
                             "location":relative_location(s.get("Target") or result.get("Target", ""),root),
                             "line":s.get("StartLine") if isinstance(s.get("StartLine"),int) else None,
                             "remediation":"Verify and rotate exposed credentials; never publish secret values."})
        if len(findings)>=MAX_FINDINGS:break
    return findings[:MAX_FINDINGS]


def run_process(command: list[str], *, timeout: int) -> tuple[bool, str]:
    """Fixed argv only; no shell, no scanner secrets in environment, no stdin."""
    clean_env={k:v for k,v in os.environ.items() if k not in (
        "SCANNER_WORKER_SHARED_SECRET","GITHUB_TOKEN","GITLAB_TOKEN","GITLAB_OAUTH_CLIENT_SECRET")}
    try:
        completed=subprocess.run(command, shell=False, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=clean_env,
            timeout=timeout,check=False)
    except FileNotFoundError:
        return False,"Scanner binary is missing."
    except subprocess.TimeoutExpired:
        return False,"Scanner timed out."
    except OSError:
        return False,"Scanner failed to start."
    if completed.returncode!=0:
        return False,"Scanner exited with code "+str(completed.returncode)+"."
    return True,"Completed"


def run_gitleaks(root: Path, report: Path) -> tuple[dict,list[dict]]:
    # Adapted from user's directory scan. Git history is not present in a file snapshot.
    report.unlink(missing_ok=True)
    command=["gitleaks","dir",str(root),"--report-format","json","--report-path",str(report),
             "--redact=100","--exit-code","0","--no-banner"]
    ok,message=run_process(command,timeout=35)
    if not ok:return {"ok":False,"message":message},[]
    if not report.exists():
        return {"ok":False,"message":"Gitleaks did not create a report."},[]
    try:
        findings=normalize_gitleaks(json.loads(report.read_text(encoding="utf-8-sig")),root)
    except (ValueError,OSError):
        return {"ok":False,"message":"Gitleaks report was invalid."},[]
    return {"ok":True,"message":"Completed; Git history not included in snapshot."},findings


def run_trivy(root: Path, report: Path) -> tuple[dict,list[dict]]:
    # Adapted from user's filesystem and configuration scans. No host Docker image discovery.
    report.unlink(missing_ok=True)
    command=["trivy","fs","--scanners","vuln,misconfig,secret", "--skip-db-update",
             "--skip-check-update","--offline-scan","--format","json","--output",str(report),
             "--timeout","60s",str(root)]
    ok,message=run_process(command,timeout=80)
    if not ok:return {"ok":False,"message":message+" Check prewarmed Trivy databases."},[]
    if not report.exists():return {"ok":False,"message":"Trivy did not create a report."},[]
    try:
        findings=normalize_trivy(json.loads(report.read_text(encoding="utf-8-sig")),root)
    except (ValueError,OSError):
        return {"ok":False,"message":"Trivy report was invalid."},[]
    return {"ok":True,"message":"Completed; file snapshot only, no image scan."},findings
