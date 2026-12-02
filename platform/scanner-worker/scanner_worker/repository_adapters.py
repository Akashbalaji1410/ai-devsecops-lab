"""Bounded, no-shell repository snapshot scanners; never return source or credentials."""
from __future__ import annotations
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

MAX_OUTPUT = 2_000_000
MAX_FINDINGS = 100
ENV_BLOCK = ('SECRET', 'TOKEN', 'PASSWORD', 'CREDENTIAL', 'PRIVATE_KEY', 'API_KEY', 'AUTH')

def installed(name: str) -> bool:
    return shutil.which(name) is not None

def _environment() -> dict[str, str]:
    env = {k:v for k,v in os.environ.items() if not any(word in k.upper() for word in ENV_BLOCK)}
    env.update({'SYFT_CHECK_FOR_APP_UPDATE':'false', 'OSV_SCANNER_NO_UPDATE':'true', 'GOTOOLCHAIN':'local', 'GRYPE_DB_AUTO_UPDATE':'false', 'GRYPE_CHECK_FOR_APP_UPDATE':'false', 'SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES':'false'})
    return env

def _execute(command: list[str], *, cwd: Path, timeout: int, success_codes: tuple[int, ...] = (0, 1)) -> tuple[dict, bytes]:
    if not installed(command[0]):
        return {'ok':False,'message':f'{command[0]} is not installed.'}, b''
    try:
        with subprocess.Popen(command, cwd=cwd, env=_environment(), shell=False,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as proc:
            try:
                output, _ = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill();proc.communicate()
                return {'ok':False,'message':'Scanner timed out.'}, b''
            if len(output) > MAX_OUTPUT:
                return {'ok':False,'message':'Scanner report exceeds the output limit.'}, b''
            # OSV and actionlint may use exit 1 to indicate findings.
            if proc.returncode not in success_codes:
                return {'ok':False,'message':f'Scanner exited with code {proc.returncode}.'}, b''
            return {'ok':True,'message':'Completed.'}, output
    except OSError:
        return {'ok':False,'message':'Scanner could not start.'}, b''

def _safe_location(value: object, root: Path) -> str:
    raw = str(value or '').replace('\\','/')
    base = root.resolve().as_posix()
    if raw.startswith(base + '/'):
        raw = raw[len(base)+1:]
    if not raw or raw.startswith('/') or ':' in raw or '..' in raw.split('/'):
        return '[redacted path]'
    return raw[:260]

def _finding(scanner: str, severity: str, title: str, location: str, remediation: str, line=None) -> dict:
    return {'scanner':scanner,'severity':severity,'title':title[:180],
            'location':location,'line':line if type(line) is int and line>0 else None,
            'remediation':remediation}

def normalize_osv(raw: object, root: Path) -> list[dict]:
    if not isinstance(raw,dict) or not isinstance(raw.get('results'),list):
        raise ValueError('Invalid OSV JSON report')
    findings=[]
    for result in raw['results']:
        if not isinstance(result,dict):continue
        source=result.get('source') or {}
        loc=_safe_location(source.get('path') if isinstance(source,dict) else '',root)
        for package in result.get('packages') or []:
            if not isinstance(package,dict):continue
            pkg=package.get('package') or {}
            name=re.sub(r'[^\w.+-]','',str(pkg.get('name','package')))[:75] if isinstance(pkg,dict) else 'package'
            for vuln in package.get('vulnerabilities') or []:
                if not isinstance(vuln,dict):continue
                ident=re.sub(r'[^A-Za-z0-9_.:-]','',str(vuln.get('id','OSV advisory')))[:90]
                findings.append(_finding('osv-scanner','HIGH',f'{ident}: {name}',loc,
                     'Review the OSV advisory and upgrade the affected dependency.'))
                if len(findings)>=MAX_FINDINGS:return findings
    return findings

def run_osv(root: Path, report: Path) -> tuple[dict,list[dict]]:
    # Offline is mandatory; failure to support offline mode must be reported, not silently retried online.
    manifest_names = {
        'requirements.txt', 'go.mod', 'go.sum', 'pom.xml',
        'package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml',
        'composer.lock', 'packages.lock.json',
    }
    if not any(
        path.is_file() and (path.name.endswith('.lock') or path.name in manifest_names)
        for path in root.rglob('*')
    ):
        return {'ok':False,'message':'Not assessed: no supported dependency manifests in snapshot.'},[]
    status,data=_execute(['osv-scanner','scan','source','--offline','--format','json','-r',str(root)],cwd=root,timeout=45)
    if not status['ok']:return status,[]
    try:
        raw=json.loads(data)
        findings=normalize_osv(raw,root)
    except (ValueError,UnicodeError):
        return {'ok':False,'message':'OSV-Scanner output was invalid or offline mode is unsupported.'},[]
    report.write_bytes(data)
    return {'ok':True,'message':'Completed in offline mode; advisory data must be available locally.'},findings

def run_syft(root: Path, report: Path) -> tuple[dict,list[dict]]:
    status,data=_execute(['syft',f'dir:{root}','-o','syft-json'],cwd=root,timeout=55,success_codes=(0,))
    if not status['ok']:return status,[]
    try:
        raw=json.loads(data)
        if not isinstance(raw,dict) or not isinstance(raw.get('artifacts'),list):raise ValueError()
    except (ValueError,UnicodeError):
        return {'ok':False,'message':'Syft SBOM output was invalid.'},[]
    report.write_bytes(data)
    return {'ok':True,'message':f'SBOM generated; {len(raw["artifacts"])} packages inventoried. SBOM inventory is not a vulnerability scan.'},[]

def normalize_actionlint(data: bytes, root: Path) -> list[dict]:
    findings=[]
    for line in data.splitlines():
        if not line.strip():continue
        issue=json.loads(line)
        if not isinstance(issue,dict) or 'message' not in issue:raise ValueError('Invalid actionlint output')
        # Do not return untrusted workflow snippets or arbitrary issue messages.
        kind=re.sub(r'[^A-Za-z0-9_.-]','',str(issue.get('kind','workflow')))[:70]
        findings.append(_finding('actionlint','MEDIUM',f'GitHub Actions workflow issue ({kind})',
            _safe_location(issue.get('filepath'),root),
            'Review the workflow syntax and actionlint diagnostic locally.',issue.get('line')))
        if len(findings)>=MAX_FINDINGS:break
    return findings

def run_actionlint(root: Path, report: Path) -> tuple[dict,list[dict]]:
    workflows=root/'.github'/'workflows'
    paths=sorted(p for p in workflows.glob('*') if p.is_file() and p.suffix in ('.yml','.yaml')) if workflows.is_dir() else []
    if not paths:return {'ok':False,'message':'Not assessed: no GitHub Actions workflow files.'},[]
    status, data = _execute(
        ['actionlint', '-no-color', '-format', '{{range .}}{{json .}}{{end}}',
         *map(str, paths)],
        cwd=root,
        timeout=25,
    )
    if not status['ok']:return status,[]
    try:findings=normalize_actionlint(data,root)
    except (ValueError,UnicodeError):return {'ok':False,'message':'actionlint output was invalid.'},[]
    # Report contains only normalized, non-sensitive fields.
    report.write_text(json.dumps(findings),encoding='utf-8')
    return {'ok':True,'message':'Completed; GitHub Actions workflow syntax only.'},findings


SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


def _safe_identifier(value: object, max_len: int = 96) -> str:
    return re.sub(r"[^a-zA-Z0-9_.:/@+-]", "", str(value or "unknown"))[:max_len]


def _severity(value: object) -> str:
    severity = str(value or "INFO").upper()
    return severity if severity in SEVERITIES else "INFO"


def normalize_grype(raw: object, root: Path) -> list[dict]:
    if not isinstance(raw, dict) or not isinstance(raw.get("matches"), list):
        raise ValueError("Grype report must contain matches")
    findings = []
    for match in raw["matches"][:MAX_FINDINGS]:
        if not isinstance(match, dict):
            continue
        vuln, artifact = match.get("vulnerability") or {}, match.get("artifact") or {}
        if not isinstance(vuln, dict) or not isinstance(artifact, dict):
            continue
        locs = artifact.get("locations") or []
        first = locs[0] if locs and isinstance(locs[0], dict) else {}
        location = _safe_location(first.get("path", ""), root)
        findings.append({"scanner": "grype", "severity": _severity(vuln.get("severity")),
            "title": f"{_safe_identifier(vuln.get('id'))}: {_safe_identifier(artifact.get('name'), 72)}",
            "location": location, "line": None,
            "remediation": "Review the package advisory and upgrade to a patched release."})
    return findings


def normalize_hadolint(raw: object, root: Path) -> list[dict]:
    if not isinstance(raw, list):
        raise ValueError("Hadolint report must be a list")
    levels = {"error": "HIGH", "warning": "MEDIUM", "info": "LOW", "style": "INFO", "ignore": "INFO"}
    findings = []
    for item in raw[:MAX_FINDINGS]:
        if not isinstance(item, dict):
            continue
        line = item.get("line")
        findings.append({"scanner": "hadolint", "severity": levels.get(str(item.get("level") or "").lower(), "INFO"),
            "title": f"{_safe_identifier(item.get('code'))}: Dockerfile lint finding",
            "location": _safe_location(item.get("file", ""), root),
            "line": line if type(line) is int and line > 0 else None,
            "remediation": "Review the Dockerfile instruction against the indicated Hadolint rule."})
    return findings


def run_grype(root: Path, report: Path) -> tuple[dict, list[dict]]:
    status, data = _execute(
        ['grype', f'dir:{root}', '--output', 'json'],
        cwd=root,
        timeout=55,
        success_codes=(0,),
    )
    if not status['ok']:
        return status, []
    try:
        findings = normalize_grype(json.loads(data), root)
    except (ValueError, TypeError, UnicodeError):
        return {'ok': False, 'message': 'Grype report format was not recognized.'}, []
    report.write_text(json.dumps(findings), encoding='utf-8')
    return status, findings


def run_hadolint(root: Path, report: Path) -> tuple[dict, list[dict]]:
    dockerfiles = sorted(
        path for path in root.rglob('*')
        if path.is_file() and (path.name == 'Dockerfile' or path.name.startswith('Dockerfile.'))
    )
    if not dockerfiles:
        return {'ok': False, 'message': 'Not assessed: no Dockerfile in the snapshot.'}, []
    status, data = _execute(
        ['hadolint', '--no-color', '--format', 'json', *map(str, dockerfiles)],
        cwd=root,
        timeout=25,
    )
    if not status['ok']:
        return status, []
    try:
        findings = normalize_hadolint(json.loads(data), root)
    except (ValueError, TypeError, UnicodeError):
        return {'ok': False, 'message': 'Hadolint report format was not recognized.'}, []
    report.write_text(json.dumps(findings), encoding='utf-8')
    return status, findings
