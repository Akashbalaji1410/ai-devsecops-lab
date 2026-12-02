"""Bounded, consent-based scanning of public GitHub repositories and uploaded files.

No clone, git history, code execution, archive extraction, arbitrary URL fetch, or
provider credential transfer. All scanner subprocesses run in the isolated worker.
"""
from __future__ import annotations
import base64
from collections import Counter, deque
from datetime import datetime, timezone
import hashlib
import hmac
import io
import json
import os
import re
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request as UrlRequest, build_opener, HTTPRedirectHandler
from xml.sax.saxutils import escape

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

router = APIRouter(prefix='/api/security/real', tags=['Real source security assessment'])
MAX_FILES = 12
MAX_FILE_BYTES = 48000
MAX_TOTAL_BYTES = 240000
MAX_REQUEST_BYTES = 350000
MAX_FINDINGS = 100
ALLOWED_EXT = ('.py','.js','.jsx','.ts','.tsx','.json','.yaml','.yml','.toml','.xml','.tf','.md','.txt','.lock','.sh','.go','.java','.gradle','.rb','.properties')
ALLOWED_NAMES = {'Dockerfile','requirements.txt','Pipfile','Pipfile.lock','Gemfile','Gemfile.lock','go.mod','go.sum','package-lock.json','yarn.lock','pnpm-lock.yaml','pom.xml','build.gradle','build.gradle.kts','.gitlab-ci.yml','.gitignore'}
SCANNERS = {'gitleaks','trivy','bandit'}
RATE = {}
RATE_LOCK = threading.Lock()
GATE = threading.BoundedSemaphore(2)

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise HTTPError(req.full_url, code, 'Redirects disabled', headers, fp)

HTTP = build_opener(NoRedirect)

class PublicRepoBody(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    url: str = Field(min_length=24, max_length=240)
    engines: list[str] = Field(min_length=1, max_length=3)
    consent: bool

class PdfBody(BaseModel):
    model_config = ConfigDict(extra='forbid')
    assessment: dict


def check_origin(request: Request):
    origin = request.headers.get('origin')
    if origin:
        expected = os.getenv('PUBLIC_BASE_URL') or os.getenv('APP_BASE_URL') or 'https://jaibalaji-portfolio.vercel.app'
        if origin.rstrip('/') != expected.rstrip('/'):
            raise HTTPException(403, 'Cross-origin assessment requests are not allowed.')
    if request.headers.get('sec-fetch-site') == 'cross-site':
        raise HTTPException(403, 'Cross-site assessment requests are not allowed.')


def rate_limit(request: Request):
    # Best-effort per-instance throttle. A shared durable limiter is required before open public scaling.
    ip = (request.headers.get('x-forwarded-for') or request.client.host or 'unknown').split(',')[0].strip()[:64]
    now = time.monotonic()
    with RATE_LOCK:
        if len(RATE) > 3000:
            RATE.clear()
        history = RATE.setdefault(ip, deque())
        while history and now-history[0] > 60:
            history.popleft()
        if len(history) >= 3:
            raise HTTPException(429, 'Assessment rate limit reached. Try again later.')
        history.append(now)


def check_engines(engines: list[str], consent: bool):
    if not consent:
        raise HTTPException(422, 'You must confirm authorization to scan this content.')
    if not engines or len(engines) != len(set(engines)) or not set(engines).issubset(SCANNERS):
        raise HTTPException(422, 'Unsupported scanner selection.')


def safe_path(value: str) -> str:
    if not value or len(value) > 240 or '\\' in value or '\x00' in value or ':' in value or value.startswith('/'):
        raise HTTPException(422, 'Invalid file path.')
    parts = value.split('/')
    if len(parts) > 10 or any(p in ('', '.', '..', '.git', '.svn') for p in parts):
        raise HTTPException(422, 'Invalid file path.')
    if any(p.startswith('.') and p not in ('.github','.gitignore','.gitlab-ci.yml') for p in parts):
        raise HTTPException(422, 'Hidden paths are not supported.')
    name = parts[-1]
    if name not in ALLOWED_NAMES and not name.endswith(ALLOWED_EXT):
        raise HTTPException(422, 'Unsupported file type.')
    return value


def read_limited(url: str, max_bytes: int) -> dict:
    # The only allowed outbound source is GitHub's fixed HTTPS API host.
    parts = urlsplit(url)
    if parts.scheme != 'https' or parts.hostname != 'api.github.com' or parts.port or parts.username or parts.password:
        raise HTTPException(422, 'Unsupported repository API target.')
    req = UrlRequest(url, headers={'Accept':'application/vnd.github+json', 'User-Agent':'AI-DevSecOps-ReadOnly-Scanner', 'X-GitHub-Api-Version':'2022-11-28'})
    try:
        with HTTP.open(req, timeout=8) as resp:
            if resp.status != 200:
                raise HTTPException(502, 'GitHub API did not return a successful response.')
            raw = resp.read(max_bytes + 1)
    except HTTPError as exc:
        if exc.code in (403, 429):
            raise HTTPException(429, 'GitHub API rate limit reached.')
        if exc.code == 404:
            raise HTTPException(404, 'Public repository or file not found.')
        raise HTTPException(502, 'GitHub API request failed.')
    except (URLError, TimeoutError, OSError):
        raise HTTPException(502, 'GitHub API unavailable.')
    if len(raw) > max_bytes:
        raise HTTPException(413, 'Repository metadata exceeds the bounded scan limit.')
    try:
        value = json.loads(raw)
    except ValueError:
        raise HTTPException(502, 'Invalid GitHub API response.')
    if not isinstance(value, dict):
        raise HTTPException(502, 'Invalid GitHub API response.')
    return value


def github_snapshot(url: str) -> tuple[list[dict], str]:
    parsed = urlsplit(url)
    if parsed.scheme != 'https' or parsed.netloc.lower() not in ('github.com','www.github.com') or parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise HTTPException(422, 'Enter a public https://github.com/owner/repository URL.')
    match = re.fullmatch(r'/([A-Za-z0-9-]{1,39})/([A-Za-z0-9_.-]{1,100})(?:/)?', parsed.path)
    if not match:
        raise HTTPException(422, 'Only GitHub repository root URLs are supported.')
    owner, repo = match.groups()
    repo = repo.removesuffix('.git')
    if repo in ('.','..') or not repo:
        raise HTTPException(422, 'Invalid repository name.')
    api = f'https://api.github.com/repos/{quote(owner)}/{quote(repo)}'
    info = read_limited(api, 80000)
    if info.get('private') is not False or info.get('archived') is True:
        raise HTTPException(422, 'Only accessible, non-archived public repositories are supported here. Use GitHub login for private repositories.')
    branch = info.get('default_branch')
    if not isinstance(branch,str) or len(branch)>180:
        raise HTTPException(502, 'Invalid repository default branch.')
    tree = read_limited(api+'/git/trees/'+quote(branch, safe='')+'?recursive=1', 900000)
    if tree.get('truncated'):
        raise HTTPException(413, 'Repository tree is too large for a bounded assessment.')
    entries = tree.get('tree')
    if not isinstance(entries,list):
        raise HTTPException(502, 'Invalid repository tree.')
    candidates = []
    for entry in entries:
        if not isinstance(entry,dict) or entry.get('type')!='blob':
            continue
        path, size = entry.get('path'), entry.get('size')
        if not isinstance(path,str) or not isinstance(size,int) or not 0 < size <= MAX_FILE_BYTES:
            continue
        try:
            safe_path(path)
        except HTTPException:
            continue
        candidates.append((path,size))
    # Deterministic bounded selection, not a full-repository scan.
    candidates.sort(key=lambda x:(0 if x[0].endswith(('.lock','.toml','.tf','.yaml','.yml','.py')) else 1,x[0]))
    files = []
    total = 0
    for path, size in candidates:
        if len(files) >= MAX_FILES:
            break
        if total + size > MAX_TOTAL_BYTES:
            continue
        item = read_limited(api+'/contents/'+quote(path, safe='/')+'?ref='+quote(branch,safe=''), 115000)
        if item.get('type')!='file' or item.get('encoding')!='base64' or not isinstance(item.get('content'),str):
            continue
        try:
            raw = base64.b64decode(item['content'],validate=False)
        except (ValueError, TypeError):
            continue
        if not raw or len(raw)>MAX_FILE_BYTES or b'\x00' in raw:
            continue
        total += len(raw)
        files.append({'path':path,'content_b64':base64.b64encode(raw).decode('ascii')})
    if not files:
        raise HTTPException(422, 'No supported source files found within the size limits.')
    return files, f'{owner}/{repo}'


def worker_scan(files: list[dict], engines: list[str], source: str) -> dict:
    from extended_worker_bridge import _base
    endpoint = _base()+'/scan'
    secret = os.getenv('SCANNER_WORKER_SHARED_SECRET','')
    if len(secret) < 32:
        raise HTTPException(503, 'Isolated scanner worker authentication is not configured.')
    raw = json.dumps({'files':files,'engines':engines},separators=(',',':')).encode('utf-8')
    if len(raw)>420000:
        raise HTTPException(413, 'Assessment payload exceeds worker limits.')
    timestamp = str(int(time.time()))
    signature = hmac.new(secret.encode(),timestamp.encode()+b'.'+raw,hashlib.sha256).hexdigest()
    req = UrlRequest(endpoint,data=raw,headers={
        'Content-Type':'application/json',
        'X-Scanner-Timestamp':timestamp,
        'X-Scanner-Signature':signature,
    },method='POST')
    try:
        with HTTP.open(req,timeout=95) as resp:
            response = resp.read(230000)
    except HTTPError as exc:
        if exc.code == 429:
            raise HTTPException(429, 'Scanner worker is busy.')
        raise HTTPException(502, 'Isolated scanner rejected the assessment.')
    except (URLError, TimeoutError, OSError):
        raise HTTPException(503, 'Isolated scanner is offline or timed out.')
    try:
        result = json.loads(response)
    except ValueError:
        raise HTTPException(502, 'Invalid isolated scanner response.')
    if not isinstance(result,dict) or result.get('schema_version')!='real-scanners-v1':
        raise HTTPException(502, 'Unexpected isolated scanner response.')
    result['source'] = source[:140]
    result['assessed_at'] = datetime.now(timezone.utc).isoformat()
    result['real_assessment'] = True
    result['scope'] = 'Bounded snapshot of up to 12 files, without repository history'
    return result


@router.post('/public-repository')
def scan_public(body: PublicRepoBody, request: Request):
    check_origin(request)
    rate_limit(request)
    check_engines(body.engines,body.consent)
    if not GATE.acquire(blocking=False):
        raise HTTPException(429, 'Assessment capacity reached.')
    try:
        files, source = github_snapshot(body.url)
        return worker_scan(files,body.engines,source)
    finally:
        GATE.release()


@router.post('/upload')
async def scan_upload(request: Request, files: list[UploadFile] = File(...), engines: str = Form(...), consent: bool = Form(False)):
    check_origin(request)
    rate_limit(request)
    try:
        selected = json.loads(engines)
    except ValueError:
        raise HTTPException(422, 'Invalid scanner selection.')
    if not isinstance(selected,list):
        raise HTTPException(422, 'Invalid scanner selection.')
    check_engines(selected,consent)
    if not 1 <= len(files) <= MAX_FILES:
        raise HTTPException(413, 'Upload between 1 and 12 source files.')
    if not GATE.acquire(blocking=False):
        raise HTTPException(429, 'Assessment capacity reached.')
    try:
        snapshots=[]
        seen=set()
        total=0
        for upload in files:
            name = safe_path(upload.filename or '')
            if name in seen:
                raise HTTPException(422, 'Duplicate filenames.')
            seen.add(name)
            raw = await upload.read(MAX_FILE_BYTES+1)
            if not raw or len(raw)>MAX_FILE_BYTES or b'\x00' in raw:
                raise HTTPException(413, 'File is empty, binary, or exceeds 48 KB.')
            total += len(raw)
            if total>MAX_TOTAL_BYTES:
                raise HTTPException(413, 'Total uploaded content exceeds 240 KB.')
            snapshots.append({'path':name,'content_b64':base64.b64encode(raw).decode('ascii')})
        return worker_scan(snapshots,selected,'user-uploaded files')
    finally:
        GATE.release()
        for upload in files:
            await upload.close()


@router.post('/report.pdf')
def pdf_report(body: PdfBody, request: Request):
    check_origin(request)
    rate_limit(request)
    return render_scanner_pdf(body.assessment)

def render_scanner_pdf(data: dict, max_findings: int = MAX_FINDINGS, connected: bool = False):
    if data.get('schema_version') != 'real-scanners-v1' or data.get('real_assessment') is not True:
        raise HTTPException(422, 'Only real scanner results can be rendered.')
    findings = data.get('findings')
    if not isinstance(findings,list) or len(findings)>max_findings:
        raise HTTPException(422, 'Invalid findings.')
    buffer = io.BytesIO()
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name='ReportTitleCustom',parent=styles['Title'],textColor=colors.HexColor('#146b5c'),fontSize=19,spaceAfter=15))
    styles.add(ParagraphStyle(name='ReportBodyCustom',parent=styles['BodyText'],fontSize=9,leading=13,spaceAfter=6))
    doc = SimpleDocTemplate(buffer,pagesize=A4,rightMargin=36,leftMargin=36,topMargin=42,bottomMargin=42)
    def clean(v,limit=200):
        return escape(str(v or '')[:limit])
    story=[Paragraph('AI DevSecOps | Security Assessment',styles['ReportTitleCustom']),
           Paragraph('Source: '+clean(data.get('source')),styles['ReportBodyCustom']),
           Paragraph('Assessed: '+clean(data.get('assessed_at')),styles['ReportBodyCustom']),
           Paragraph('Scope: bounded snapshot; not a full repository or Git history scan.',styles['ReportBodyCustom']),Spacer(1,12)]
    counts = data.get('severity_counts') or {}
    story.append(Paragraph('Findings by severity',styles['Heading2']))
    story.append(Paragraph(' | '.join(f'{level}: {int(counts.get(level,0)) if str(counts.get(level,0)).isdigit() else 0}' for level in ('CRITICAL','HIGH','MEDIUM','LOW','INFO')),styles['ReportBodyCustom']))
    statuses = data.get('engines') or {}
    story.append(Paragraph('Scanner execution',styles['Heading2']))
    for engine, status in list(statuses.items())[:6 if connected else 3]:
        if not isinstance(status,dict):continue
        story.append(Paragraph(clean(engine)+': '+('Completed' if status.get('ok') else 'Incomplete')+' - '+clean(status.get('message')),styles['ReportBodyCustom']))
    story.append(Paragraph('Findings',styles['Heading2']))
    if not findings:
        story.append(Paragraph('No findings reported by completed scanners within this bounded scope. This does not establish that the source is secure.',styles['ReportBodyCustom']))
    for idx, finding in enumerate(findings[:max_findings if connected else 60],1):
        if not isinstance(finding,dict):continue
        story.append(Paragraph(f"{idx}. [{clean(finding.get('severity'),15)}] {clean(finding.get('title'))}",styles['Heading4']))
        story.append(Paragraph('File: '+clean(finding.get('location'))+' | Scanner: '+clean(finding.get('scanner'),30),styles['ReportBodyCustom']))
        story.append(Paragraph('Remediation: '+clean(finding.get('remediation'),500),styles['ReportBodyCustom']))
    story.append(Spacer(1,12))
    story.append(Paragraph('Privacy: source files are not included in this report. Secret values are not returned by scanner normalizers.',styles['ReportBodyCustom']))
    doc.build(story)
    return Response(buffer.getvalue(),media_type='application/pdf',headers={'Content-Disposition':'attachment; filename="security-assessment.pdf"','Cache-Control':'no-store'})
