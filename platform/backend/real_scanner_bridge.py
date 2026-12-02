"""Authenticated adapter to an isolated Trivy/Gitleaks worker.

Read-only provider sessions remain on Vercel. The worker receives only selected
file snapshots after explicit user consent, never GitHub/GitLab OAuth tokens.
"""
import base64
import hashlib
import hmac
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, deque
from datetime import datetime, timezone

from fastapi import APIRouter, Cookie, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from repository_scans import authorize, source_files, origin_check
from repository_quota import limit_github_account
from connected_report_receipt import attach_receipt
from platform_integrations import OPENER

router=APIRouter(tags=["Isolated Real Security Scanners"])
ALLOWED=("gitleaks","trivy")
MAX_FILES=12
MAX_BYTES=48000
MAX_TOTAL=240000
gate=threading.BoundedSemaphore(2)
requests=deque(maxlen=100)
lock=threading.Lock()

class RunRequest(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    provider:str=Field(pattern="^(github|gitlab)$")
    repository_id:int=Field(gt=0)
    installation_id:int|None=None
    engines:list[str]=Field(min_length=1,max_length=2)
    consent:bool

def worker_settings():
    url=os.getenv("SCANNER_WORKER_URL","").strip().rstrip("/")
    secret=os.getenv("SCANNER_WORKER_SHARED_SECRET","")
    if not url or len(secret)<32:
        raise HTTPException(503,"Real scanner worker is not configured. Use the worker setup instructions.")
    parsed=urllib.parse.urlsplit(url)
    hostname=(parsed.hostname or "").lower()
    if (parsed.scheme!="https" or not hostname or parsed.username or parsed.password or
        parsed.path or parsed.query or parsed.fragment or hostname=="localhost" or
        hostname.endswith((".local",".internal")) or hostname.startswith(("127.","10.","192.168.","169.254."))):
        raise HTTPException(503,"Scanner worker must use a trusted HTTPS origin.")
    return url,secret

def configured():
    try:
        worker_settings()
        return True
    except HTTPException:
        return False

def limit(request):
    now=time.monotonic()
    ip=request.client.host if request.client else "unknown"
    with lock:
        while requests and requests[0][0]<now-60:requests.popleft()
        if sum(1 for t,a in requests if a==ip)>=2:
            raise HTTPException(429,"Real scanner rate limit reached. Retry in one minute.")
        requests.append((now,ip))

def scan(body,request,github_cookie,gitlab_cookie,provider):
    origin_check(request)
    if body.provider!=provider:
        raise HTTPException(422,"Provider mismatch.")
    if not body.consent:
        raise HTTPException(422,"Explicit consent to transmit the selected snapshot is required.")
    selected=set(body.engines)
    if len(selected)!=len(body.engines) or not selected.issubset(ALLOWED):
        raise HTTPException(422,"Unknown scanner selection.")
    url,secret=worker_settings()
    limit(request)
    if not gate.acquire(blocking=False):
        raise HTTPException(429,"Scanner capacity reached.")
    try:
        token,login,repo=authorize(body,github_cookie,gitlab_cookie)
        if provider == "github":
            limit_github_account(login)
        paths,eligible,fetch=source_files(body.provider,token,repo)
        files=[];total=0
        for path in paths[:MAX_FILES]:
            try:
                data=fetch(path)
                if not isinstance(data,dict) or data.get("encoding")!="base64":
                    continue
                raw=base64.b64decode(data.get("content",""),validate=True)
            except HTTPException as exc:
                if exc.status_code==404:continue
                raise
            except (ValueError,TypeError,base64.binascii.Error):
                continue
            if len(raw)>MAX_BYTES or total+len(raw)>MAX_TOTAL or b"\x00" in raw:
                continue
            total+=len(raw)
            files.append({"path":path,"content_b64":base64.b64encode(raw).decode("ascii")})
        if not files:
            raise HTTPException(422,"No eligible source files found for the selected repository.")
        payload=json.dumps({"files":files,"engines":body.engines},separators=(",",":")).encode()
        timestamp=str(int(time.time()))
        signature=hmac.new(secret.encode(),timestamp.encode()+b"."+payload,hashlib.sha256).hexdigest()
        req=urllib.request.Request(url+"/scan",data=payload,method="POST",headers={
            "Content-Type":"application/json","Accept":"application/json",
            "X-Scanner-Timestamp":timestamp,"X-Scanner-Signature":signature})
        try:
            with OPENER.open(req,timeout=45) as res:
                response=json.loads(res.read(350000))
        except urllib.error.HTTPError as exc:
            raise HTTPException(502,"Isolated scanner worker rejected the assessment (HTTP "+str(exc.code)+").")
        except (urllib.error.URLError,TimeoutError,ValueError):
            raise HTTPException(502,"Scanner worker unavailable or timed out. No clean-scan result was recorded.")
        if not isinstance(response,dict) or response.get("schema_version")!="real-scanners-v1":
            raise HTTPException(502,"Scanner worker returned an invalid result.")
        engines=response.get("engines",{})
        if not isinstance(engines,dict) or any(
            not isinstance(engines.get(engine),dict) or not isinstance(engines[engine].get("ok"),bool)
            for engine in selected):
            raise HTTPException(502,"Scanner worker returned incomplete engine statuses.")
        findings=response.get("findings",[])
        if not isinstance(findings,list) or len(findings)>100:
            raise HTTPException(502,"Scanner worker returned invalid findings.")
        # Normalize again at the trust boundary. Never expose raw secret values.
        clean=[]
        for item in findings:
            if not isinstance(item,dict) or item.get("scanner") not in selected:
                continue
            severity=item.get("severity","INFO")
            if severity not in ("CRITICAL","HIGH","MEDIUM","LOW","INFO"):severity="INFO"
            clean.append({"scanner":item["scanner"],"severity":severity,
                          "title":str(item.get("title","Security finding"))[:220],
                          "location":str(item.get("location",""))[:260],
                          "line":item.get("line") if isinstance(item.get("line"),int) else None,
                          "remediation":str(item.get("remediation","Review finding."))[:280]})
        counts=Counter(f["severity"] for f in clean)
        result = {"schema_version":"connected-real-scanners-v1","provider":provider,"mode":"connected",
                "target":repo["full_name"],"connected_account":login,
                "synthetic_demo_data":False,"scanned_at":datetime.now(timezone.utc).isoformat(),
                "engines":engines,"selected_engines":body.engines,"checked":[f["path"] for f in files],
                "eligible_files":eligible,"file_limit":MAX_FILES,"inspected_bytes":total,
                "severity_counts":{s:counts.get(s,0) for s in ("CRITICAL","HIGH","MEDIUM","LOW","INFO")},
                "findings":clean,
                "complete":all(engines[e]["ok"] for e in selected),
                "limitations":"Selected scanners inspect a bounded repository snapshot of up to 12 files. Check each scanner's status and coverage before interpreting the findings."}
        return attach_receipt(result) if provider == "github" else result
    finally:
        gate.release()

@router.get("/api/connect/github/engines/status")
def status():
    return {"configured":configured(),"engines":list(ALLOWED),
            "file_limit":MAX_FILES,"max_file_bytes":MAX_BYTES,"max_total_bytes":MAX_TOTAL,
            "execution":"isolated external worker; snapshot only"}

@router.post("/api/connect/github/engines/run")
def run_github(body:RunRequest,request:Request,ai_secops_github_session:str|None=Cookie(default=None)):
    return scan(body,request,ai_secops_github_session,None,"github")

@router.post("/api/connect/gitlab/engines/run")
def run_gitlab(body:RunRequest,request:Request,ai_secops_gitlab_session:str|None=Cookie(default=None)):
    return scan(body,request,None,ai_secops_gitlab_session,"gitlab")
