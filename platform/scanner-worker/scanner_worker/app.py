"""Authenticated snapshot scanner service using the user's Gitleaks/Trivy logic.

Only explicitly authorized repository snapshots are accepted. No arbitrary URL,
commands, flags, Docker daemon, or user OAuth tokens are accepted by this API.
"""
from __future__ import annotations
import base64
import binascii
from collections import Counter
import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import tempfile
import time
from threading import BoundedSemaphore

from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from .adapters import run_gitleaks, run_trivy
from .bandit_adapter import run_bandit, installed as bandit_installed
from .repository_adapters import (
    installed as repository_installed,
    run_actionlint,
    run_grype,
    run_hadolint,
    run_osv,
    run_syft,
)

app=FastAPI(title="AI DevSecOps Isolated Scanner",docs_url=None,redoc_url=None,openapi_url=None)
MAX_FILES=12
MAX_FILE_BYTES=48000
MAX_TOTAL_BYTES=240000
MAX_REQUEST_BYTES=420000
MAX_FINDINGS=100
REPOSITORY_ENGINES = frozenset({
    "gitleaks", "trivy", "bandit", "osv-scanner", "syft", "actionlint", "grype", "hadolint",
})
CAPACITY=BoundedSemaphore(1)

class SnapshotFile(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    path:str=Field(min_length=1,max_length=260)
    content_b64:str=Field(min_length=1,max_length=65000)

class ScanRequest(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    files:list[SnapshotFile]=Field(min_length=1,max_length=MAX_FILES)
    engines:list[str]=Field(min_length=1,max_length=len(REPOSITORY_ENGINES))


def verify_signature(raw:bytes,timestamp:str|None,signature:str|None):
    secret=os.getenv("SCANNER_WORKER_SHARED_SECRET","")
    if len(secret)<32:raise HTTPException(503,"Worker authentication is not configured.")
    if not timestamp or not re.fullmatch(r"\d{10,12}",timestamp) or abs(time.time()-int(timestamp))>120:
        raise HTTPException(401,"Invalid request timestamp.")
    if not signature or not re.fullmatch(r"[a-f0-9]{64}",signature):
        raise HTTPException(401,"Invalid request signature.")
    expected=hmac.new(secret.encode(),timestamp.encode()+b"."+raw,hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature,expected):raise HTTPException(401,"Invalid request signature.")


def safe_path(value:str)->Path:
    if "\\" in value or "\x00" in value or value.startswith("/") or ":" in value:
        raise HTTPException(422,"Unsafe snapshot path.")
    parts=PurePosixPath(value).parts
    if not parts or len(parts)>12 or any(p in ("",".","..",".git",".svn") for p in parts):
        raise HTTPException(422,"Unsafe snapshot path.")
    # Explicitly permit GitHub workflow files and GitLab CI configuration.
    if any(p.startswith(".") and p not in (".github",".gitlab-ci.yml",".gitignore") for p in parts):
        raise HTTPException(422,"Unsafe snapshot path.")
    return Path(*parts)


@app.get("/health")
def health():
    available = {"gitleaks": bool(shutil.which("gitleaks")),
                 "trivy": bool(shutil.which("trivy")), "bandit": bandit_installed(),
                 "osv-scanner": repository_installed("osv-scanner"),
                 "syft": repository_installed("syft"),
                 "actionlint": repository_installed("actionlint"),
                 "grype": repository_installed("grype"),
                 "hadolint": repository_installed("hadolint")}
    return {"status": "ready" if available["gitleaks"] and available["trivy"] else "missing_binaries",
            "engines": available}


@app.post("/scan")
async def scan(request:Request,x_scanner_timestamp:str|None=Header(default=None),
               x_scanner_signature:str|None=Header(default=None)):
    # Enforce size before decoding or validating the JSON payload.
    if request.headers.get("content-length"):
        try:
            if int(request.headers["content-length"])>MAX_REQUEST_BYTES:
                raise HTTPException(413,"Request too large.")
        except ValueError:raise HTTPException(400,"Invalid content length.")
    raw=await request.body()
    if len(raw)>MAX_REQUEST_BYTES:raise HTTPException(413,"Request too large.")
    verify_signature(raw,x_scanner_timestamp,x_scanner_signature)
    try:body=ScanRequest.model_validate_json(raw)
    except ValueError:raise HTTPException(422,"Invalid snapshot JSON.")
    selected=set(body.engines)
    if len(selected)!=len(body.engines) or not selected.issubset(REPOSITORY_ENGINES):
        raise HTTPException(422,"Invalid engine selection.")
    if not CAPACITY.acquire(blocking=False):raise HTTPException(429,"Scanner busy.")
    try:
        with tempfile.TemporaryDirectory(prefix="authorized-snapshot-") as directory:
            temp=Path(directory)
            root=temp/"source"
            root.mkdir(mode=0o700)
            total=0
            seen=set()
            for item in body.files:
                relative=safe_path(item.path)
                if relative.as_posix() in seen:raise HTTPException(422,"Duplicate snapshot path.")
                seen.add(relative.as_posix())
                try:content=base64.b64decode(item.content_b64,validate=True)
                except (ValueError,binascii.Error):raise HTTPException(422,"Invalid file encoding.")
                if len(content)>MAX_FILE_BYTES or b"\x00" in content:
                    raise HTTPException(422,"Invalid file size or binary content.")
                total+=len(content)
                if total>MAX_TOTAL_BYTES:raise HTTPException(413,"Snapshot exceeds size limit.")
                target=root/relative
                target.parent.mkdir(parents=True,exist_ok=True)
                target.write_bytes(content)
            statuses={}
            findings=[]
            for engine in body.engines:
                if engine=="gitleaks":status,items=run_gitleaks(root,temp/"gitleaks.json")
                elif engine=="trivy":status,items=run_trivy(root,temp/"trivy.json")
                elif engine=="bandit":status,items=run_bandit(root,temp/"bandit.json")
                elif engine=="osv-scanner":status,items=run_osv(root,temp/"osv.json")
                elif engine=="syft":status,items=run_syft(root,temp/"sbom.syft.json")
                elif engine=="grype":status,items=run_grype(root,temp/"grype.json")
                elif engine=="hadolint":status,items=run_hadolint(root,temp/"hadolint.json")
                else:status,items=run_actionlint(root,temp/"actionlint.json")
                statuses[engine]=status
                findings.extend(items)
            findings=findings[:MAX_FINDINGS]
            counts=Counter(f["severity"] for f in findings)
            return {"schema_version":"real-scanners-v1","engines":statuses,
                    "files_inspected":len(seen),"bytes_inspected":total,
                    "severity_counts":{s:counts.get(s,0) for s in ("CRITICAL","HIGH","MEDIUM","LOW","INFO")},
                    "findings":findings,
                    "limitations":"Actual selected-engine scanning of a bounded source snapshot only; not a full Git history or Docker image scan. Bandit checks Python source without executing it. Scanner errors are incomplete results."}
    finally:CAPACITY.release()

# Keep the original authenticated /scan contract unchanged.
from .extended_routes import router as extended_router
app.include_router(extended_router)

from .extended_jobs import router as jobs_router
app.include_router(jobs_router)
