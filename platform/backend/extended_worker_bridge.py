"""Authenticated, bounded Vercel-to-worker asynchronous synthetic assessment bridge.

The worker endpoint is configured server-side. Public requests cannot specify
targets, commands, URLs, source code, or model identifiers.
"""
from __future__ import annotations
import hashlib
import hmac
import json
import os
import re
import time
from urllib.parse import urlsplit
from urllib.request import Request
from urllib.error import HTTPError, URLError
from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, ConfigDict
from security_integrations import admin_guard
from platform_integrations import OPENER

router = APIRouter(prefix="/api/security/worker/extended", tags=["Isolated synthetic assessment"])
SCENARIOS = ("promptfoo", "zap", "trivy-advanced", "rag", "agent", "supply-chain")

class JobRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    scenario: str
    synthetic_demo_data: bool

def _base():
    value = os.getenv("SCANNER_WORKER_URL", "").strip().rstrip("/")
    parsed = urlsplit(value)
    hostname = parsed.hostname or ""
    approved = hostname.endswith(".trycloudflare.com")
    custom = os.getenv("SCANNER_WORKER_ALLOWED_HOST", "").strip().lower()
    if custom and hostname == custom:
        approved = True
    if (parsed.scheme != "https" or not approved or parsed.username or parsed.password
        or parsed.path not in ("", "/") or parsed.query or parsed.fragment or parsed.port):
        raise HTTPException(503, "External scanner worker URL is not safely configured.")
    return value

def _call(path, payload=None):
    secret = os.getenv("SCANNER_WORKER_SHARED_SECRET", "")
    if len(secret) < 32:
        raise HTTPException(503, "Worker authentication is not configured.")
    base = _base()
    raw = b"" if payload is None else json.dumps(payload, separators=(",", ":")).encode("utf-8")
    timestamp = str(int(time.time()))
    signature = hmac.new(secret.encode(), timestamp.encode()+b"."+raw, hashlib.sha256).hexdigest()
    req = Request(base+path, data=raw if payload is not None else None,
                  method="POST" if payload is not None else "GET",
                  headers={"X-Scanner-Timestamp":timestamp,
                           "X-Scanner-Signature":signature,
                           "Content-Type":"application/json",
                           "Accept":"application/json"})
    try:
        with OPENER.open(req, timeout=8) as response:
            if response.status not in (200, 202):
                raise HTTPException(502, "Worker rejected the request.")
            body = response.read(200001)
            if len(body)>200000:
                raise HTTPException(502, "Worker response too large.")
            return json.loads(body)
    except HTTPError as exc:
        if exc.code == 429:
            raise HTTPException(429, "Assessment worker queue is full.") from exc
        if exc.code == 404:
            raise HTTPException(404, "Assessment job not found or expired.") from exc
        raise HTTPException(502, "Worker returned an error.") from exc
    except (URLError, TimeoutError, OSError, ValueError):
        raise HTTPException(503, "Assessment worker unavailable.")

@router.get("/status")
def status():
    configured = bool(os.getenv("SCANNER_WORKER_URL")) and len(os.getenv("SCANNER_WORKER_SHARED_SECRET",""))>=32
    admin = len(os.getenv("INTEGRATION_ACCESS_KEY",""))>=32
    result={"configured":configured, "admin_configured":admin,
            "synthetic_demo_data":True, "worker_reachable":False,
            "scenarios":{name:False for name in SCENARIOS},
            "execution":"authenticated isolated worker; asynchronous jobs",
            "note":"Tool availability is not proof of successful scan execution."}
    if not configured:
        return result
    try:
        base = _base()
        req = Request(base+"/assessment/health",headers={"Accept":"application/json"})
        with OPENER.open(req, timeout=3) as response:
            if response.status!=200:
                return result
            data=json.loads(response.read(20001))
        if data.get("mode")=="synthetic-only":
            result["worker_reachable"]=True
            result["scenarios"]={name:bool(data.get("scenarios",{}).get(name)) for name in SCENARIOS}
    except (HTTPException, HTTPError, URLError, TimeoutError, OSError, ValueError, TypeError):
        pass
    return result

@router.post("/jobs", status_code=202)
def submit(payload:JobRequest,x_integration_access_key:str|None=Header(default=None)):
    admin_guard(x_integration_access_key)
    if payload.synthetic_demo_data is not True or payload.scenario not in SCENARIOS:
        raise HTTPException(422,"Only approved synthetic scenarios are supported.")
    return _call("/assessment/jobs",payload.model_dump())

@router.get("/jobs/{job_id}")
def poll(job_id:str,x_integration_access_key:str|None=Header(default=None)):
    admin_guard(x_integration_access_key)
    if not re.fullmatch(r"[a-f0-9-]{36}",job_id):
        raise HTTPException(404,"Invalid assessment job ID.")
    return _call("/assessment/jobs/"+job_id)
