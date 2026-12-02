"""HMAC-authenticated synthetic security tests, independent of /scan."""
from __future__ import annotations
import json
import os
import shutil
import tempfile
from pathlib import Path
from threading import BoundedSemaphore

from fastapi import APIRouter, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict

from .app import verify_signature
from .extended_adapters import RUNNERS

router = APIRouter()
LIMIT = BoundedSemaphore(1)
MAX_BYTES = 2048

class AssessmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    scenario: str
    synthetic_demo_data: bool

@router.get("/assessment/health")
def health():
    return {"status": "ready", "mode": "synthetic-only", "scenarios": {
        "promptfoo": bool(shutil.which("promptfoo")),
        "rag": True,
        "agent": True,
        "trivy-advanced": bool(shutil.which("trivy")),
        "supply-chain": bool(shutil.which("cosign")),
        "zap": bool(os.getenv("AISECOPS_ZAP_API_KEY")),
    }, "note": "Availability is not proof of a successful test run."}

@router.post("/assessment/run")
async def run(request: Request, x_scanner_timestamp: str | None = Header(default=None),
              x_scanner_signature: str | None = Header(default=None)):
    if request.headers.get("content-length"):
        try:
            if int(request.headers["content-length"]) > MAX_BYTES:
                raise HTTPException(413, "Request too large.")
        except ValueError:
            raise HTTPException(400, "Invalid Content-Length.")
    raw = await request.body()
    if len(raw) > MAX_BYTES:
        raise HTTPException(413, "Request too large.")
    verify_signature(raw, x_scanner_timestamp, x_scanner_signature)
    try:
        payload = AssessmentRequest.model_validate_json(raw)
    except ValueError:
        raise HTTPException(422, "Invalid assessment request.")
    if payload.synthetic_demo_data is not True or payload.scenario not in RUNNERS:
        raise HTTPException(422, "Only approved synthetic scenarios are supported.")
    if not LIMIT.acquire(blocking=False):
        raise HTTPException(429, "Assessment worker busy.")
    try:
        with tempfile.TemporaryDirectory(prefix="synthetic-assessment-") as d:
            result = RUNNERS[payload.scenario](Path(d))
        return {"schema_version": "synthetic-security-assessment-v1", **result}
    finally:
        LIMIT.release()
