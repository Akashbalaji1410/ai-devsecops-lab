"""Bounded, HMAC-protected in-memory jobs for long-running synthetic tests.

Jobs do not survive worker restarts. No arbitrary input or public execution.
"""
from __future__ import annotations
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from threading import Lock
import tempfile
import time
import uuid

from fastapi import APIRouter, Header, HTTPException, Request

from .app import verify_signature, CAPACITY
from .extended_adapters import RUNNERS
from .extended_routes import AssessmentRequest, MAX_BYTES

router = APIRouter()
EXECUTOR = ThreadPoolExecutor(max_workers=1, thread_name_prefix="synthetic-assessment")
LOCK = Lock()
JOBS: dict[str, dict] = {}
TTL_SECONDS = 900
MAX_JOBS = 6
MAX_PENDING = 2


def _prune(now):
    for key in list(JOBS):
        if now - JOBS[key]["created_at"] > TTL_SECONDS:
            del JOBS[key]


def _run(job_id, scenario):
    with LOCK:
        job = JOBS.get(job_id)
        if not job:
            return
        job["status"] = "running"
    if not CAPACITY.acquire(blocking=False):
        result = {"engine": scenario, "ok": False, "message": "Worker busy; retry after the current scan completes."}
    else:
        try:
            with tempfile.TemporaryDirectory(prefix="synthetic-assessment-") as d:
                result = RUNNERS[scenario](Path(d))
        except Exception:
            result = {"engine": scenario, "ok": False, "message": "Assessment failed unexpectedly."}
        finally:
            CAPACITY.release()
    with LOCK:
        job = JOBS.get(job_id)
        if job:
            job["status"] = "completed" if result.get("ok") else "failed"
            job["result"] = result
            job["finished_at"] = time.time()


@router.post("/assessment/jobs", status_code=202)
async def submit(request: Request, x_scanner_timestamp: str | None = Header(default=None),
                 x_scanner_signature: str | None = Header(default=None)):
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
    now = time.time()
    with LOCK:
        _prune(now)
        if len(JOBS) >= MAX_JOBS or sum(j["status"] in ("queued", "running") for j in JOBS.values()) >= MAX_PENDING:
            raise HTTPException(429, "Assessment queue full.")
        job_id = str(uuid.uuid4())
        JOBS[job_id] = {"id": job_id, "scenario": payload.scenario,
                        "status": "queued", "created_at": now}
    EXECUTOR.submit(_run, job_id, payload.scenario)
    return {"job_id": job_id, "status": "queued", "synthetic_demo_data": True,
            "expires_after_seconds": TTL_SECONDS}


@router.get("/assessment/jobs/{job_id}")
async def get_job(job_id: str, request: Request,
                  x_scanner_timestamp: str | None = Header(default=None),
                  x_scanner_signature: str | None = Header(default=None)):
    verify_signature(b"", x_scanner_timestamp, x_scanner_signature)
    try:
        uuid.UUID(job_id, version=4)
    except ValueError:
        raise HTTPException(404, "Unknown job.")
    with LOCK:
        _prune(time.time())
        job = JOBS.get(job_id)
        if job is None:
            raise HTTPException(404, "Unknown or expired job.")
        return {"job_id": job_id, "scenario": job["scenario"],
                "status": job["status"], "result": job.get("result"),
                "synthetic_demo_data": True}
