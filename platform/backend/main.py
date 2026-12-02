"""Stateless public FastAPI service for synthetic presets and bounded uploads."""
import base64
import hashlib
import hmac
import io
import json
import os
import re
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.concurrency import run_in_threadpool

from security_platform.public_checks import SCENARIOS, run_check
from security_platform.reporting import normalize, pdf
from security_platform.multi_input import parse_uploads, run_uploaded, MAX_FINDINGS

app = FastAPI(title='AI DevSecOps Hosted Demonstration', version='1.0.0',
    description='Synthetic demo presets or labelled UTF-8 files and pasted text. Never submit real credentials or confidential data.',
    docs_url=None if os.getenv('VERCEL_ENV') == 'production' else '/api/docs',
    openapi_url=None if os.getenv('VERCEL_ENV') == 'production' else '/api/openapi.json',
    redoc_url=None)
SCENARIO_IDS = {x['id'] for x in SCENARIOS}
VERSION = 'synthetic-hosted-v1'
REPORT_TTL = 3600
GATE = threading.BoundedSemaphore(2)
RATE_LOCK = threading.Lock()
RECENT = deque(maxlen=120)


class AssessmentInput(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    scenarios: list[Literal['llm', 'rag', 'api', 'agent', 'aws', 'supply_chain', 'secrets']] = Field(min_length=1, max_length=7)


class ReportInput(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    report_token: str = Field(min_length=20, max_length=200000)


def signing_key():
    value = os.getenv('REPORT_SIGNING_KEY', '')
    if len(value) < 32:
        raise HTTPException(503, 'Report service is not configured.')
    return value.encode()


def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def decode(text):
    return base64.b64decode(text + '=' * (-len(text) % 4), altchars=b'-_', validate=True)


def sign_report(report):
    payload = encode(json.dumps({'version': VERSION, 'expires': int(time.time()) + REPORT_TTL,
                                'report': report}, separators=(',', ':'), sort_keys=True).encode())
    signature = encode(hmac.new(signing_key(), payload.encode(), hashlib.sha256).digest())
    return payload + '.' + signature


def verify_report(token):
    key = signing_key()
    try:
        payload, signature = token.split('.')
        expected = encode(hmac.new(key, payload.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(expected, signature):
            raise ValueError('signature')
        envelope = json.loads(decode(payload))
        if envelope['version'] != VERSION or not isinstance(envelope['expires'], int):
            raise ValueError('version')
        if envelope['expires'] < time.time():
            raise HTTPException(410, 'Report link expired. Run the synthetic assessment again.')
        report = envelope['report']
        if not isinstance(report, dict) or not re.fullmatch('[a-f0-9]{32}', report['assessment_id']):
            raise ValueError('report')
        return report
    except HTTPException:
        raise
    except (ValueError, TypeError, KeyError, UnicodeError):
        raise HTTPException(400, 'Invalid report receipt.') from None


@app.middleware('http')
async def boundaries(request: Request, call_next):
    if request.method == 'POST':
        # Instance-local backpressure, not a distributed per-user rate limit.
        now = time.monotonic()
        with RATE_LOCK:
            while RECENT and RECENT[0] <= now - 60:
                RECENT.popleft()
            limited = len(RECENT) >= 120
            if not limited:
                RECENT.append(now)
        if limited:
            return JSONResponse({'detail': 'Demo request limit reached. Retry in a minute.'}, 429,
                                headers={'Retry-After': '60'})
        content_type = request.headers.get('content-type', '').split(';')[0].strip().lower()
        multipart = request.url.path == '/api/assessments' and content_type == 'multipart/form-data'
        if content_type != 'application/json' and not multipart:
            return JSONResponse({'detail': 'Use JSON for presets/reports or multipart/form-data for synthetic file/text assessments.'}, 415)
        limit = 1536 * 1024 if multipart else 2048 if request.url.path == '/api/assessments' else 210000
        size = 0
        chunks = []
        async for chunk in request.stream():
            size += len(chunk)
            if size > limit:
                return JSONResponse({'detail': 'Request exceeds the demo size limit.'}, 413)
            chunks.append(chunk)
        request._body = b''.join(chunks)
    response = await call_next(request)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Cache-Control'] = 'no-store'
    response.headers['Referrer-Policy'] = 'no-referrer'
    return response


async def validated_body(request, model):
    try:
        return model.model_validate_json(await request.body())
    except (ValidationError, ValueError):
        # Do not echo submitted data in validation errors or logs.
        raise HTTPException(422, 'Invalid request. Use only the fields and synthetic scenario IDs shown in /api/scenarios.') from None


@app.get('/api/health')
def health():
    return {'status': 'ok', 'backend': 'fastapi', 'mode': 'synthetic-demo',
            'report_service_ready': len(os.getenv('REPORT_SIGNING_KEY', '')) >= 32,
            'uploads_enabled': True, 'max_files': 5, 'max_file_bytes': 262144,
            'live_model_enabled': False, 'live_cli_scanners_enabled': False}


@app.get('/api/scenarios')
def scenarios():
    return {'scenarios': SCENARIOS, 'mode': 'synthetic-demo',
            'input_limits': {'max_files': 5, 'max_file_bytes': 262144, 'max_text_length': 10000}}


def assess(selected, inputs=None, files=None, input_summary=None):
    results = []
    remaining = MAX_FINDINGS
    for scanner in selected:
        try:
            item = run_check(scanner) if inputs is None else run_uploaded(scanner, inputs)
            if len(item.get('findings', [])) > remaining:
                item['findings'] = item['findings'][:remaining]
                item['truncated'] = True
            remaining -= len(item.get('findings', []))
            results.append(item)
        except Exception:
            # One broken check does not suppress other independent outcomes.
            results.append({'scanner': scanner, 'status': 'failed', 'findings': [],
                            'scope': 'Synthetic inputs only.', 'error': 'Synthetic check failed.'})
    records, summary = normalize(results)
    statuses = {x['status'] for x in results}
    return {
        'assessment_id': uuid.uuid4().hex, 'timestamp_utc': datetime.now(timezone.utc).isoformat(),
        'assessment_status': 'validated',
        'execution_status': 'completed_with_errors' if 'failed' in statuses else
                            'completed_with_gaps' if statuses & {'unsupported_input', 'invalid_input', 'inconclusive'} or any(x.get('truncated') for x in results) else
                            'completed_with_simulations' if 'simulated' in statuses else
                            'completed_with_review' if 'heuristic_review' in statuses else 'completed',
        'mode': 'synthetic-demo', 'execution_origin': 'hosted_fastapi', 'schema_version': VERSION,
        'selected_scenarios': selected,
        'input_mode': 'presets' if inputs is None else 'multi_input',
        'input_summary': input_summary or {'files_received': 0, 'text_provided': False, 'preset_inputs': len(selected)},
        'files': files or [], 'scanner_results': results, 'normalized_findings': records, 'findings_summary': summary,
        'execution_plan': [{'scanner_id': x['scanner'], 'status': x['status'],
                            'matching_inputs': x.get('matching_inputs', ['bundled preset']),
                            'truncated': x.get('truncated', False)} for x in results],
        'finding_limit': MAX_FINDINGS,
        'limitations': [
            'Hosted custom checks use bundled presets or submitted synthetic demo data. Synthetic labels are declarations, not proof that data is fabricated.',
            'Uploaded text/code is never executed or sent to a model. Raw file contents and matched secret values are excluded from reports.',
            'LLM/RAG presets are captured examples; uploaded text receives heuristic pattern review only. No live model or retrieval system is tested.',
            'Supply-chain evidence is fabricated in presets or unverified client evidence in upload mode, not a fresh vulnerability scan.',
            'API and agent checks are simulations of controls; no external API or agent tools are executed.',
            'No live AWS, Trivy, Gitleaks, Cosign, SonarQube, repository or container assessment runs here.',
            'Inputs are processed in memory; reports expire after one hour. No permanent upload or results storage is used.',
            'Only compatible checks run. Unsupported inputs and truncated findings are coverage gaps, not clean scans.',
            'Browser remediation is a separate unverified overlay; original reports remain unchanged.',
        ],
        'downloads': {kind: '/api/reports/' + kind for kind in ('json', 'summary', 'detailed')},
        'report_expires_in_seconds': REPORT_TTL,
    }


UPLOAD_BODY = {'requestBody': {'required': True, 'content': {
    'application/json': {'schema': {'type': 'object', 'required': ['scenarios'], 'properties': {
        'scenarios': {'type': 'array', 'items': {'type': 'string'}, 'example': ['api', 'agent']}}}},
    'multipart/form-data': {'schema': {'type': 'object', 'required': ['scenarios', 'synthetic_confirmed'], 'properties': {
        'scenarios': {'type': 'string', 'example': '["api","agent","secrets"]'},
        'synthetic_confirmed': {'type': 'string', 'enum': ['true']},
        'text_input': {'type': 'string', 'description': 'Label synthetic text with SYNTHETIC DEMO DATA ONLY.'},
        'files': {'type': 'array', 'items': {'type': 'string', 'format': 'binary'},
                  'description': 'Optional. Up to five UTF-8 files, 256 KiB each. Omit when none; never send an empty string.'}}}}
}}}


@app.post('/api/assessments', openapi_extra=UPLOAD_BODY)
async def assessment(request: Request):
    inputs = files = summary = None
    if request.headers.get('content-type', '').lower().startswith('multipart/form-data'):
        selected, inputs, files, summary = await parse_uploads(request, SCENARIO_IDS)
    else:
        data = await validated_body(request, AssessmentInput)
        selected = list(dict.fromkeys(data.scenarios))
    signing_key()  # Fail before performing checks if report configuration is missing.
    if not GATE.acquire(blocking=False):
        raise HTTPException(429, 'Demo backend is busy. Retry shortly.')
    try:
        report = await run_in_threadpool(assess, selected, inputs, files, summary)
        return {**report, 'report_token': sign_report(report)}
    finally:
        GATE.release()


def render_report(report, kind):
    if kind == 'json':
        return json.dumps(report, indent=2).encode(), 'application/json', '.json'
    output = io.BytesIO()
    pdf(report, output, detailed=kind == 'detailed')
    return output.getvalue(), 'application/pdf', '.pdf'


@app.post('/api/reports/{kind}')
async def report_download(kind: str, request: Request):
    if kind not in {'json', 'summary', 'detailed'}:
        raise HTTPException(404, 'Unknown report type.')
    data = await validated_body(request, ReportInput)
    report = verify_report(data.report_token)
    if not GATE.acquire(blocking=False):
        raise HTTPException(429, 'Demo backend is busy. Retry shortly.')
    try:
        content, media_type, suffix = await run_in_threadpool(render_report, report, kind)
        filename = 'synthetic-' + report['assessment_id'] + '-' + kind + suffix
        return Response(content, media_type=media_type,
                        headers={'Content-Disposition': 'attachment; filename="' + filename + '"'})
    finally:
        GATE.release()
