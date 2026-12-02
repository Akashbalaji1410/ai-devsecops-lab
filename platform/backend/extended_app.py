"""Production FastAPI entrypoint with real-input scanning routes."""
import json
import os
import urllib.request
from urllib.parse import urlsplit

from annotated_types import MaxLen
from fastapi.routing import APIRoute
from fastapi import HTTPException, Request
from starlette.requests import ClientDisconnect
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from integrated_app import app
from security_integrations import router as security_integrations_router
import real_scanner_bridge as bridge
from platform_integrations import NoRedirect
from repository_quota import github_quota_ready

bridge.ALLOWED = ('gitleaks', 'trivy', 'bandit', 'syft', 'actionlint', 'grype')
worker_health_opener = urllib.request.build_opener(NoRedirect)

field = bridge.RunRequest.model_fields['engines']
field.metadata = [MaxLen(3) if isinstance(x,MaxLen) else x for x in field.metadata]
bridge.RunRequest.model_rebuild(force=True)
for routes in (bridge.router.routes, app.router.routes):
    for i,r in enumerate(routes):
        if isinstance(r,APIRoute) and r.path.endswith('/engines/run'):
            routes[i] = APIRoute(
                path=r.path,endpoint=r.endpoint,methods=r.methods,name=r.name,
                response_model=r.response_model,status_code=r.status_code,tags=r.tags,
                dependencies=r.dependencies,summary=r.summary,description=r.description,
                response_description=r.response_description,responses=r.responses,
                deprecated=r.deprecated,operation_id=r.operation_id,
                include_in_schema=r.include_in_schema,response_class=r.response_class,
                callbacks=r.callbacks,openapi_extra=r.openapi_extra)
app.include_router(security_integrations_router)
from security_evidence import router as security_evidence_router
app.include_router(security_evidence_router)
from extended_worker_bridge import router as extended_worker_router
app.include_router(extended_worker_router)
from real_inputs import router as real_inputs_router
app.include_router(real_inputs_router)

@app.middleware('http')
async def real_input_request_size(request: Request, call_next):
    path = request.url.path
    if request.method == 'POST' and (
        path.startswith('/api/security/real/') or path == '/api/connect/github/engines/report'
    ):
        limit = 350_000
        length = request.headers.get('content-length')
        if length is not None:
            if not length.isascii() or not length.isdecimal() or len(length) > 20:
                return JSONResponse({'detail':'Invalid content length.'},status_code=400)
            if int(length) > limit:
                return JSONResponse({'detail':'Request exceeds the 350 KB limit.'},status_code=413)
        body = bytearray()
        try:
            async for chunk in request.stream():
                if len(body) + len(chunk) > limit:
                    return JSONResponse({'detail':'Request exceeds the 350 KB limit.'},status_code=413)
                body.extend(chunk)
        except ClientDisconnect:
            return JSONResponse({'detail':'Request body was interrupted.'},status_code=400)
        request._body = bytes(body)
    return await call_next(request)

from ai_app_report import router as ai_app_report_router
app.include_router(ai_app_report_router)


def repository_engine_status():
    available = []
    try:
        url, _ = bridge.worker_settings()
        with worker_health_opener.open(url + '/health', timeout=4) as response:
            health = json.loads(response.read(8192))
        engines = health.get('engines') if isinstance(health, dict) else None
        if isinstance(engines, dict):
            available = [engine for engine in bridge.ALLOWED if engines.get(engine) is True]
    except (HTTPException, OSError, ValueError):
        pass
    return {
        'configured': bool(available),
        'engines': available,
        'file_limit': bridge.MAX_FILES,
        'max_file_bytes': bridge.MAX_BYTES,
        'max_total_bytes': bridge.MAX_TOTAL,
        'execution': 'isolated external worker; snapshot only',
    }


@app.middleware('http')
async def repository_worker_health(request: Request, call_next):
    if request.method == 'GET' and request.url.path == '/api/connect/github/engines/status':
        status = await run_in_threadpool(repository_engine_status)
        status['quota_ready'] = await run_in_threadpool(github_quota_ready)
        status['configured'] = status['configured'] and status['quota_ready']
        return JSONResponse(status, headers={'Cache-Control': 'no-store'})
    return await call_next(request)


# A generated deployment hostname changes on redeploy. Prefer Vercel's own
# hostname when the configured origin points at an older generated preview.
preview_host = os.getenv('VERCEL_URL', '') if os.getenv('VERCEL_ENV') == 'preview' else ''
preview_oauth = bool(preview_host)
if preview_oauth:
    from github_connect import STATE_COOKIE, callback as github_callback, start as github_start

    configured_host = urlsplit(os.getenv('PUBLIC_BASE_URL', '')).hostname
    if not configured_host or configured_host.endswith('.vercel.app'):
        os.environ['PUBLIC_BASE_URL'] = f'https://{preview_host}'

    def preview_scanner_origin(request: Request):
        # Use the same exact HTTPS origin as the OAuth state and session cookies.
        # The worker bridge still performs its existing repository authorization.
        expected_origin = os.environ['PUBLIC_BASE_URL'].rstrip('/')
        if request.headers.get('origin') != expected_origin:
            raise HTTPException(403, 'Cross-origin request blocked.')

    bridge.origin_check = preview_scanner_origin

    @app.middleware('http')
    async def github_preview_oauth(request: Request, call_next):
        path = request.url.path
        if request.method != 'GET' or path not in (
            '/api/connect/github/start', '/api/connect/github/callback'
        ):
            return await call_next(request)
        expected_host = urlsplit(os.environ['PUBLIC_BASE_URL']).hostname
        if request.url.hostname != expected_host:
            return JSONResponse({'detail': 'Open GitHub sign-in on the configured Preview hostname.'}, status_code=400)
        try:
            if path.endswith('/start'):
                return await run_in_threadpool(github_start)
            query = request.query_params
            return await run_in_threadpool(
                github_callback,
                code=query.get('code', ''),
                state=query.get('state', ''),
                ai_secops_github_state=request.cookies.get(STATE_COOKIE),
            )
        except HTTPException as error:
            return JSONResponse({'detail': error.detail}, status_code=error.status_code, headers=error.headers)
