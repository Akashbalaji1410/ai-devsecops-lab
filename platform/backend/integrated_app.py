"""Hosted assessment with connected GitHub/GitLab scans and isolated engines."""
import os
from fastapi import APIRouter, Cookie, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.routing import APIRoute
if not os.getenv("PUBLIC_BASE_URL") and os.getenv("APP_BASE_URL"):
    os.environ["PUBLIC_BASE_URL"]=os.environ["APP_BASE_URL"]
from main import app
from platform_integrations import router as integration_router
from github_connect import router as github_router,token_from_cookie,provider_get,repos_for_user,check_origin,COOKIE
from github_pdf import router as github_pdf_router
from gitlab_connect import router as gitlab_router
from repository_scans import router as scans_router, run as scan_run, report as scan_report
import real_scanner_bridge
from real_scanner_discovery import source_files as improved_source_files
real_scanner_bridge.source_files=improved_source_files
real_scanners_router=real_scanner_bridge.router

CANONICAL_GITHUB_ORIGIN="https://jaibalaji-portfolio.vercel.app"
diagnostics_router=APIRouter(prefix="/api/connect/github",tags=["GitHub Diagnostics"])
@diagnostics_router.get("/diagnostics")
def diagnostics(ai_secops_github_session:str|None=Cookie(default=None)):
    token,login=token_from_cookie(ai_secops_github_session)
    installs=provider_get("/user/installations?per_page=20",token)
    if not isinstance(installs,dict):raise HTTPException(502,"Invalid GitHub installation response.")
    count=len(installs.get("installations",[]));repos=len(repos_for_user(token))
    return {"connected":True,"login":login,"installation_count":count,
            "authorized_repository_count":repos,
            "recommended_action":("Grant Contents: Read-only and select repositories in GitHub App settings." if repos==0 else "Select a repository."),
            "installation_settings":"https://github.com/settings/installations"}
for router in (integration_router,github_router,github_pdf_router,gitlab_router,scans_router,real_scanners_router,diagnostics_router):
    app.include_router(router)
for provider in ("github","gitlab"):
    app.add_api_route("/api/connect/"+provider+"/scans/run",scan_run,methods=["POST"],tags=["Connected Repository Security Checks"])
    app.add_api_route("/api/connect/"+provider+"/scans/report",scan_report,methods=["POST"],tags=["Connected Repository Security Checks"])
routes=app.router.routes
priority=[r for r in routes if isinstance(r,APIRoute) and
          (r.path.startswith("/api/connect/") or r.path.startswith("/api/integrations/"))]
ids={id(r) for r in priority}
routes[:]=priority+[r for r in routes if id(r) not in ids]
@app.middleware("http")
async def github_logout_guard(request:Request,call_next):
    if request.method=="GET" and request.url.path=="/api/connect/github/start":
        if request.url.hostname!="jaibalaji-portfolio.vercel.app":
            response=RedirectResponse(CANONICAL_GITHUB_ORIGIN+"/api/connect/github/start",status_code=302)
            response.headers["Cache-Control"]="no-store"
            return response
    if request.method=="POST" and request.url.path=="/api/connect/github/logout":
        check_origin(request)
        response=JSONResponse({"connected":False})
        response.delete_cookie(COOKIE,path="/api/connect/github",secure=True,httponly=True,samesite="lax")
        response.headers["Cache-Control"]="no-store"
        return response
    return await call_next(request)
