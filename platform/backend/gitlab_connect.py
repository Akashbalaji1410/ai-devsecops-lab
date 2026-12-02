"""GitLab.com OAuth: read-only account projects and bounded file inspection."""
import base64, hashlib, hmac, json, os, re, secrets, urllib.parse, urllib.request, urllib.error
from collections import Counter
from datetime import datetime, timezone
from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, Cookie, HTTPException, Request
from fastapi.responses import RedirectResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from github_connect import selected_path, inspect_more

router=APIRouter(prefix="/api/connect/gitlab",tags=["GitLab Connect"])
HOST="https://gitlab.com"
API=HOST+"/api/v4"
COOKIE="ai_secops_gitlab_session"
STATE="ai_secops_gitlab_state"
MAX_FILES=12
MAX_BYTES=48000
MAX_TOTAL=240000
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):return None
opener=urllib.request.build_opener(NoRedirect)

class ScanBody(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    repository_id:int=Field(gt=0)

def config():
    keys=("GITLAB_OAUTH_CLIENT_ID","GITLAB_OAUTH_CLIENT_SECRET","GITLAB_SESSION_SECRET","APP_BASE_URL")
    data={k:os.getenv(k,"").strip() for k in keys}
    if not all(data.values()):raise HTTPException(503,"GitLab OAuth is not configured.")
    base=data["APP_BASE_URL"].rstrip("/")
    p=urllib.parse.urlsplit(base)
    if p.scheme!="https" or not p.hostname or p.path or p.query or p.fragment:
        raise HTTPException(503,"APP_BASE_URL must be an HTTPS origin.")
    return data,base

def cipher():
    c,_=config()
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(c["GITLAB_SESSION_SECRET"].encode()).digest()))

def token_from_cookie(cookie):
    if not cookie:raise HTTPException(401,"Connect GitLab first.")
    try:
        obj=json.loads(cipher().decrypt(cookie.encode("ascii"),ttl=14400))
        if not isinstance(obj.get("token"),str) or len(obj["token"])<10:raise ValueError()
        return obj["token"],obj.get("login","")
    except (InvalidToken,ValueError,KeyError,TypeError,UnicodeError):
        raise HTTPException(401,"GitLab session expired. Reconnect.")

def api_get(path,token):
    if not path.startswith("/") or path.startswith("//") or len(path)>1200:
        raise HTTPException(400,"Invalid GitLab API path.")
    req=urllib.request.Request(API+path,headers={"Authorization":"Bearer "+token,"Accept":"application/json"})
    try:
        with opener.open(req,timeout=5) as res:return json.loads(res.read(300000))
    except urllib.error.HTTPError as exc:
        if exc.code in (401,403,404):raise HTTPException(exc.code,"GitLab access denied or resource unavailable.")
        raise HTTPException(502,"GitLab API request failed.")
    except (urllib.error.URLError,ValueError,TimeoutError):
        raise HTTPException(502,"GitLab API is unavailable.")

def projects_for_user(token):
    data=api_get("/projects?membership=true&simple=true&per_page=50&order_by=last_activity_at",token)
    if not isinstance(data,list):raise HTTPException(502,"Invalid GitLab project list.")
    return [{"id":p["id"],"full_name":p["path_with_namespace"][:220],
             "default_branch":p.get("default_branch") or "main","private":p.get("visibility")=="private"}
            for p in data[:50] if isinstance(p,dict) and isinstance(p.get("id"),int)
            and isinstance(p.get("path_with_namespace"),str)]

def origin_check(request):
    origin=request.headers.get("origin")
    if origin and origin!=config()[1]:raise HTTPException(403,"Cross-origin request blocked.")

@router.get("/status")
def status():
    return {"provider":"gitlab","configured":all(os.getenv(k,"").strip() for k in
        ("GITLAB_OAUTH_CLIENT_ID","GITLAB_OAUTH_CLIENT_SECRET","GITLAB_SESSION_SECRET","APP_BASE_URL")),
        "mode":"GitLab OAuth read_api, read-only bounded file inspection"}

@router.get("/start")
def start():
    cfg,base=config()
    state=secrets.token_urlsafe(32)
    query=urllib.parse.urlencode({"client_id":cfg["GITLAB_OAUTH_CLIENT_ID"],"redirect_uri":base+"/api/connect/gitlab/callback",
                                  "response_type":"code","state":state,"scope":"read_api"})
    res=RedirectResponse(HOST+"/oauth/authorize?"+query,status_code=302)
    res.set_cookie(STATE,state,max_age=600,httponly=True,secure=True,samesite="lax",path="/api/connect/gitlab")
    res.headers["Cache-Control"]="no-store"
    return res

@router.get("/callback")
def callback(code:str="",state:str="",ai_secops_gitlab_state:str|None=Cookie(default=None)):
    cfg,base=config()
    if not code or len(code)>512 or not state or not ai_secops_gitlab_state or not hmac.compare_digest(state,ai_secops_gitlab_state):
        raise HTTPException(400,"Invalid GitLab authorization state.")
    payload=urllib.parse.urlencode({"client_id":cfg["GITLAB_OAUTH_CLIENT_ID"],"client_secret":cfg["GITLAB_OAUTH_CLIENT_SECRET"],
              "code":code,"grant_type":"authorization_code","redirect_uri":base+"/api/connect/gitlab/callback"}).encode()
    req=urllib.request.Request(HOST+"/oauth/token",data=payload,method="POST",
            headers={"Accept":"application/json","Content-Type":"application/x-www-form-urlencoded"})
    try:
        with opener.open(req,timeout=5) as res:obj=json.loads(res.read(16000))
    except (urllib.error.URLError,ValueError,TimeoutError):
        raise HTTPException(502,"GitLab authorization exchange failed.")
    token=obj.get("access_token")
    if not isinstance(token,str) or len(token)<10:raise HTTPException(401,"GitLab did not grant access.")
    user=api_get("/user",token)
    login=str(user.get("username",""))[:100]
    session=cipher().encrypt(json.dumps({"token":token,"login":login}).encode()).decode()
    res=RedirectResponse(base+"/?connected=gitlab#live-demo",status_code=302)
    res.set_cookie(COOKIE,session,max_age=14400,httponly=True,secure=True,samesite="lax",path="/api/connect/gitlab")
    res.delete_cookie(STATE,path="/api/connect/gitlab")
    res.headers["Cache-Control"]="no-store"
    return res

@router.get("/session")
def session(ai_secops_gitlab_session:str|None=Cookie(default=None)):
    try:
        _,login=token_from_cookie(ai_secops_gitlab_session)
        return {"connected":True,"login":login}
    except HTTPException:return {"connected":False}

@router.get("/repositories")
def repositories(ai_secops_gitlab_session:str|None=Cookie(default=None)):
    token,_=token_from_cookie(ai_secops_gitlab_session)
    return {"repositories":projects_for_user(token)}

@router.post("/logout")
def logout(request:Request):
    origin_check(request)
    res=JSONResponse({"connected":False})
    res.delete_cookie(COOKIE,path="/api/connect/gitlab",secure=True,httponly=True,samesite="lax")
    res.headers["Cache-Control"]="no-store"
    return res

@router.post("/scan")
def scan(body:ScanBody,request:Request,ai_secops_gitlab_session:str|None=Cookie(default=None)):
    origin_check(request)
    token,login=token_from_cookie(ai_secops_gitlab_session)
    repo=next((r for r in projects_for_user(token) if r["id"]==body.repository_id),None)
    if repo is None:raise HTTPException(403,"Project is not authorized.")
    pid=repo["id"]
    tree=api_get("/projects/"+str(pid)+"/repository/tree?recursive=true&per_page=100",token)
    if not isinstance(tree,list):raise HTTPException(502,"GitLab repository tree invalid.")
    paths=sorted([node["path"] for node in tree if isinstance(node,dict) and node.get("type")=="blob"
                  and selected_path(node.get("path"))],key=lambda p:(0 if p.rsplit("/",1)[-1] in
                  ("requirements.txt","package.json","Dockerfile","main.tf",".gitlab-ci.yml") else 1,p))
    checked=[];findings=[];total=0
    for path in paths[:MAX_FILES]:
        encoded=urllib.parse.quote(path,safe="")
        data=api_get("/projects/"+str(pid)+"/repository/files/"+encoded+"?ref="+urllib.parse.quote(repo["default_branch"],safe=""),token)
        if not isinstance(data,dict) or data.get("encoding")!="base64":continue
        try:raw=base64.b64decode(data.get("content",""))
        except (ValueError,TypeError):continue
        if len(raw)>MAX_BYTES or total+len(raw)>MAX_TOTAL or b"\x00" in raw:continue
        checked.append(path);total+=len(raw)
        findings.extend(inspect_more(path,raw.decode("utf-8","replace")))
    findings=findings[:30]
    counts=Counter(x["severity"] for x in findings)
    return {"schema_version":"integration-assessment-v1","provider":"gitlab","mode":"connected",
            "target":repo["full_name"],"connected_account":login,"synthetic_demo_data":False,
            "scanned_at":datetime.now(timezone.utc).isoformat(),"checked":checked,
            "eligible_files":len(paths),"file_limit":MAX_FILES,"inspected_bytes":total,
            "scope":"Authorized GitLab project; bounded read-only heuristic file inspection.",
            "severity_counts":{s:counts.get(s,0) for s in ("CRITICAL","HIGH","MEDIUM","LOW","INFO")},
            "findings":findings,"limitations":"Heuristic inspection only; no clone, full SAST, CVE lookup, Trivy, Gitleaks or code execution."}
