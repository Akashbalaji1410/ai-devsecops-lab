"""Shared read-only GitHub/GitLab security assessment for authorized repositories.

Static indicators are not full SAST. Opt-in dependency advisory lookup uses OSV.dev
and sends only public package names and pinned versions, not repository content.
No clone, code execution, dependency install, or scanner subprocess on Vercel.
"""
import base64, io, json, os, re, threading, time, urllib.error, urllib.parse, urllib.request
from collections import Counter, deque
from datetime import datetime, timezone
from fastapi import APIRouter, Cookie, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
import github_connect as github
import gitlab_connect as gitlab

router=APIRouter(prefix="/api/connect/scans",tags=["Connected Repository Security Checks"])
CHECKS=("secrets","code","configuration","iac","ci_cd","dependencies","sbom")
MAX_FILES=12
MAX_FILE_BYTES=48000
MAX_TOTAL_BYTES=240000
MAX_PACKAGES=24
gate=threading.BoundedSemaphore(2)
hits=deque(maxlen=150)
hit_lock=threading.Lock()

class ScanBody(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    provider:str=Field(pattern="^(github|gitlab)$")
    repository_id:int=Field(gt=0)
    installation_id:int|None=None
    checks:list[str]=Field(min_length=1,max_length=7)

class ReportBody(BaseModel):
    model_config=ConfigDict(extra="forbid")
    assessment:dict

def make_finding(severity,title,path,remediation,scanner):
    return {"severity":severity,"title":title,"location":path,"remediation":remediation,"scanner":scanner}

def inspect(path,content,selected):
    name=path.rsplit("/",1)[-1]
    result=[]
    patterns=[]
    if "secrets" in selected:
        patterns += [
          ("secrets","HIGH",r"(?i)(?:api[_-]?key|secret|password|access[_-]?token)\s*[:=]\s*['\"][^'\"\s]{12,}['\"]","Potential hardcoded credential","Rotate real credentials and use a secret manager."),
          ("secrets","HIGH",r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----","Private key marker","Remove private keys from source and rotate if real."),
          ("secrets","HIGH",r"gh[pousr]_[A-Za-z0-9_]{20,}","GitHub token indicator","Revoke exposed tokens and store secrets securely."),
        ]
    if "code" in selected and name.endswith((".py",".js",".jsx",".ts",".tsx",".rb",".java",".go")):
        patterns += [
          ("code","MEDIUM",r"\b(?:eval|exec)\s*\(","Dynamic code evaluation","Check whether untrusted input reaches evaluation functions."),
          ("code","MEDIUM",r"(?i)\bshell\s*=\s*True\b","Shell execution indicator","Avoid shell=True with untrusted input."),
          ("code","MEDIUM",r"(?i)\bverify\s*=\s*False\b","TLS verification disabled","Enable certificate validation."),
          ("code","MEDIUM",r"(?i)\bpickle\.loads\s*\(","Unsafe deserialization indicator","Do not deserialize untrusted pickle data."),
        ]
    if "configuration" in selected and name.lower()=="dockerfile":
        patterns += [
          ("configuration","MEDIUM",r"(?im)^\s*FROM\s+\S+:latest\b","Unpinned base image","Pin the base image to an immutable digest."),
          ("configuration","MEDIUM",r"(?im)^\s*USER\s+root\s*$","Root container user","Use a non-root runtime user."),
          ("configuration","MEDIUM",r"(?im)^\s*ADD\s+https?://","Remote Docker ADD","Verify external artifacts before adding them."),
        ]
    if "iac" in selected and name.endswith((".tf",".yaml",".yml")):
        patterns += [
          ("iac","MEDIUM",r"0\.0\.0\.0/0","Public IPv4 exposure indicator","Restrict network ingress; check the rule context."),
          ("iac","MEDIUM",r"(?i)public[-_]read","Public storage ACL indicator","Keep storage private unless explicitly required."),
          ("iac","MEDIUM",r"(?i)privileged\s*:\s*true","Privileged container indicator","Avoid privileged container execution."),
        ]
    if "ci_cd" in selected and (path.startswith(".github/workflows/") or name in ("azure-pipelines.yml","bitbucket-pipelines.yml",".gitlab-ci.yml")):
        patterns += [
          ("ci_cd","MEDIUM",r"(?i)curl\s+[^|\n]{0,200}\|\s*(?:ba)?sh\b","Download-and-execute CI step","Pin and verify downloaded scripts."),
          ("ci_cd","MEDIUM",r"(?im)^\s*pull_request_target\s*:","Privileged pull_request_target workflow","Review checkout and token permissions."),
        ]
    for scanner,severity,pattern,title,remediation in patterns:
        if re.search(pattern,content):
            result.append(make_finding(severity,title,path,remediation+" Verify context before remediation.",scanner))
    return result

def pinned_packages(path,content,selected):
    name=path.rsplit("/",1)[-1]
    found=[]
    if "dependencies" in selected and name=="requirements.txt":
        for line in content.splitlines()[:500]:
            m=re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]{0,79})==([A-Za-z0-9][A-Za-z0-9_.+!-]{0,79})(?:\s|$)",line)
            if m:found.append(("PyPI",m.group(1),m.group(2),path,"dependencies"))
    if "dependencies" in selected and name in ("package-lock.json","package.json"):
        try:
            data=json.loads(content)
            if name=="package-lock.json":
                for key,item in list((data.get("packages") or {}).items())[:250]:
                    if key.startswith("node_modules/") and isinstance(item,dict):
                        version=item.get("version","")
                        if re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?",str(version)):
                            found.append(("npm",key.split("node_modules/")[-1],str(version),path,"dependencies"))
            else:
                for group in ("dependencies","devDependencies"):
                    for package,version in list((data.get(group) or {}).items())[:80]:
                        if re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?",str(version)):
                            found.append(("npm",package,version,path,"dependencies"))
        except (ValueError,TypeError,AttributeError):pass
    if "sbom" in selected and name.endswith(".json"):
        try:
            data=json.loads(content)
            if data.get("bomFormat")=="CycloneDX":
                for c in (data.get("components") or [])[:100]:
                    if not isinstance(c,dict):continue
                    m=re.match(r"^pkg:(pypi|npm)/([^@?]+)@([^?]+)",c.get("purl",""),re.I)
                    if m:
                        found.append(("PyPI" if m.group(1).lower()=="pypi" else "npm",
                                      urllib.parse.unquote(m.group(2)),urllib.parse.unquote(m.group(3)),path,"sbom"))
        except (ValueError,TypeError,AttributeError):pass
    return found

def osv_query(packages):
    selected=[]
    for eco,name,version,path,scanner in packages:
        if len(selected)>=MAX_PACKAGES:break
        if (re.fullmatch(r"[A-Za-z0-9_.@/+~-]{1,100}",name) and
            re.fullmatch(r"[A-Za-z0-9_.+!-]{1,80}",version) and
            (eco,name,version,path,scanner) not in selected):
            selected.append((eco,name,version,path,scanner))
    if not selected:return [],"No supported pinned packages were found in the selected files."
    body=json.dumps({"queries":[{"package":{"ecosystem":e,"name":n},"version":v} for e,n,v,_,_ in selected]}).encode()
    req=urllib.request.Request("https://api.osv.dev/v1/querybatch",data=body,method="POST",
              headers={"Content-Type":"application/json","Accept":"application/json"})
    try:
        with urllib.request.urlopen(req,timeout=5) as response:items=json.loads(response.read(300000)).get("results",[])
        if not isinstance(items,list):raise ValueError()
    except (urllib.error.URLError,ValueError,TimeoutError):
        return [],"OSV advisory lookup unavailable; dependency results incomplete."
    result=[]
    for (eco,name,version,path,scanner),entry in zip(selected,items):
        for vuln in (entry.get("vulns") or [])[:3]:
            aid=vuln.get("id","")
            if isinstance(aid,str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,100}",aid):
                result.append(make_finding("INFO","OSV advisory "+aid+" for "+name+" "+version,path,
                    "Review the advisory and upgrade to a fixed version. Severity is not verified.",scanner))
    return result,"OSV queried for "+str(len(selected))+" pinned packages; advisory severities are unverified."

def authorize(body,github_cookie,gitlab_cookie):
    if body.provider=="github":
        token,login=github.token_from_cookie(github_cookie)
        repos=github.repos_for_user(token)
        repo=next((r for r in repos if r["id"]==body.repository_id and r["installation_id"]==body.installation_id),None)
    else:
        token,login=gitlab.token_from_cookie(gitlab_cookie)
        repo=next((r for r in gitlab.projects_for_user(token) if r["id"]==body.repository_id),None)
    if repo is None:raise HTTPException(403,"Repository is not authorized for this account.")
    return token,login,repo

def source_files(provider,token,repo):
    if provider=="github":
        owner,name=repo["full_name"].split("/",1)
        prefix,paths,eligible=github.fetch_tree(owner,name,repo["default_branch"],token)
        def fetch(path):
            endpoint=prefix+"/contents/"+"/".join(urllib.parse.quote(p,safe="") for p in path.split("/"))
            return github.provider_get(endpoint+"?ref="+urllib.parse.quote(repo["default_branch"],safe=""),token,missing_ok=True)
    else:
        pid=str(repo["id"])
        tree=gitlab.api_get("/projects/"+pid+"/repository/tree?recursive=true&per_page=100",token)
        if not isinstance(tree,list):raise HTTPException(502,"Invalid GitLab repository tree.")
        paths=sorted([n["path"] for n in tree if isinstance(n,dict) and n.get("type")=="blob"
                     and github.selected_path(n.get("path"))],key=lambda p:(0 if p.rsplit("/",1)[-1]
                     in github.ALLOWED_NAMES else 1,p))
        eligible=len(paths)
        def fetch(path):
            return gitlab.api_get("/projects/"+pid+"/repository/files/"+urllib.parse.quote(path,safe="")+
                 "?ref="+urllib.parse.quote(repo["default_branch"],safe=""),token)
    return paths[:MAX_FILES],eligible,fetch

def origin_check(request):
    origin=request.headers.get("origin")
    base=os.getenv("APP_BASE_URL","").rstrip("/")
    if origin and (not base or origin!=base):raise HTTPException(403,"Cross-origin request blocked.")

@router.get("/status")
def status():
    return {"checks":list(CHECKS),"max_files":MAX_FILES,"max_file_bytes":MAX_FILE_BYTES,
            "max_total_bytes":MAX_TOTAL_BYTES,"max_osv_queries":MAX_PACKAGES,
            "full_scanner_worker_connected":False}

@router.post("/run")
def run(body:ScanBody,request:Request,ai_secops_github_session:str|None=Cookie(default=None),
        ai_secops_gitlab_session:str|None=Cookie(default=None)):
    origin_check(request)
    selected=set(body.checks)
    if len(selected)!=len(body.checks) or not selected.issubset(CHECKS):
        raise HTTPException(422,"Unknown or duplicate check.")
    ip=request.client.host if request.client else "unknown"
    now=time.monotonic()
    with hit_lock:
        while hits and hits[0][0]<now-60:hits.popleft()
        if sum(1 for t,a in hits if a==ip)>=4:raise HTTPException(429,"Too many scans. Retry in one minute.")
        hits.append((now,ip))
    if not gate.acquire(blocking=False):raise HTTPException(429,"Scan service busy.")
    try:
        token,login,repo=authorize(body,ai_secops_github_session,ai_secops_gitlab_session)
        paths,eligible,fetch=source_files(body.provider,token,repo)
        checked=[];findings=[];packages=[];total=0
        for path in paths:
            try:
                data=fetch(path)
                if not isinstance(data,dict) or data.get("encoding")!="base64":continue
                raw=base64.b64decode(data.get("content",""))
            except HTTPException as exc:
                if exc.status_code==404:continue
                raise
            except (ValueError,TypeError):continue
            if len(raw)>MAX_FILE_BYTES or total+len(raw)>MAX_TOTAL_BYTES or b"\x00" in raw:continue
            checked.append(path);total+=len(raw)
            content=raw.decode("utf-8","replace")
            findings.extend(inspect(path,content,selected))
            packages.extend(pinned_packages(path,content,selected))
        advisory_status="Not requested."
        if "dependencies" in selected or "sbom" in selected:
            advisories,advisory_status=osv_query(packages)
            findings.extend(advisories)
        findings=findings[:40]
        counts=Counter(f["severity"] for f in findings)
        return {"schema_version":"integration-assessment-v1","provider":body.provider,"mode":"connected",
                "target":repo["full_name"],"connected_account":login,"synthetic_demo_data":False,
                "scanned_at":datetime.now(timezone.utc).isoformat(),"checks":body.checks,
                "checked":checked,"eligible_files":eligible,"file_limit":MAX_FILES,"inspected_bytes":total,
                "advisory_status":advisory_status,
                "severity_counts":{s:counts.get(s,0) for s in ("CRITICAL","HIGH","MEDIUM","LOW","INFO")},
                "findings":findings,
                "scope":"Read-only bounded file inspection; opt-in OSV advisory lookup for pinned dependencies.",
                "limitations":"Not full SAST, Trivy, Gitleaks, container scanning, or code execution. Only selected files are inspected. OSV severities are not verified. Manually verify findings."}
    finally:gate.release()

def safe(value,limit=220):
    return str(value)[:limit].replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")

@router.post("/report")
def report(body:ReportBody,request:Request,ai_secops_github_session:str|None=Cookie(default=None),
           ai_secops_gitlab_session:str|None=Cookie(default=None)):
    origin_check(request)
    a=body.assessment
    if a.get("provider") not in ("github","gitlab") or a.get("mode")!="connected":
        raise HTTPException(422,"Invalid assessment.")
    if a["provider"]=="github":
        token,_=github.token_from_cookie(ai_secops_github_session)
        allowed={r["full_name"] for r in github.repos_for_user(token)}
    else:
        token,_=gitlab.token_from_cookie(ai_secops_gitlab_session)
        allowed={r["full_name"] for r in gitlab.projects_for_user(token)}
    if a.get("target") not in allowed:raise HTTPException(403,"Repository not authorized.")
    findings=a.get("findings",[])
    if not isinstance(findings,list) or len(findings)>40:raise HTTPException(422,"Invalid report findings.")
    buffer=io.BytesIO()
    doc=SimpleDocTemplate(buffer,pagesize=A4)
    styles=getSampleStyleSheet()
    story=[Paragraph("AI DevSecOps | Connected Repository Assessment",styles["Title"]),Spacer(1,12),
           Paragraph("Provider: "+safe(a["provider"])+" | Repository: "+safe(a["target"]),styles["Normal"]),
           Paragraph("Checks: "+safe(", ".join(a.get("checks",[]))),styles["Normal"]),
           Paragraph("Read-only bounded inspection; no code execution or full repository clone.",styles["Normal"]),Spacer(1,12)]
    for f in findings:
        if not isinstance(f,dict):continue
        story.extend([Paragraph("["+safe(f.get("severity","INFO"),12)+"] "+safe(f.get("title","Finding")),styles["Heading3"]),
                      Paragraph("File: "+safe(f.get("location","")),styles["Normal"]),
                      Paragraph("Remediation: "+safe(f.get("remediation",""),400),styles["Normal"]),Spacer(1,8)])
    story.append(Paragraph("This PDF is generated from browser-submitted assessment data, not independently attested. Verify all findings manually.",styles["Italic"]))
    doc.build(story)
    return Response(buffer.getvalue(),media_type="application/pdf",
            headers={"Content-Disposition":'attachment; filename="connected-repository-assessment.pdf"',"Cache-Control":"no-store"})
