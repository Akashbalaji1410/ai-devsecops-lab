"""Bounded security integration registry and administrator-only SonarQube Cloud import.

The public portfolio must never expose live repository vulnerabilities or accept
arbitrary scan targets. Active scanner execution remains on the isolated worker.
"""
from __future__ import annotations
import hmac
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from fastapi import APIRouter, Header, HTTPException

router=APIRouter(prefix="/api/security/integrations",tags=["Security integration readiness"])
SONAR_ORIGIN="https://sonarcloud.io"
DEFAULT_PROJECT="Akashbalaji1410_ai-devsecops-lab"
LIMIT=50

@router.get("/status")
def status():
    return {
      "mode":"synthetic-public-demo",
      "sonarqube_cloud":{"mode":"admin-only read-only API import",
        "project_configured":bool(os.getenv("SONAR_PROJECT_KEY",DEFAULT_PROJECT)),
        "token_configured":bool(os.getenv("SONAR_TOKEN") or os.getenv("SONARQUBE_TOKEN")),
        "requires_admin_key":True,
        "github_actions_artifact_import":"pending workflow details"},
      "promptfoo":{"mode":"isolated worker","ready":False,"needs":"existing test configuration and runner adapter"},
      "owasp_zap":{"mode":"isolated worker","ready":False,"needs":"synthetic target and safe scan policy"},
      "trivy_advanced":{"mode":"isolated worker","ready":False,"needs":"image/IaC/SBOM adapters and bounded input policy"},
      "rag_security":{"mode":"synthetic local assessment","ready":True,"live_runner":False},
      "agent_security":{"mode":"synthetic local assessment","ready":True,"live_runner":False},
      "supply_chain":{"mode":"synthetic local assessment","ready":True,"live_runner":False}
    }

def admin_guard(provided:str|None):
    expected=os.getenv("INTEGRATION_ACCESS_KEY","")
    if len(expected)<32:
        raise HTTPException(503,"Administrator integration access is not configured.")
    if not provided or not hmac.compare_digest(provided,expected):
        raise HTTPException(403,"Administrator authorization required.")

def fetch_sonar(path:str, params:dict[str,str]):
    url=SONAR_ORIGIN+path+"?"+urllib.parse.urlencode(params)
    token=os.getenv("SONAR_TOKEN") or os.getenv("SONARQUBE_TOKEN")
    headers={"Accept":"application/json","User-Agent":"AI-DevSecOps-Integration/1.0"}
    if token:headers["Authorization"]="Bearer "+token
    request=urllib.request.Request(url,headers=headers)
    try:
        with urllib.request.urlopen(request,timeout=7) as response:
            if response.status!=200:raise HTTPException(502,"SonarQube Cloud request failed.")
            raw=response.read(400_001)
            if len(raw)>400_000:raise HTTPException(502,"SonarQube Cloud response too large.")
            return json.loads(raw)
    except (urllib.error.URLError,TimeoutError,ValueError) as exc:
        raise HTTPException(502,"SonarQube Cloud unavailable or project access denied.") from exc

@router.get("/sonarqube-cloud/summary")
def sonar_summary(x_integration_access_key:str|None=Header(default=None)):
    admin_guard(x_integration_access_key)
    project=os.getenv("SONAR_PROJECT_KEY",DEFAULT_PROJECT)
    if not project or len(project)>160 or not all(c.isalnum() or c in "_.:-" for c in project):
        raise HTTPException(503,"Invalid SonarQube Cloud project configuration.")
    data=fetch_sonar("/api/issues/search",{"componentKeys":project,"ps":str(LIMIT),"p":"1","resolved":"false"})
    issues=data.get("issues",[])
    if not isinstance(issues,list):raise HTTPException(502,"Unexpected SonarQube Cloud response.")
    items=[]
    for issue in issues[:LIMIT]:
        if not isinstance(issue,dict):continue
        impacts=issue.get("impacts") or []
        security=[x for x in impacts if isinstance(x,dict) and x.get("softwareQuality")=="SECURITY"]
        if issue.get("type")!="VULNERABILITY" and not security:continue
        sev=(security[0].get("severity") if security else issue.get("severity")) or "UNKNOWN"
        mapped={"BLOCKER":"CRITICAL","CRITICAL":"CRITICAL","HIGH":"HIGH","MAJOR":"HIGH","MEDIUM":"MEDIUM","MINOR":"LOW","LOW":"LOW","INFO":"INFO"}.get(str(sev).upper(),"INFO")
        items.append({"engine":"sonarqube_cloud","severity":mapped,
          "title":str(issue.get("message","Security issue"))[:250],
          "rule":str(issue.get("rule",""))[:100],
          "location":str(issue.get("component",""))[:220],
          "line":issue.get("line") if isinstance(issue.get("line"),int) else None})
    counts=Counter(x["severity"] for x in items)
    return {"project":project,"source":"SonarQube Cloud live read-only API",
      "total_issues_reported":data.get("paging",{}).get("total",data.get("total")),
      "security_findings_in_page":len(items),"page_limit":LIMIT,
      "severity_counts":{k:counts[k] for k in ("CRITICAL","HIGH","MEDIUM","LOW","INFO")},
      "findings":items,
      "limitations":"Security issues from the first API page only; security hotspots and GitHub Actions artifacts are not imported. Do not treat this as a complete scan."}
