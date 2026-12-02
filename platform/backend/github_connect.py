"""GitHub App user authorization and bounded read-only repository inspection.

No repository clone, code execution, container execution or dependency installation.
Tokens are encrypted into short-lived HttpOnly cookies; no server-side token database.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import urllib.parse
import urllib.request
from collections import Counter, deque
from datetime import datetime, timezone

from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, Cookie, Header, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, ConfigDict, Field

from platform_integrations import NoRedirect, http_get, finding, inspect_file

router = APIRouter(prefix="/api/connect/github", tags=["GitHub App Connect & Scan"])
ORIGIN = "https://github.com"
API = "https://api.github.com"
COOKIE = "ai_secops_github_session"
STATE_COOKIE = "ai_secops_github_state"
OPENER = urllib.request.build_opener(NoRedirect)
MAX_FILES = 24
MAX_FILE_BYTES = 60000
MAX_TOTAL_BYTES = 480000
MAX_REPOS = 60
SCAN_GATE = threading.BoundedSemaphore(2)
REQUESTS = deque(maxlen=300)
RATE_LOCK = threading.Lock()
ALLOWED_SUFFIXES = (
    ".py", ".js", ".jsx", ".ts", ".tsx", ".json", ".yaml", ".yml",
    ".toml", ".xml", ".tf", ".md", ".txt", ".lock", ".sh",
    ".go", ".java", ".gradle", ".csproj", ".properties", ".rb",
)
ALLOWED_NAMES = {
    "Dockerfile", "requirements.txt", "package.json", "package-lock.json",
    "pyproject.toml", "Pipfile", "Pipfile.lock", "poetry.lock", "go.mod",
    "go.sum", "Gemfile", "Gemfile.lock", "pom.xml", "build.gradle",
    "bitbucket-pipelines.yml", "azure-pipelines.yml", ".gitlab-ci.yml",
    ".dockerignore", ".env.example", ".github/dependabot.yml",
}
EXCLUDED = {".env", "id_rsa", "id_ed25519", "private.key", ".npmrc"}
ALLOWED_PREFIXES = (".github/workflows/", "src/", "app/", "backend/", "web/src/", "lib/", "config/", "infra/", "terraform/")
IDENTIFIER = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")

class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    installation_id: int = Field(gt=0)
    repository_id: int = Field(gt=0)

def settings():
    values = {name: os.getenv(name, "").strip() for name in (
        "GITHUB_APP_CLIENT_ID", "GITHUB_APP_CLIENT_SECRET",
        "GITHUB_APP_SESSION_SECRET", "PUBLIC_BASE_URL"
    )}
    if not all(values.values()):
        raise HTTPException(503, "GitHub account connection is not configured by the site administrator.")
    origin = values["PUBLIC_BASE_URL"].rstrip("/")
    parsed = urllib.parse.urlsplit(origin)
    if parsed.scheme != "https" or not parsed.hostname or parsed.path or parsed.query or parsed.fragment:
        raise HTTPException(503, "PUBLIC_BASE_URL must be a trusted HTTPS origin.")
    return values, origin

def cipher():
    values, _ = settings()
    key = hashlib.sha256(values["GITHUB_APP_SESSION_SECRET"].encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(key))

def token_from_cookie(session):
    if not session:
        raise HTTPException(401, "Connect your GitHub account first.")
    try:
        payload = json.loads(cipher().decrypt(session.encode("ascii"), ttl=8*3600))
        token = payload["token"]
        if not isinstance(token, str) or len(token) < 10:
            raise ValueError("Invalid token")
        return token, payload.get("login", "")
    except (InvalidToken, ValueError, KeyError, TypeError, UnicodeError):
        raise HTTPException(401, "Your GitHub session expired. Please reconnect.")

def auth(token):
    return {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"}

def provider_get(path, token, missing_ok=False):
    return http_get(API + path, auth(token), missing_ok=missing_ok)

def check_origin(request):
    origin = request.headers.get("origin")
    if not origin:
        return
    _, base = settings()
    if origin != base:
        raise HTTPException(403, "Cross-origin requests are not allowed.")

def rate_limit(request):
    ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    with RATE_LOCK:
        while REQUESTS and REQUESTS[0][0] < now - 60:
            REQUESTS.popleft()
        if sum(1 for timestamp, addr in REQUESTS if addr == ip) >= 5:
            raise HTTPException(429, "Too many scans. Try again in one minute.")
        REQUESTS.append((now, ip))

def repos_for_user(token):
    installs = provider_get("/user/installations?per_page=20", token)
    if not isinstance(installs, dict):
        raise HTTPException(502, "GitHub installation response was invalid.")
    repos = []
    for install in installs.get("installations", [])[:10]:
        iid = install.get("id")
        if not isinstance(iid, int):
            continue
        data = provider_get("/user/installations/%d/repositories?per_page=60" % iid, token)
        for repo in data.get("repositories", [])[:60]:
            rid = repo.get("id")
            name = repo.get("full_name")
            if isinstance(rid, int) and isinstance(name, str) and len(name) < 210:
                repos.append({"id": rid, "installation_id": iid, "full_name": name,
                              "private": bool(repo.get("private", False)),
                              "default_branch": repo.get("default_branch", "main")})
            if len(repos) >= MAX_REPOS:
                break
        if len(repos) >= MAX_REPOS:
            break
    return repos

@router.get("/status")
def status():
    enabled = all(os.getenv(name, "").strip() for name in (
        "GITHUB_APP_CLIENT_ID", "GITHUB_APP_CLIENT_SECRET",
        "GITHUB_APP_SESSION_SECRET", "PUBLIC_BASE_URL"))
    return {"configured": enabled, "provider": "github",
            "mode": "GitHub App OAuth; per-installation repository selection; read-only bounded inspection",
            "file_limit": MAX_FILES, "max_file_bytes": MAX_FILE_BYTES, "max_total_bytes": MAX_TOTAL_BYTES,
            "supported_extensions": list(ALLOWED_SUFFIXES), "supported_filenames": sorted(ALLOWED_NAMES)}

@router.get("/start")
def start():
    values, base = settings()
    state = secrets.token_urlsafe(32)
    query = urllib.parse.urlencode({"client_id": values["GITHUB_APP_CLIENT_ID"],
                                    "state": state, "redirect_uri": base + "/api/connect/github/callback"})
    response = RedirectResponse(ORIGIN + "/login/oauth/authorize?" + query, status_code=302)
    response.set_cookie(STATE_COOKIE, state, max_age=600, httponly=True, secure=True,
                        samesite="lax", path="/api/connect/github")
    response.headers["Cache-Control"] = "no-store"
    return response

@router.get("/callback")
def callback(code: str = "", state: str = "", ai_secops_github_state: str | None = Cookie(default=None)):
    values, base = settings()
    if not code or len(code) > 256 or not state or not ai_secops_github_state or not hmac.compare_digest(state, ai_secops_github_state):
        raise HTTPException(400, "GitHub authorization state was invalid or expired.")
    body = urllib.parse.urlencode({"client_id": values["GITHUB_APP_CLIENT_ID"],
                                   "client_secret": values["GITHUB_APP_CLIENT_SECRET"],
                                   "code": code, "redirect_uri": base + "/api/connect/github/callback"}).encode()
    request = urllib.request.Request(ORIGIN + "/login/oauth/access_token", data=body,
              headers={"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"},
              method="POST")
    try:
        with OPENER.open(request, timeout=5) as res:
            data = res.read(16000)
        result = json.loads(data)
    except Exception:
        raise HTTPException(502, "GitHub authorization exchange failed.")
    token = result.get("access_token")
    if not isinstance(token, str) or len(token) < 10:
        raise HTTPException(401, "GitHub did not grant an access token. Check your App installation.")
    user = provider_get("/user", token)
    login = user.get("login", "") if isinstance(user, dict) else ""
    session = cipher().encrypt(json.dumps({"token": token, "login": login}).encode()).decode()
    response = RedirectResponse(base + "/?connected=github#live-demo", status_code=302)
    response.set_cookie(COOKIE, session, max_age=8*3600, httponly=True, secure=True,
                        samesite="lax", path="/api/connect/github")
    response.delete_cookie(STATE_COOKIE, path="/api/connect/github")
    response.headers["Cache-Control"] = "no-store"
    return response

@router.get("/session")
def session(ai_secops_github_session: str | None = Cookie(default=None)):
    try:
        _, login = token_from_cookie(ai_secops_github_session)
        return {"connected": True, "login": login}
    except HTTPException:
        return {"connected": False}

@router.get("/repositories")
def repositories(ai_secops_github_session: str | None = Cookie(default=None)):
    token, _ = token_from_cookie(ai_secops_github_session)
    return {"repositories": repos_for_user(token), "max_repositories": MAX_REPOS}

@router.post("/logout")
def logout(request: Request):
    check_origin(request)
    response = JSONResponse({"connected": False})
    response.delete_cookie(COOKIE, path="/api/connect/github")
    response.headers["Cache-Control"] = "no-store"
    return response

def selected_path(path):
    if not isinstance(path, str) or len(path) > 240 or path.startswith("/") or ".." in path.split("/"):
        return False
    name = path.rsplit("/", 1)[-1]
    if name in EXCLUDED or name.endswith((".pem", ".key", ".p12", ".pfx")):
        return False
    if path.startswith(".github/workflows/"):
        return name.endswith((".yml", ".yaml"))
    if "/" in path and not path.startswith(ALLOWED_PREFIXES):
        return False
    return name in ALLOWED_NAMES or name.endswith(ALLOWED_SUFFIXES)

def fetch_tree(owner, repo, branch, token):
    enc = lambda s: urllib.parse.quote(s, safe="")
    prefix = "/repos/%s/%s" % (enc(owner), enc(repo))
    meta = provider_get(prefix + "/git/trees/" + enc(branch) + "?recursive=1", token)
    if not isinstance(meta, dict) or meta.get("truncated"):
        raise HTTPException(422, "Repository tree is too large for bounded inspection. Select a smaller test repository.")
    tree = meta.get("tree", [])
    if not isinstance(tree, list) or len(tree) > 1500:
        raise HTTPException(422, "Repository exceeds the bounded inspection file limit.")
    paths = [node["path"] for node in tree if isinstance(node, dict)
             and node.get("type") == "blob" and isinstance(node.get("size"), int)
             and 0 <= node["size"] <= MAX_FILE_BYTES and selected_path(node.get("path"))]
    paths.sort(key=lambda path: (
        0 if path.rsplit("/", 1)[-1] in ALLOWED_NAMES else 1,
        0 if path.startswith((".github/workflows/", "infra/", "terraform/")) else 1,
        path))
    return prefix, paths[:MAX_FILES], len(paths)

def inspect_more(path, content):
    issues = inspect_file(path, content)
    if re.search(r"(?i)\b(eval|exec)\s*\(", content) and path.endswith((".py", ".js", ".ts", ".jsx", ".tsx")):
        issues.append(finding("MEDIUM", "Dynamic code evaluation indicator", path,
                              "Review untrusted input reaching dynamic evaluation functions."))
    if re.search(r"(?im)^\s*FROM\s+\S+:latest\b", content) and path.endswith("Dockerfile") and not any("Unpinned container" in f["title"] for f in issues):
        issues.append(finding("MEDIUM", "Unpinned container image tag", path, "Pin container images by digest."))
    return issues

@router.post("/scan")
def scan(body: ScanRequest, request: Request, ai_secops_github_session: str | None = Cookie(default=None)):
    check_origin(request)
    token, login = token_from_cookie(ai_secops_github_session)
    rate_limit(request)
    if not SCAN_GATE.acquire(blocking=False):
        raise HTTPException(429, "The bounded scan service is busy. Try again shortly.")
    try:
        matches = [r for r in repos_for_user(token) if r["id"] == body.repository_id and r["installation_id"] == body.installation_id]
        if not matches:
            raise HTTPException(403, "This repository is not authorized for the connected GitHub App.")
        repo = matches[0]
        owner, name = repo["full_name"].split("/", 1)
        branch = repo["default_branch"]
        prefix, paths, available = fetch_tree(owner, name, branch, token)
        issues, inspected, total = [], [], 0
        enc = lambda s: urllib.parse.quote(s, safe="")
        for path in paths:
            if len(issues) >= 30:
                break
            item = provider_get(prefix + "/contents/" + "/".join(enc(p) for p in path.split("/")) + "?ref=" + enc(branch), token, missing_ok=True)
            if not isinstance(item, dict) or item.get("encoding") != "base64":
                continue
            try:
                raw = base64.b64decode(item.get("content", ""), validate=False)
            except (ValueError, TypeError):
                continue
            if len(raw) > MAX_FILE_BYTES or total + len(raw) > MAX_TOTAL_BYTES:
                break
            if b"\0" in raw:
                continue
            total += len(raw)
            inspected.append(path)
            issues.extend(inspect_more(path, raw.decode("utf-8", "replace")))
        issues = issues[:30]
        counts = Counter(x["severity"] for x in issues)
        return {
            "schema_version": "integration-assessment-v1",
            "provider": "github", "mode": "connected",
            "target": repo["full_name"], "connected_account": login,
            "synthetic_demo_data": False,
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "checked": inspected, "eligible_files": available,
            "file_limit": MAX_FILES, "inspected_bytes": total,
            "scope": "GitHub App-authorized repository; bounded read-only file inspection.",
            "severity_counts": {level: counts.get(level, 0) for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")},
            "findings": issues,
            "limitations": "Heuristic indicators only. No full clone, dependency CVE scanning, Trivy/Gitleaks execution or repository code execution. No findings is not a security guarantee."
        }
    finally:
        SCAN_GATE.release()
