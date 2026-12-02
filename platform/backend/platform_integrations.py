"""Read-only, bounded integrations for synthetic demo and administrator-gated provider APIs."""
import base64
import hmac
import io
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone

from fastapi import APIRouter, Header, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

router = APIRouter(prefix="/api/integrations", tags=["Read-only platform integrations"])
PROVIDERS = ("github", "gitlab", "bitbucket", "azure_devops", "docker_hub", "sonarqube_cloud")
FILE_CANDIDATES = ("requirements.txt", "package.json", "Dockerfile", "main.tf",
                   ".github/workflows/ci.yml", ".gitlab-ci.yml",
                   "bitbucket-pipelines.yml", "azure-pipelines.yml")
MAX_BODY = 100_000
MAX_FINDINGS = 30
NAME = re.compile(r"^[A-Za-z0-9_.-]{1,90}$")
SONAR_KEY = re.compile(r"^[A-Za-z0-9_.:-]{1,160}$")

class AssessmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    provider: str = Field(min_length=2, max_length=32)
    mode: str = Field(pattern="^(demo|real)$")
    target: str = Field(default="", max_length=350)

class ReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    assessment: dict

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

OPENER = urllib.request.build_opener(NoRedirect)

def require_admin(key):
    configured = os.getenv("INTEGRATION_ACCESS_KEY", "")
    if not configured:
        raise HTTPException(503, "Real integrations are disabled until an administrator configures INTEGRATION_ACCESS_KEY.")
    if not key or not hmac.compare_digest(key, configured):
        raise HTTPException(403, "Administrator authorization required for real integrations.")

def http_get(url, headers=None, missing_ok=False, as_json=True):
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "AI-DevSecOps-Portfolio/1.0", **(headers or {})})
    try:
        with OPENER.open(req, timeout=3) as response:
            data = response.read(MAX_BODY + 1)
            if len(data) > MAX_BODY:
                raise HTTPException(413, "Provider response exceeded the allowed size.")
    except urllib.error.HTTPError as exc:
        if exc.code == 404 and missing_ok:
            return None
        if exc.code in (401, 403):
            raise HTTPException(502, "Provider rejected read-only credentials or access.")
        raise HTTPException(502, "Provider request failed (HTTP %d)." % exc.code)
    except (urllib.error.URLError, TimeoutError, ValueError):
        raise HTTPException(502, "Provider connection failed or timed out.")
    if not as_json:
        return data.decode("utf-8", "replace")
    try:
        return json.loads(data)
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(502, "Provider returned invalid JSON.")

def parts_for(provider, target):
    raw = target.strip().rstrip("/")
    if not raw:
        raise HTTPException(422, "Enter a repository, image or project identifier.")
    if raw.startswith("http://"):
        raise HTTPException(422, "Only HTTPS platform URLs are supported.")
    if raw.startswith("https://"):
        parsed = urllib.parse.urlsplit(raw)
        allowed = {
            "github": "github.com", "gitlab": "gitlab.com",
            "bitbucket": "bitbucket.org", "azure_devops": "dev.azure.com",
            "docker_hub": "hub.docker.com", "sonarqube_cloud": "sonarcloud.io"
        }
        if parsed.hostname != allowed[provider] or parsed.port or parsed.username or parsed.password:
            raise HTTPException(422, "Only the official platform hostname is allowed.")
        if provider == "sonarqube_cloud":
            query = urllib.parse.parse_qs(parsed.query)
            raw = query.get("id", [""])[0]
        elif provider == "docker_hub":
            raw = parsed.path.removeprefix("/r/")
        else:
            raw = parsed.path.strip("/")
    if provider == "sonarqube_cloud":
        if not SONAR_KEY.fullmatch(raw) or ".." in raw:
            raise HTTPException(422, "Invalid SonarQube Cloud project key.")
        return [raw]
    if provider == "docker_hub":
        image, _, tag = raw.partition(":")
        segments = image.split("/")
        if len(segments) != 2 or not all(NAME.fullmatch(x) and x not in (".", "..") for x in segments):
            raise HTTPException(422, "Use namespace/image:tag for Docker Hub.")
        if tag and not NAME.fullmatch(tag):
            raise HTTPException(422, "Invalid Docker image tag.")
        return [*segments, tag or "latest"]
    segments = raw.split("/")
    if provider == "azure_devops" and len(segments) == 4 and segments[2] == "_git":
        segments = [segments[0], segments[1], segments[3]]
    required = 3 if provider == "azure_devops" else 2
    if len(segments) != required or not all(NAME.fullmatch(x) and x not in (".", "..") for x in segments):
        raise HTTPException(422, "Invalid platform identifier. Use owner/repo or org/project/repo.")
    return segments

def auth_headers(provider):
    env = {
        "github": "GITHUB_TOKEN", "gitlab": "GITLAB_TOKEN",
        "bitbucket": "BITBUCKET_TOKEN", "azure_devops": "AZURE_DEVOPS_TOKEN",
        "docker_hub": "DOCKERHUB_TOKEN", "sonarqube_cloud": "SONARQUBE_TOKEN",
    }
    token = os.getenv(env[provider], "")
    if provider == "gitlab":
        return {"PRIVATE-TOKEN": token} if token else {}
    if provider in ("azure_devops", "sonarqube_cloud") and token:
        value = base64.b64encode((":" + token).encode()).decode()
        return {"Authorization": "Basic " + value}
    if provider == "bitbucket" and os.getenv("BITBUCKET_USERNAME") and os.getenv("BITBUCKET_APP_PASSWORD"):
        value = base64.b64encode((os.environ["BITBUCKET_USERNAME"] + ":" + os.environ["BITBUCKET_APP_PASSWORD"]).encode()).decode()
        return {"Authorization": "Basic " + value}
    return {"Authorization": "Bearer " + token} if token else {}

def finding(severity, title, location, remediation, source="configuration"):
    return {"severity": severity, "title": title, "location": location,
            "remediation": remediation, "source": source}

def inspect_file(path, content):
    findings = []
    lower = content.lower()
    if re.search(r"""(?im)\b(password|api[_-]?key|secret|access[_-]?token)\s*[:=]\s*['"][^'"\n]{10,}['"]""", content):
        findings.append(finding("HIGH", "Possible embedded credential", path,
                                "Remove embedded credentials, rotate exposed values, and use a secret manager."))
    if path == "Dockerfile":
        if re.search(r"(?im)^\s*FROM\s+\S+:latest\b", content):
            findings.append(finding("MEDIUM", "Unpinned container base image", path,
                                    "Pin the base image by digest and scan it in a dedicated worker."))
        if re.search(r"(?im)^\s*USER\s+root\b", content):
            findings.append(finding("MEDIUM", "Container explicitly runs as root", path,
                                    "Use a dedicated non-root user."))
    if path.endswith(".tf"):
        if "0.0.0.0/0" in content:
            findings.append(finding("HIGH", "Potentially unrestricted network CIDR", path,
                                    "Review ingress rules and restrict access to required sources."))
        if "public-read" in lower:
            findings.append(finding("HIGH", "Public access configuration indicator", path,
                                    "Review storage permissions and enforce private access."))
    if path.endswith((".yml", ".yaml")):
        if "pull_request_target:" in lower:
            findings.append(finding("MEDIUM", "Privileged pull_request_target workflow", path,
                                    "Review checkout and token permissions before running untrusted changes."))
        if "permissions: write-all" in lower:
            findings.append(finding("HIGH", "Broad CI workflow token permissions", path,
                                    "Use least-privilege workflow permissions."))
    if path == "requirements.txt":
        lines = [x.strip() for x in content.splitlines() if x.strip() and not x.strip().startswith(("#", "-"))]
        if any("==" not in x and "@" not in x for x in lines):
            findings.append(finding("LOW", "Unpinned Python dependency", path,
                                    "Pin reviewed dependency versions and scan a lockfile."))
    return findings

def read_repo(provider, segments):
    h = auth_headers(provider)
    q = lambda s: urllib.parse.quote(s, safe="")
    if provider == "github":
        owner, repo = segments
        base = "https://api.github.com/repos/%s/%s" % (q(owner), q(repo))
        meta = http_get(base, h)
        branch = meta.get("default_branch", "main")
        def read(path):
            item = http_get(base + "/contents/" + "/".join(q(x) for x in path.split("/")) + "?ref=" + q(branch), h, missing_ok=True)
            if not isinstance(item, dict) or item.get("encoding") != "base64":
                return None
            try:
                return base64.b64decode(item.get("content", ""), validate=False)[:MAX_BODY].decode("utf-8", "replace")
            except (ValueError, TypeError):
                return None
    elif provider == "gitlab":
        owner, repo = segments
        base = "https://gitlab.com/api/v4/projects/" + q(owner + "/" + repo)
        meta = http_get(base, h)
        branch = meta.get("default_branch", "main")
        def read(path):
            return http_get(base + "/repository/files/" + q(path) + "/raw?ref=" + q(branch), h, missing_ok=True, as_json=False)
    elif provider == "bitbucket":
        owner, repo = segments
        base = "https://api.bitbucket.org/2.0/repositories/%s/%s" % (q(owner), q(repo))
        meta = http_get(base, h)
        branch = (meta.get("mainbranch") or {}).get("name", "main")
        def read(path):
            return http_get(base + "/src/" + q(branch) + "/" + "/".join(q(x) for x in path.split("/")), h, missing_ok=True, as_json=False)
    else:
        org, project, repo = segments
        base = "https://dev.azure.com/%s/%s/_apis/git/repositories/%s" % (q(org), q(project), q(repo))
        meta = http_get(base + "?api-version=7.1", h)
        branch = (meta.get("defaultBranch") or "refs/heads/main").removeprefix("refs/heads/")
        def read(path):
            result = http_get(base + "/items?path=" + q("/" + path) + "&includeContent=true&api-version=7.1", h, missing_ok=True)
            return result.get("content") if isinstance(result, dict) else None
    files = []
    issues = []
    for path in FILE_CANDIDATES:
        data = read(path)
        if data is None:
            continue
        if len(data.encode("utf-8")) > MAX_BODY:
            continue
        files.append(path)
        issues.extend(inspect_file(path, data))
        if len(issues) >= MAX_FINDINGS:
            break
    return issues[:MAX_FINDINGS], files, "Read-only bounded file inspection; no full clone, CVE scan, or code execution."

def read_docker(parts):
    namespace, image, tag = parts
    q = urllib.parse.quote
    url = "https://hub.docker.com/v2/repositories/%s/%s/tags/%s" % (q(namespace, safe=""), q(image, safe=""), q(tag, safe=""))
    meta = http_get(url, auth_headers("docker_hub"))
    findings = []
    if tag == "latest":
        findings.append(finding("LOW", "Mutable latest tag", image + ":" + tag,
                                "Use an immutable digest for reproducible deployments.", "registry metadata"))
    if not meta.get("digest") and not any(x.get("digest") for x in meta.get("images", []) if isinstance(x, dict)):
        findings.append(finding("INFO", "No image digest found in response", image + ":" + tag,
                                "Resolve the image digest before performing an image vulnerability scan.", "registry metadata"))
    return findings, [image + ":" + tag], "Registry metadata only; container CVEs require an external Trivy worker."

def read_sonar(parts):
    key = parts[0]
    q = urllib.parse.quote
    url = "https://sonarcloud.io/api/issues/search?componentKeys=" + q(key, safe="") + "&ps=100&p=1"
    result = http_get(url, auth_headers("sonarqube_cloud"))
    levels = {"BLOCKER": "CRITICAL", "CRITICAL": "CRITICAL", "MAJOR": "HIGH",
              "MINOR": "MEDIUM", "INFO": "LOW", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}
    issues = []
    for item in result.get("issues", [])[:MAX_FINDINGS]:
        if item.get("type") not in ("VULNERABILITY", "SECURITY_HOTSPOT") and item.get("cleanCodeAttributeCategory") != "SECURITY":
            continue
        severity = levels.get(str(item.get("severity", "MEDIUM")).upper(), "MEDIUM")
        title = str(item.get("message", "Security issue"))[:180]
        issues.append(finding(severity, title, str(item.get("component", key))[:180],
                              "Review and remediate this issue in SonarQube Cloud.", "sonarqube cloud"))
    return issues, [key], "Imported existing SonarQube Cloud issues; no new source analysis."

def synthetic(provider):
    examples = {
        "github": [("HIGH", "Synthetic CI token permission risk", ".github/workflows/ci.yml"),
                   ("MEDIUM", "Synthetic unpinned base image", "Dockerfile")],
        "gitlab": [("MEDIUM", "Synthetic pipeline configuration review", ".gitlab-ci.yml"),
                   ("LOW", "Synthetic dependency version review", "requirements.txt")],
        "bitbucket": [("HIGH", "Synthetic pipeline credential indicator", "bitbucket-pipelines.yml"),
                      ("LOW", "Synthetic dependency pinning issue", "package.json")],
        "azure_devops": [("HIGH", "Synthetic pipeline permissions review", "azure-pipelines.yml"),
                         ("MEDIUM", "Synthetic artifact retention concern", "azure-pipelines.yml")],
        "docker_hub": [("MEDIUM", "Synthetic image base layer risk", "demo/sample:latest"),
                       ("LOW", "Synthetic mutable image tag", "demo/sample:latest")],
        "sonarqube_cloud": [("HIGH", "Synthetic imported security issue", "demo:src/app.py"),
                            ("MEDIUM", "Synthetic security hotspot", "demo:src/api.py")],
    }
    issues = [finding(sev, title, location,
                      "Illustrative remediation only; no real target was accessed.", "synthetic fixture")
              for sev, title, location in examples[provider]]
    return issues, ["synthetic-fixture"], "Synthetic demonstration; no external platform requests."

@router.get("/status")
def status():
    return {"providers": list(PROVIDERS), "demo_available": True,
            "real_mode_configured": bool(os.getenv("INTEGRATION_ACCESS_KEY")),
            "real_mode": "Administrator-gated, read-only provider API access. No OAuth or public account linking."}

@router.post("/assess")
def assess(body: AssessmentRequest, x_integration_key: str | None = Header(default=None)):
    if body.provider not in PROVIDERS:
        raise HTTPException(422, "Unsupported integration provider.")
    if body.mode == "real":
        require_admin(x_integration_key)
        segments = parts_for(body.provider, body.target)
        if body.provider == "docker_hub":
            findings, checked, scope = read_docker(segments)
        elif body.provider == "sonarqube_cloud":
            findings, checked, scope = read_sonar(segments)
        else:
            findings, checked, scope = read_repo(body.provider, segments)
        target = body.target.strip()
    else:
        findings, checked, scope = synthetic(body.provider)
        target = "synthetic-" + body.provider
    counts = Counter(f["severity"] for f in findings)
    return {"schema_version": "integration-assessment-v1",
            "provider": body.provider, "mode": body.mode, "target": target,
            "synthetic_demo_data": body.mode == "demo",
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "checked": checked, "scope": scope,
            "severity_counts": {s: counts.get(s, 0) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")},
            "findings": findings,
            "limitations": "This integration does not execute Trivy, Gitleaks or arbitrary repository code. Results are bounded indicators or imported findings."}

@router.post("/report")
def report(body: ReportRequest, x_integration_key: str | None = Header(default=None)):
    result = body.assessment
    mode = result.get("mode")
    if result.get("schema_version") != "integration-assessment-v1" or result.get("provider") not in PROVIDERS:
        raise HTTPException(422, "Invalid integration assessment report.")
    if mode not in ("demo", "real"):
        raise HTTPException(422, "Invalid integration report mode.")
    if mode == "real":
        require_admin(x_integration_key)
    findings = result.get("findings")
    if not isinstance(findings, list) or len(findings) > MAX_FINDINGS:
        raise HTTPException(422, "Invalid findings.")
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, topMargin=42, bottomMargin=42)
    styles = getSampleStyleSheet()
    elements = [
        Paragraph("AI DevSecOps | Platform Integration Report", styles["Title"]),
        Spacer(1, 12),
        Paragraph("Provider: " + str(result["provider"])[:35], styles["Normal"]),
        Paragraph("Mode: " + ("SYNTHETIC DEMO DATA" if mode == "demo" else "OPERATOR-AUTHORIZED EXPORT"), styles["Normal"]),
        Paragraph("Scope: " + str(result.get("scope", ""))[:350].replace("&", "&amp;").replace("<", "&lt;"), styles["Normal"]),
        Spacer(1, 12),
    ]
    counts = Counter(str(f.get("severity", "INFO")) for f in findings if isinstance(f, dict))
    elements.append(Paragraph("Severity summary: " + " | ".join("%s %s" % (s, counts[s]) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")), styles["Heading2"]))
    for idx, issue in enumerate(findings[:MAX_FINDINGS], 1):
        if not isinstance(issue, dict):
            continue
        esc = lambda v: str(v)[:300].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        elements.extend([Spacer(1, 9),
                         Paragraph("%s. [%s] %s" % (idx, esc(issue.get("severity", "INFO")), esc(issue.get("title", "Finding"))), styles["Heading3"]),
                         Paragraph("Location: " + esc(issue.get("location", "")), styles["Normal"]),
                         Paragraph("Remediation: " + esc(issue.get("remediation", "")), styles["Normal"])])
    elements.extend([Spacer(1, 16), Paragraph("Report contents were supplied by the caller. This export does not attest to the source or accuracy of the findings.", styles["Italic"])])
    doc.build(elements)
    return Response(buf.getvalue(), media_type="application/pdf",
                    headers={"Content-Disposition": 'attachment; filename="integration-security-report.pdf"', "Cache-Control": "no-store"})
