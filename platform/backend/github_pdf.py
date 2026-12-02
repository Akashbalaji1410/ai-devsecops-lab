"""Download a connected GitHub assessment as a bounded executive PDF."""
import io
import re
from collections import Counter

from fastapi import APIRouter, Cookie, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer

from github_connect import token_from_cookie, check_origin, repos_for_user
from connected_report_receipt import verified_batch

router = APIRouter(prefix="/api/connect/github", tags=["GitHub App Reports"])

class ReportBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    assessment: dict


class ScannerReportBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    batches: list[dict] = Field(min_length=1, max_length=2)


@router.post("/engines/report")
def scanner_report(
    body: ScannerReportBody, request: Request,
    ai_secops_github_session: str | None = Cookie(default=None),
):
    from real_inputs import rate_limit, render_scanner_pdf

    check_origin(request)
    rate_limit(request)
    token, login = token_from_cookie(ai_secops_github_session)
    batches = [verified_batch(batch, login) for batch in body.batches]
    target = batches[0]["target"]
    if any(batch["target"] != target for batch in batches):
        raise HTTPException(422, "Select results for one repository.")
    if target not in {repo["full_name"] for repo in repos_for_user(token)}:
        raise HTTPException(403, "Repository is not authorized for this connected account.")
    engines = {}
    findings = []
    for batch in batches:
        if engines.keys() & batch["engines"].keys():
            raise HTTPException(422, "Report batches contain duplicate scanners.")
        engines.update(batch["engines"])
        findings.extend(batch["findings"])
    counts = Counter(finding["severity"] for finding in findings)
    return render_scanner_pdf({
        "schema_version": "real-scanners-v1",
        "real_assessment": True,
        "source": target,
        "assessed_at": batches[0]["scanned_at"],
        "engines": engines,
        "severity_counts": counts,
        "findings": findings,
    }, max_findings=200, connected=True)

def safe(value, max_len=240):
    return str(value)[:max_len].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

@router.post("/report")
def report(body: ReportBody, request: Request, ai_secops_github_session: str | None = Cookie(default=None)):
    check_origin(request)
    token, _ = token_from_cookie(ai_secops_github_session)
    a = body.assessment
    if (a.get("schema_version") != "integration-assessment-v1" or
        a.get("provider") != "github" or a.get("mode") != "connected"):
        raise HTTPException(422, "Not a connected GitHub assessment.")
    target = a.get("target", "")
    if not isinstance(target, str) or len(target) > 210 or target not in {r["full_name"] for r in repos_for_user(token)}:
        raise HTTPException(403, "Repository is not authorized for this connected account.")
    findings = a.get("findings")
    if not isinstance(findings, list) or len(findings) > 30:
        raise HTTPException(422, "Invalid report findings.")
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, topMargin=45, bottomMargin=45)
    styles = getSampleStyleSheet()
    story = [
        Paragraph("AI DevSecOps | GitHub Repository Assessment", styles["Title"]),
        Spacer(1, 14),
        Paragraph("Repository: " + safe(target), styles["Normal"]),
        Paragraph("Mode: CONNECTED READ-ONLY ASSESSMENT", styles["Normal"]),
        Paragraph("Scope: Bounded repository file inspection; no full clone, CVE resolution, or code execution.", styles["Normal"]),
        Spacer(1, 12),
    ]
    counts = Counter(f.get("severity", "INFO") for f in findings if isinstance(f, dict))
    story.append(Paragraph("Severity: " + " | ".join("%s %s" % (s, counts[s]) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")), styles["Heading2"]))
    for i, item in enumerate(findings, 1):
        if not isinstance(item, dict):
            continue
        story.extend([
            Spacer(1, 9),
            Paragraph("%d. [%s] %s" % (i, safe(item.get("severity", "INFO"), 16), safe(item.get("title", "Finding"))), styles["Heading3"]),
            Paragraph("File: " + safe(item.get("location", "")), styles["Normal"]),
            Paragraph("Remediation: " + safe(item.get("remediation", ""), 450), styles["Normal"]),
        ])
    story.extend([Spacer(1, 16), Paragraph("Important: Findings are supplied from a browser-side assessment result. This PDF is not a signed or independently attested security report. No findings does not mean the repository is secure.", styles["Italic"])])
    doc.build(story)
    return Response(buf.getvalue(), media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="github-connected-assessment.pdf"',
                 "Cache-Control": "no-store"})
