"""Report-only route for browser-to-app security test results; never fetches the target URL."""
from __future__ import annotations
from io import BytesIO
from xml.sax.saxutils import escape
from urllib.parse import urlsplit
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer

router=APIRouter(prefix='/api/security/real', tags=['Live AI application reports'])

class ReportBody(BaseModel):
    assessment: dict=Field(...)

def clean(value, limit=350):
    return escape(str(value or '')[:limit])

@router.post('/ai-report.pdf')
async def ai_report(body:ReportBody,request:Request):
    # Same-origin protection for browser POSTs; reject cross-site posts, no URL fetching.
    origin=request.headers.get('origin')
    host=request.headers.get('host','')
    if origin and urlsplit(origin).netloc != host:
        raise HTTPException(403,'Cross-origin report requests are not allowed.')
    from real_inputs import rate_limit
    rate_limit(request)
    data=body.assessment
    if data.get('schema_version')!='live-ai-app-v1' or data.get('real_assessment') is not True:
        raise HTTPException(422,'Invalid live AI assessment format.')
    findings=data.get('findings')
    if not isinstance(findings,list) or len(findings)>40:
        raise HTTPException(422,'Invalid findings list.')
    if len(str(data))>50000:
        raise HTTPException(413,'Assessment report too large.')
    engines=data.get('engines')
    if not isinstance(engines,dict) or len(engines)>3:
        raise HTTPException(422,'Invalid test engines.')
    output=BytesIO(); styles=getSampleStyleSheet()
    styles.add(ParagraphStyle(name='MintTitle',parent=styles['Title'],textColor=colors.HexColor('#146b5c'),fontSize=18,spaceAfter=14))
    doc=SimpleDocTemplate(output,pagesize=A4,leftMargin=42,rightMargin=42,topMargin=42,bottomMargin=42)
    story=[Paragraph('AI DevSecOps | Live AI Application Assessment',styles['MintTitle']),
        Paragraph('Target origin: '+clean(data.get('source')),styles['Normal']),
        Paragraph('Assessed at: '+clean(data.get('assessed_at')),styles['Normal']),
        Spacer(1,12),Paragraph('Behavioral checks and observed results',styles['Heading2'])]
    for name,engine in list(engines.items())[:3]:
        if not isinstance(engine,dict):continue
        story.append(Paragraph(clean(name.upper(),24),styles['Heading3']))
        checks=engine.get('checks',[])
        if not isinstance(checks,list):continue
        for c in checks[:10]:
            if not isinstance(c,dict):continue
            story.append(Paragraph(clean(c.get('status'),16)+': '+clean(c.get('name'))+' — '+clean(c.get('note'),220),styles['Normal']))
    story.extend([Spacer(1,10),Paragraph('Findings and remediation',styles['Heading2'])])
    if not findings:story.append(Paragraph('No issues detected by these narrow checks. This is not proof of application security.',styles['Normal']))
    for f in findings:
        if not isinstance(f,dict):continue
        story.append(Paragraph('['+clean(f.get('severity'),12)+'] '+clean(f.get('title')),styles['Heading4']))
        story.append(Paragraph('Remediation: '+clean(f.get('remediation'),550),styles['Normal']))
    story.extend([Spacer(1,10),Paragraph('Limitations',styles['Heading2']),Paragraph(clean(data.get('limitations'),900),styles['Normal']),
        Paragraph('The user supplied the test endpoint. Tests ran directly from the browser, not through the Vercel server. Findings are behavioral signals; validate manually.',styles['Normal'])])
    doc.build(story)
    return Response(output.getvalue(),media_type='application/pdf',headers={'Content-Disposition':'attachment; filename="live-ai-security-assessment.pdf"','Cache-Control':'no-store'})
