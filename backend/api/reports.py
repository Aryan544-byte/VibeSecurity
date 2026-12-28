from io import BytesIO
from typing import List, Optional
from xml.sax.saxutils import escape

from fastapi import APIRouter, HTTPException, Depends, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, KeepTogether

from api.auth import get_user_plan, require_user

router = APIRouter(prefix="/reports", tags=["reports"])


class ReportFinding(BaseModel):
    title: str = Field("Finding", max_length=500)
    severity: str = Field("info", max_length=20)
    verification: str = Field("suspected", max_length=20)
    technical_detail: str = Field("", max_length=20_000)
    business_impact: str = Field("", max_length=20_000)
    fix_code: Optional[str] = Field(None, max_length=20_000)
    fix_steps: Optional[List[str]] = None


class ReportRequest(BaseModel):
    scan_id: str = Field(..., pattern=r"^[A-Za-z0-9-]{1,64}$")
    risk_score: int = 0
    total_critical: int = 0
    total_high: int = 0
    total_medium: int = 0
    total_low: int = 0
    findings: List[ReportFinding] = Field(default_factory=list, max_length=500)


def _text(value: str) -> str:
    # Paragraph parses markup, so scanned content must be escaped.
    return escape(value).replace("\n", "<br/>")


def build_pdf(report: ReportRequest) -> bytes:
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=72, leftMargin=72, topMargin=72, bottomMargin=18)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "TitleStyle", parent=styles["Heading1"], fontSize=24,
        textColor=HexColor("#8b5cf6"), spaceAfter=30,
    )
    h2_style = ParagraphStyle(
        "H2", parent=styles["Heading2"], textColor=HexColor("#1e293b"), spaceBefore=15, spaceAfter=10
    )
    normal = styles["Normal"]

    story = [
        Paragraph("Vibe Security Audit Report", title_style),
        *([Paragraph("<b>DEMO / Synthetic data.</b> No live assessment. Suggested changes require review.", normal)] if report.scan_id == "example-001" else []),
        Paragraph(f"Scan ID: {report.scan_id[:8]}", normal),
        Paragraph(f"Risk Score: {report.risk_score} / 100", normal),
        Spacer(1, 20),
        Paragraph("Executive Summary", h2_style),
        Paragraph(f"Critical: {report.total_critical}", normal),
        Paragraph(f"High: {report.total_high}", normal),
        Paragraph(f"Medium: {report.total_medium}", normal),
        Paragraph(f"Low: {report.total_low}", normal),
    ]

    if report.findings:
        story += [Spacer(1, 20), Paragraph("Detailed Findings", title_style)]
        for finding in report.findings:
            start = len(story)
            story += [
                Paragraph(_text(finding.title), h2_style),
                Paragraph(f"Severity: {_text(finding.severity.upper())}", normal),
                Paragraph(f"Evidence level: {_text(finding.verification.capitalize())}", normal),
                Paragraph(f"<b>Business Impact:</b> {_text(finding.business_impact)}", normal),
                Paragraph(f"<b>Technical Details:</b> {_text(finding.technical_detail)}", normal),
            ]
            if finding.fix_steps:
                story.append(Paragraph("<b>Fix Instructions:</b>", normal))
                story += [Paragraph(f"{i}. {_text(s)}", normal) for i, s in enumerate(finding.fix_steps, 1)]
            if finding.fix_code:
                story.append(Paragraph(f"<b>Suggested Fix:</b><br/>{_text(finding.fix_code)}", normal))
            story.append(Spacer(1, 15))
            story[start:] = [KeepTogether(story[start:])]

    doc.build(story)
    return buffer.getvalue()


@router.post("/pdf", dependencies=[Depends(require_user), Depends(get_user_plan)])
async def generate_pdf(request: Request, report: ReportRequest):
    """Render the caller's own scan result as a PDF. Pro and Enterprise only."""
    if request.state.user_plan not in ("pro", "enterprise"):
        raise HTTPException(status_code=403, detail="PDF reports require a Pro plan")
    headers = {"Content-Disposition": f'attachment; filename="vibesecurity_report_{report.scan_id[:8]}.pdf"'}
    return Response(content=build_pdf(report), media_type="application/pdf", headers=headers)
