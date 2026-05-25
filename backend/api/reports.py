from fastapi import APIRouter, HTTPException, Depends
from fastapi.responses import Response
from supabase import Client
from utils.supabase_client import get_supabase
from io import BytesIO
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.colors import HexColor

router = APIRouter(prefix="/reports", tags=["reports"])

@router.get("/{scan_id}")
async def generate_pdf(scan_id: str, supabase: Client = Depends(get_supabase)):
    try:
        # Fetch scan from supabase
        result = supabase.table("scan_history").select("scan_result, created_at").eq("id", scan_id).execute()
        if not result.data:
            raise HTTPException(status_code=404, detail="Scan not found")
        
        scan_data = result.data[0]["scan_result"]
        created_at = result.data[0]["created_at"]
        
        buffer = BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=72, leftMargin=72, topMargin=72, bottomMargin=18)
        styles = getSampleStyleSheet()
        
        # Custom styles
        title_style = ParagraphStyle(
            'TitleStyle',
            parent=styles['Heading1'],
            fontSize=24,
            textColor=HexColor('#8b5cf6'), # Primary color
            spaceAfter=30
        )
        h2_style = ParagraphStyle(
            'H2',
            parent=styles['Heading2'],
            textColor=HexColor('#1e293b'),
            spaceBefore=15,
            spaceAfter=10
        )
        normal_style = styles['Normal']
        
        story = []
        
        # Cover
        story.append(Paragraph("VibeSecurity Audit Report", title_style))
        story.append(Paragraph(f"Scan ID: {scan_id[:8]}", normal_style))
        story.append(Paragraph(f"Risk Score: {scan_data.get('risk_score', 0)} / 100", normal_style))
        story.append(Spacer(1, 20))
        
        story.append(Paragraph("Executive Summary", h2_style))
        story.append(Paragraph(f"Critical: {scan_data.get('total_critical', 0)}", normal_style))
        story.append(Paragraph(f"High: {scan_data.get('total_high', 0)}", normal_style))
        story.append(Paragraph(f"Medium: {scan_data.get('total_medium', 0)}", normal_style))
        story.append(Paragraph(f"Low: {scan_data.get('total_low', 0)}", normal_style))
        
        # Findings
        findings = scan_data.get("findings", [])
        if findings:
            story.append(Spacer(1, 20))
            story.append(Paragraph("Detailed Findings", title_style))
            for finding in findings:
                story.append(Paragraph(f"{finding.get('name', 'Unknown')}", h2_style))
                story.append(Paragraph(f"Severity: {finding.get('severity', 'info').upper()}", normal_style))
                story.append(Paragraph(f"<b>Business Impact:</b> {finding.get('business_impact', '')}", normal_style))
                story.append(Paragraph(f"<b>Technical Details:</b> {finding.get('technical_details', '')}", normal_style))
                
                fix_steps = finding.get("fix_steps", [])
                if fix_steps:
                    story.append(Paragraph("<b>Fix Instructions:</b>", normal_style))
                    for i, step in enumerate(fix_steps):
                        story.append(Paragraph(f"{i+1}. {step}", normal_style))
                story.append(Spacer(1, 15))
        
        doc.build(story)
        pdf = buffer.getvalue()
        buffer.close()
        
        headers = {
            'Content-Disposition': f'attachment; filename="vibesecurity_report_{scan_id[:8]}.pdf"'
        }
        return Response(content=pdf, media_type="application/pdf", headers=headers)
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
