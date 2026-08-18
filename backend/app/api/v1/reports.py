from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session

from backend.app.database.connection import get_db
from backend.app.models.db_models import AnalysisDB
from backend.app.reports.pdf_generator import PDFReportGenerator

router = APIRouter()

@router.get("/reports/{analysis_id}/pdf")
def export_pdf_report(analysis_id: str, db: Session = Depends(get_db)):
    rec = db.query(AnalysisDB).filter(AnalysisDB.id == analysis_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Analysis record not found")

    analysis_data = {
        "id": rec.id,
        "input_value": rec.input_value,
        "input_type": rec.input_type,
        "risk_score": rec.risk_score,
        "classification": rec.classification,
        "reasons": rec.reasons or [],
        "findings": [
            {
                "category": f.category,
                "finding": f.finding,
                "severity": f.severity,
                "score_contribution": f.score_contribution
            } for f in rec.findings
        ],
        "threat_intel": [
            {
                "provider": ti.provider,
                "status": ti.status,
                "detection_count": ti.detection_count,
                "total_count": ti.total_count,
                "raw_summary": ti.raw_summary or ""
            } for ti in rec.threat_intel
        ]
    }

    pdf_bytes = PDFReportGenerator.generate_pdf(analysis_data)
    filename = f"ThreatLens_Report_{analysis_id[:8]}.pdf"

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )
