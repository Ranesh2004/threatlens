from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from sqlalchemy import desc
from typing import Optional, List

from backend.app.database.connection import get_db
from backend.app.models.db_models import AnalysisDB, FindingDB, ThreatIntelDB
from backend.app.models.schemas import (
    AnalysisResponse, AnalysisSummary, DashboardStats,
    Finding, ThreatIntelResult, ScoreContributor
)

router = APIRouter()

@router.get("/history", response_model=List[AnalysisSummary])
def get_history(
    q: Optional[str] = None,
    input_type: Optional[str] = None,
    risk: Optional[str] = None,
    limit: int = 50,
    db: Session = Depends(get_db)
):
    query = db.query(AnalysisDB)
    
    if q:
        query = query.filter(AnalysisDB.input_value.contains(q))
    if input_type and input_type != "ALL":
        query = query.filter(AnalysisDB.input_type == input_type)
    if risk and risk != "ALL":
        query = query.filter(AnalysisDB.classification == risk)

    results = query.order_by(desc(AnalysisDB.created_at)).limit(limit).all()

    return [
        AnalysisSummary(
            id=r.id,
            input_value=r.input_value,
            input_type=r.input_type,
            risk_score=r.risk_score,
            classification=r.classification,
            created_at=r.created_at
        ) for r in results
    ]

@router.get("/history/{analysis_id}", response_model=AnalysisResponse)
def get_analysis_by_id(analysis_id: str, db: Session = Depends(get_db)):
    rec = db.query(AnalysisDB).filter(AnalysisDB.id == analysis_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Analysis record not found")

    findings = [
        Finding(
            category=f.category,
            finding=f.finding,
            severity=f.severity,
            score_contribution=f.score_contribution
        ) for f in rec.findings
    ]

    threat_intel = [
        ThreatIntelResult(
            provider=ti.provider,
            status=ti.status,
            detection_count=ti.detection_count,
            total_count=ti.total_count,
            raw_summary=ti.raw_summary or "",
            details={}
        ) for ti in rec.threat_intel
    ]

    contributors = [ScoreContributor(**c) for c in (rec.score_contributors or [])]

    return AnalysisResponse(
        id=rec.id,
        input_value=rec.input_value,
        input_type=rec.input_type,
        risk_score=rec.risk_score,
        classification=rec.classification,
        reasons=rec.reasons or [],
        score_contributors=contributors,
        findings=findings,
        threat_intel=threat_intel,
        technical_details=rec.technical_details or {},
        created_at=rec.created_at
    )

@router.get("/stats", response_model=DashboardStats)
def get_dashboard_stats(db: Session = Depends(get_db)):
    total = db.query(AnalysisDB).count()
    high = db.query(AnalysisDB).filter(AnalysisDB.classification == "HIGH RISK").count()
    suspicious = db.query(AnalysisDB).filter(AnalysisDB.classification == "SUSPICIOUS").count()
    low = db.query(AnalysisDB).filter(AnalysisDB.classification == "LOW RISK").count()

    recent = db.query(AnalysisDB).order_by(desc(AnalysisDB.created_at)).limit(6).all()
    recent_summaries = [
        AnalysisSummary(
            id=r.id,
            input_value=r.input_value,
            input_type=r.input_type,
            risk_score=r.risk_score,
            classification=r.classification,
            created_at=r.created_at
        ) for r in recent
    ]

    return DashboardStats(
        total_analyses=total,
        high_risk_count=high,
        suspicious_count=suspicious,
        low_risk_count=low,
        recent_analyses=recent_summaries
    )
