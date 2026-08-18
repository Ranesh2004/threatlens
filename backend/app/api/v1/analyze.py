import uuid
import asyncio
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form
from sqlalchemy.orm import Session
from typing import Optional, List

from backend.app.database.connection import get_db
from backend.app.models.schemas import (
    InputDetectionRequest, InputDetectionResponse,
    AnalysisRequest, AnalysisResponse, ScoreContributor, Finding, ThreatIntelResult
)
from backend.app.models.db_models import AnalysisDB, FindingDB, ThreatIntelDB
from backend.app.analyzers.input_detector import InputDetector
from backend.app.analyzers.url_analyzer import URLAnalyzer
from backend.app.analyzers.ip_analyzer import IPAnalyzer
from backend.app.analyzers.domain_analyzer import DomainAnalyzer
from backend.app.analyzers.email_analyzer import EmailAnalyzer
from backend.app.analyzers.hash_analyzer import HashAnalyzer
from backend.app.analyzers.file_analyzer import FileAnalyzer
from backend.app.scoring.scoring_engine import ScoringEngine

from backend.app.intelligence.virustotal import VirusTotalProvider
from backend.app.intelligence.abuseipdb import AbuseIPDBProvider
from backend.app.intelligence.urlhaus import URLhausProvider
from backend.app.intelligence.safebrowsing import GoogleSafeBrowsingProvider
from backend.app.intelligence.otx import AlienVaultOTXProvider

router = APIRouter()

async def query_all_threat_intel(indicator: str, indicator_type: str) -> List[ThreatIntelResult]:
    providers = [
        VirusTotalProvider(),
        AbuseIPDBProvider(),
        URLhausProvider(),
        GoogleSafeBrowsingProvider(),
        AlienVaultOTXProvider()
    ]
    
    tasks = [p.analyze_indicator(indicator, indicator_type) for p in providers]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    
    valid_results: List[ThreatIntelResult] = []
    for p, r in zip(providers, results):
        if isinstance(r, ThreatIntelResult):
            valid_results.append(r)
        else:
            valid_results.append(p.not_available_result(f"Execution error: {str(r)}"))
            
    return valid_results

@router.post("/detect", response_model=InputDetectionResponse)
def detect_input_type(req: InputDetectionRequest):
    res = InputDetector.detect(req.input_value)
    return InputDetectionResponse(**res)

@router.post("/analyze", response_model=AnalysisResponse)
async def analyze_indicator(req: AnalysisRequest, db: Session = Depends(get_db)):
    input_val = req.input_value.strip()
    if not input_val:
        raise HTTPException(status_code=400, detail="Input value cannot be empty.")

    detected_info = InputDetector.detect(input_val)
    input_type = req.input_type if req.input_type else detected_info["detected_type"]

    findings: List[Finding] = []
    score_contributors: List[ScoreContributor] = []
    reasons: List[str] = []
    technical_details: dict = {}

    # Run Technical Analyzer based on Input Type
    if input_type == "URL":
        analysis_res = await URLAnalyzer.analyze(input_val)
    elif input_type in ["IPv4", "IPv6"]:
        analysis_res = await IPAnalyzer.analyze(input_val)
    elif input_type == "Domain":
        analysis_res = await DomainAnalyzer.analyze(input_val)
    elif input_type == "Email":
        analysis_res = await EmailAnalyzer.analyze_address(input_val)
    elif input_type in ["MD5", "SHA-1", "SHA-256"]:
        analysis_res = await HashAnalyzer.analyze(input_val, input_type)
    else:
        # Unknown / Default fallback
        analysis_res = {
            "findings": [Finding(category="General", finding="Unrecognized indicator format", severity="warning", score_contribution=10)],
            "score_contributors": [ScoreContributor(factor="Unrecognized Format", score=10, category="General")],
            "reasons": ["Indicator format could not be automatically categorized."],
            "technical_details": {"input": input_val}
        }

    findings = analysis_res.get("findings", [])
    score_contributors = analysis_res.get("score_contributors", [])
    reasons = analysis_res.get("reasons", [])
    technical_details = analysis_res.get("technical_details", {})

    # Query Threat Intelligence Providers concurrently
    threat_intel_results = await query_all_threat_intel(input_val, input_type)

    # Calculate final Risk Score & Classification
    risk_score, classification, final_contributors, final_reasons = ScoringEngine.calculate_score(
        findings, score_contributors, threat_intel_results, input_type
    )

    analysis_id = str(uuid.uuid4())
    now = datetime.utcnow()

    # Save to Database
    db_analysis = AnalysisDB(
        id=analysis_id,
        input_value=input_val,
        input_type=input_type,
        risk_score=risk_score,
        classification=classification,
        reasons=final_reasons,
        score_contributors=[c.model_dump() for c in final_contributors],
        technical_details=technical_details,
        created_at=now
    )
    db.add(db_analysis)

    for f in findings:
        db.add(FindingDB(
            analysis_id=analysis_id,
            category=f.category,
            finding=f.finding,
            severity=f.severity,
            score_contribution=f.score_contribution
        ))

    for ti in threat_intel_results:
        db.add(ThreatIntelDB(
            analysis_id=analysis_id,
            provider=ti.provider,
            status=ti.status,
            detection_count=ti.detection_count,
            total_count=ti.total_count,
            raw_summary=ti.raw_summary,
            checked_at=now
        ))

    db.commit()

    return AnalysisResponse(
        id=analysis_id,
        input_value=input_val,
        input_type=input_type,
        risk_score=risk_score,
        classification=classification,
        reasons=final_reasons,
        score_contributors=final_contributors,
        findings=findings,
        threat_intel=threat_intel_results,
        technical_details=technical_details,
        created_at=now
    )

@router.post("/analyze/file", response_model=AnalysisResponse)
async def analyze_file(file: UploadFile = File(...), db: Session = Depends(get_db)):
    content = await file.read()
    filename = file.filename or "uploaded_file"

    if filename.lower().endswith(".eml"):
        # Safe Email File Parsing
        eml_res = await EmailAnalyzer.analyze_eml_bytes(content, filename)
        findings = eml_res.get("findings", [])
        score_contributors = eml_res.get("score_contributors", [])
        reasons = eml_res.get("reasons", [])
        technical_details = eml_res.get("technical_details", {})
        input_type = "Email File (.eml)"
        input_val = filename
        threat_intel_results = []
    else:
        # Safe Static File Analysis
        file_res = await FileAnalyzer.analyze_bytes(content, filename)
        findings = file_res.get("findings", [])
        score_contributors = file_res.get("score_contributors", [])
        reasons = file_res.get("reasons", [])
        technical_details = file_res.get("technical_details", {})
        sha256 = file_res.get("sha256", "")
        input_type = "File"
        input_val = filename

        # Query Threat Intel for File Hash (SHA-256)
        threat_intel_results = await query_all_threat_intel(sha256, "SHA-256")

    risk_score, classification, final_contributors, final_reasons = ScoringEngine.calculate_score(
        findings, score_contributors, threat_intel_results, input_type
    )

    analysis_id = str(uuid.uuid4())
    now = datetime.utcnow()

    db_analysis = AnalysisDB(
        id=analysis_id,
        input_value=input_val,
        input_type=input_type,
        risk_score=risk_score,
        classification=classification,
        reasons=final_reasons,
        score_contributors=[c.model_dump() for c in final_contributors],
        technical_details=technical_details,
        created_at=now
    )
    db.add(db_analysis)

    for f in findings:
        db.add(FindingDB(
            analysis_id=analysis_id,
            category=f.category,
            finding=f.finding,
            severity=f.severity,
            score_contribution=f.score_contribution
        ))

    for ti in threat_intel_results:
        db.add(ThreatIntelDB(
            analysis_id=analysis_id,
            provider=ti.provider,
            status=ti.status,
            detection_count=ti.detection_count,
            total_count=ti.total_count,
            raw_summary=ti.raw_summary,
            checked_at=now
        ))

    db.commit()

    return AnalysisResponse(
        id=analysis_id,
        input_value=input_val,
        input_type=input_type,
        risk_score=risk_score,
        classification=classification,
        reasons=final_reasons,
        score_contributors=final_contributors,
        findings=findings,
        threat_intel=threat_intel_results,
        technical_details=technical_details,
        created_at=now
    )
