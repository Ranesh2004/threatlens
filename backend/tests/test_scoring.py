from backend.app.scoring.scoring_engine import ScoringEngine
from backend.app.models.schemas import Finding, ScoreContributor, ThreatIntelResult

def test_risk_scoring_high_risk():
    findings = [
        Finding(category="URL", finding="Suspicious URL structure", severity="failed", score_contribution=20)
    ]
    contributors = [
        ScoreContributor(factor="Raw IP Hostname", score=20, category="URL Structure")
    ]
    threat_intel = [
        ThreatIntelResult(
            provider="VirusTotal",
            status="Malicious",
            detection_count=12,
            total_count=90,
            raw_summary="Flagged by 12 engines"
        )
    ]
    
    score, classification, final_contrib, reasons = ScoringEngine.calculate_score(
        findings, contributors, threat_intel, "URL"
    )
    
    assert score >= 55
    assert classification in ["SUSPICIOUS", "HIGH RISK"]
    assert len(reasons) > 0

def test_risk_scoring_low_risk():
    findings = [
        Finding(category="Domain", finding="Valid HTTPS", severity="passed", score_contribution=0)
    ]
    contributors = [
        ScoreContributor(factor="Trusted TLS Certificate", score=-5, category="TLS Certificate")
    ]
    threat_intel = [
        ThreatIntelResult(
            provider="URLhaus",
            status="Clean",
            detection_count=0,
            total_count=1,
            raw_summary="Clean record"
        )
    ]
    
    score, classification, final_contrib, reasons = ScoringEngine.calculate_score(
        findings, contributors, threat_intel, "Domain"
    )
    
    assert score <= 30
    assert classification == "LOW RISK"
