from typing import List, Dict, Any, Tuple
from backend.app.models.schemas import ScoreContributor, Finding, ThreatIntelResult

class ScoringEngine:
    @classmethod
    def calculate_score(
        cls,
        findings: List[Finding],
        score_contributors: List[ScoreContributor],
        threat_intel: List[ThreatIntelResult],
        input_type: str
    ) -> Tuple[int, str, List[ScoreContributor], List[str]]:
        total_score = 0
        final_contributors: List[ScoreContributor] = list(score_contributors)
        explanation_reasons: List[str] = []

        # 1. Process Threat Intelligence Provider Results
        intel_score = 0
        for ti in threat_intel:
            if ti.status == "Malicious":
                add_pts = 30
                if ti.detection_count > 5:
                    add_pts = 35
                intel_score += add_pts
                final_contributors.append(ScoreContributor(
                    factor=f"Flagged Malicious by {ti.provider} ({ti.detection_count} detections)",
                    score=add_pts,
                    category="Threat Intelligence"
                ))
                explanation_reasons.append(f"High risk detection from threat intelligence provider ({ti.provider}: {ti.raw_summary})")
            elif ti.status == "Suspicious":
                add_pts = 15
                intel_score += add_pts
                final_contributors.append(ScoreContributor(
                    factor=f"Flagged Suspicious by {ti.provider}",
                    score=add_pts,
                    category="Threat Intelligence"
                ))
                explanation_reasons.append(f"Suspicious reputation reported by {ti.provider}")
            elif ti.status == "Clean" and ti.total_count > 0:
                final_contributors.append(ScoreContributor(
                    factor=f"Clean record in {ti.provider}",
                    score=-5,
                    category="Threat Intelligence"
                ))

        # Cap Threat Intel max points at 45
        intel_score = min(intel_score, 45)
        total_score += intel_score

        # 2. Add Local Technical Finding Contributions
        for contributor in score_contributors:
            total_score += contributor.score

        # Ensure score boundaries [0, 100]
        final_score = max(0, min(100, total_score))

        # Determine Classification
        if final_score >= 61:
            classification = "HIGH RISK"
        elif final_score >= 31:
            classification = "SUSPICIOUS"
        else:
            classification = "LOW RISK"

        # If clean and score low, provide clean explanation reason if empty
        if not explanation_reasons:
            if classification == "LOW RISK":
                explanation_reasons.append("Passed technical security audits with no active threat flags detected.")
            elif classification == "SUSPICIOUS":
                explanation_reasons.append("Accumulated structural anomalies or missing security headers requiring review.")
            else:
                explanation_reasons.append("Multiple critical security warnings and risk factors identified.")

        return final_score, classification, final_contributors, explanation_reasons
