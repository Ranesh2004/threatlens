from typing import Dict, Any, List
from backend.app.models.schemas import Finding, ScoreContributor

class HashAnalyzer:
    @classmethod
    async def analyze(cls, hash_val: str, hash_type: str) -> Dict[str, Any]:
        hash_clean = hash_val.strip().lower()

        findings: List[Finding] = []
        score_contributors: List[ScoreContributor] = []
        reasons: List[str] = []
        technical_details: Dict[str, Any] = {
            "hash": hash_clean,
            "hash_type": hash_type,
            "length": len(hash_clean)
        }

        # Algorithm Strength Audit
        if hash_type == "MD5":
            findings.append(Finding(
                category="Hash Signature",
                finding="MD5 hash algorithm (Cryptographically weak/deprecated, collision vulnerable)",
                severity="info",
                score_contribution=0
            ))
        elif hash_type == "SHA-1":
            findings.append(Finding(
                category="Hash Signature",
                finding="SHA-1 hash algorithm (Legacy 160-bit digest)",
                severity="info",
                score_contribution=0
            ))
        elif hash_type == "SHA-256":
            findings.append(Finding(
                category="Hash Signature",
                finding="SHA-256 hash digest (Standard 256-bit cryptographic digest)",
                severity="passed",
                score_contribution=0
            ))

        return {
            "findings": findings,
            "score_contributors": score_contributors,
            "reasons": reasons,
            "technical_details": technical_details
        }
