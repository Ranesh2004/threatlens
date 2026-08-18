import hashlib
import math
import mimetypes
import re
from typing import Dict, Any, List
from backend.app.models.schemas import Finding, ScoreContributor

class FileAnalyzer:
    DANGEROUS_EXTENSIONS = [".exe", ".bat", ".vbs", ".js", ".scr", ".iso", ".docm", ".xlsm", ".jar", ".ps1", ".hta", ".cmd", ".dll", ".sys"]

    @classmethod
    def calculate_entropy(cls, data: bytes) -> float:
        """Calculate Shannon Entropy of byte data (0.0 to 8.0 bits/byte)."""
        if not data:
            return 0.0
        byte_counts = [0] * 256
        for byte in data:
            byte_counts[byte] += 1
        entropy = 0.0
        length = len(data)
        for count in byte_counts:
            if count == 0:
                continue
            p = count / length
            entropy -= p * math.log2(p)
        return round(entropy, 3)

    @classmethod
    async def analyze_bytes(cls, content: bytes, filename: str) -> Dict[str, Any]:
        md5_hash = hashlib.md5(content).hexdigest()
        sha1_hash = hashlib.sha1(content).hexdigest()
        sha256_hash = hashlib.sha256(content).hexdigest()
        size_bytes = len(content)

        # MIME type estimation
        mime_type, _ = mimetypes.guess_type(filename)
        if not mime_type:
            mime_type = "application/octet-stream"

        entropy = cls.calculate_entropy(content)

        # Magic Bytes (File Signature)
        header_hex = content[:16].hex().upper()

        # Extract embedded URLs
        try:
            ascii_strings = content.decode('ascii', errors='ignore')
            urls = list(set(re.findall(r'https?://[^\s<>"]+|www\.[^\s<>"]+', ascii_strings)))
        except Exception:
            urls = []

        findings: List[Finding] = []
        score_contributors: List[ScoreContributor] = []
        reasons: List[str] = []

        technical_details: Dict[str, Any] = {
            "filename": filename,
            "file_size": size_bytes,
            "file_size_formatted": f"{size_bytes / 1024:.1f} KB" if size_bytes > 1024 else f"{size_bytes} Bytes",
            "mime_type": mime_type,
            "md5": md5_hash,
            "sha1": sha1_hash,
            "sha256": sha256_hash,
            "entropy": entropy,
            "magic_bytes": header_hex,
            "extracted_urls_count": len(urls),
            "extracted_urls_sample": urls[:10]
        }

        # 1. Entropy Audit
        if entropy > 7.2:
            findings.append(Finding(
                category="Static File Analysis",
                finding=f"High Shannon Entropy detected ({entropy} / 8.0) - High probability of packing, encryption, or code obfuscation",
                severity="warning",
                score_contribution=20
            ))
            score_contributors.append(ScoreContributor(
                factor=f"High Entropy ({entropy} bits/byte)",
                score=20,
                category="Static File Analysis"
            ))
            reasons.append(f"High file entropy ({entropy} bits/byte) suggests packed or obfuscated payload")
        else:
            findings.append(Finding(
                category="Static File Analysis",
                finding=f"Normal file entropy level ({entropy} / 8.0)",
                severity="passed",
                score_contribution=0
            ))

        # 2. File Extension Audit
        lower_fn = filename.lower()
        if any(lower_fn.endswith(ext) for ext in cls.DANGEROUS_EXTENSIONS):
            findings.append(Finding(
                category="Static File Analysis",
                finding=f"Potentially executable or script file extension detected ({filename})",
                severity="warning",
                score_contribution=15
            ))
            score_contributors.append(ScoreContributor(
                factor="High-Risk File Extension",
                score=15,
                category="Static File Analysis"
            ))
            reasons.append(f"File extension is associated with executable or script formats")

        # 3. Embedded URLs Check
        if len(urls) > 5:
            findings.append(Finding(
                category="Static File Analysis",
                finding=f"Multiple embedded network URLs extracted ({len(urls)} URLs)",
                severity="warning",
                score_contribution=10
            ))
            score_contributors.append(ScoreContributor(
                factor=f"Embedded URLs ({len(urls)})",
                score=10,
                category="Static File Analysis"
            ))

        return {
            "findings": findings,
            "score_contributors": score_contributors,
            "reasons": reasons,
            "technical_details": technical_details,
            "sha256": sha256_hash
        }
