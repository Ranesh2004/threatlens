import httpx
import base64
from backend.app.intelligence.base import BaseIntelProvider
from backend.app.models.schemas import ThreatIntelResult
from backend.app.config import settings

class VirusTotalProvider(BaseIntelProvider):
    def __init__(self):
        super().__init__("VirusTotal", settings.VIRUSTOTAL_API_KEY)

    async def analyze_indicator(self, indicator: str, indicator_type: str) -> ThreatIntelResult:
        if not self.is_available:
            return self.not_available_result()

        headers = {"x-apikey": self.api_key}
        endpoint = ""

        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                if indicator_type in ["MD5", "SHA-1", "SHA-256"]:
                    endpoint = f"https://www.virustotal.com/api/v3/files/{indicator}"
                elif indicator_type in ["IPv4", "IPv6"]:
                    endpoint = f"https://www.virustotal.com/api/v3/ip_addresses/{indicator}"
                elif indicator_type == "Domain":
                    endpoint = f"https://www.virustotal.com/api/v3/domains/{indicator}"
                elif indicator_type == "URL":
                    # VT URL ID is base64 without padding
                    url_id = base64.urlsafe_b64encode(indicator.encode()).decode().strip("=")
                    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
                else:
                    return self.not_available_result(f"VirusTotal does not support indicator type '{indicator_type}'")

                res = await client.get(endpoint, headers=headers)
                if res.status_code == 404:
                    return ThreatIntelResult(
                        provider=self.name,
                        status="Clean",
                        detection_count=0,
                        total_count=0,
                        raw_summary="No threat intelligence record found in VirusTotal database.",
                        details={"found": False}
                    )
                if res.status_code != 200:
                    return self.not_available_result(f"VirusTotal API returned status {res.status_code}")

                data = res.json().get("data", {}).get("attributes", {})
                stats = data.get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                harmless = stats.get("harmless", 0)
                undetected = stats.get("undetected", 0)
                total = malicious + suspicious + harmless + undetected

                if malicious > 3:
                    status = "Malicious"
                elif malicious > 0 or suspicious > 1:
                    status = "Suspicious"
                else:
                    status = "Clean"

                summary = f"{malicious} / {total} vendors flagged this indicator as malicious."
                return ThreatIntelResult(
                    provider=self.name,
                    status=status,
                    detection_count=malicious,
                    total_count=total,
                    raw_summary=summary,
                    details=stats
                )
        except Exception as e:
            return self.not_available_result(f"Connection error: {str(e)}")
