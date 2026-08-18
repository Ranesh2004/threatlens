import httpx
from backend.app.intelligence.base import BaseIntelProvider
from backend.app.models.schemas import ThreatIntelResult
from backend.app.config import settings

class AbuseIPDBProvider(BaseIntelProvider):
    def __init__(self):
        super().__init__("AbuseIPDB", settings.ABUSEIPDB_API_KEY)

    async def analyze_indicator(self, indicator: str, indicator_type: str) -> ThreatIntelResult:
        if not self.is_available:
            return self.not_available_result()

        if indicator_type not in ["IPv4", "IPv6"]:
            return self.not_available_result("AbuseIPDB only supports IP address indicators")

        headers = {
            "Key": self.api_key,
            "Accept": "application/json"
        }
        params = {
            "ipAddress": indicator,
            "maxAgeInDays": "90"
        }

        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                res = await client.get("https://api.abuseipdb.com/api/v2/check", headers=headers, params=params)
                if res.status_code != 200:
                    return self.not_available_result(f"AbuseIPDB API returned status {res.status_code}")

                data = res.json().get("data", {})
                score = data.get("abuseConfidenceScore", 0)
                reports = data.get("totalReports", 0)

                if score >= 50:
                    status = "Malicious"
                elif score >= 15:
                    status = "Suspicious"
                else:
                    status = "Clean"

                summary = f"Abuse Confidence Score: {score}%. Total reports in past 90 days: {reports}."
                return ThreatIntelResult(
                    provider=self.name,
                    status=status,
                    detection_count=score,
                    total_count=100,
                    raw_summary=summary,
                    details=data
                )
        except Exception as e:
            return self.not_available_result(f"Connection error: {str(e)}")
