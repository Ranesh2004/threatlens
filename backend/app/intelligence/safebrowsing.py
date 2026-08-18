import httpx
from backend.app.intelligence.base import BaseIntelProvider
from backend.app.models.schemas import ThreatIntelResult
from backend.app.config import settings

class GoogleSafeBrowsingProvider(BaseIntelProvider):
    def __init__(self):
        super().__init__("Google Safe Browsing", settings.GOOGLE_SAFE_BROWSING_API_KEY)

    async def analyze_indicator(self, indicator: str, indicator_type: str) -> ThreatIntelResult:
        if not self.is_available:
            return self.not_available_result()

        if indicator_type not in ["URL", "Domain"]:
            return self.not_available_result("Google Safe Browsing only supports URL and Domain indicators")

        url_to_check = indicator if indicator_type == "URL" else f"http://{indicator}"
        endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={self.api_key}"

        payload = {
            "client": {
                "clientId": "threatlens",
                "clientVersion": "1.0.0"
            },
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION"
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url_to_check}]
            }
        }

        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                res = await client.post(endpoint, json=payload)
                if res.status_code != 200:
                    return self.not_available_result(f"Google Safe Browsing API returned status {res.status_code}")

                data = res.json()
                matches = data.get("matches", [])

                if not matches:
                    return ThreatIntelResult(
                        provider=self.name,
                        status="Clean",
                        detection_count=0,
                        total_count=4,
                        raw_summary="No threat matches found in Google Safe Browsing index.",
                        details={"matches": []}
                    )

                threat_types = [m.get("threatType") for m in matches]
                summary = f"Flagged for {', '.join(threat_types)} by Google Safe Browsing."
                return ThreatIntelResult(
                    provider=self.name,
                    status="Malicious",
                    detection_count=len(matches),
                    total_count=4,
                    raw_summary=summary,
                    details=data
                )
        except Exception as e:
            return self.not_available_result(f"Connection error: {str(e)}")
