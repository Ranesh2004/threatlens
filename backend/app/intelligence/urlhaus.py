import httpx
from backend.app.intelligence.base import BaseIntelProvider
from backend.app.models.schemas import ThreatIntelResult

class URLhausProvider(BaseIntelProvider):
    def __init__(self):
        # URLhaus has free public lookup endpoints
        super().__init__("URLhaus", "PUBLIC_FREE")

    async def analyze_indicator(self, indicator: str, indicator_type: str) -> ThreatIntelResult:
        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                if indicator_type == "URL":
                    res = await client.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": indicator})
                elif indicator_type == "Domain":
                    res = await client.post("https://urlhaus-api.abuse.ch/v1/host/", data={"host": indicator})
                elif indicator_type in ["IPv4", "IPv6"]:
                    res = await client.post("https://urlhaus-api.abuse.ch/v1/host/", data={"host": indicator})
                elif indicator_type in ["MD5", "SHA-256"]:
                    res = await client.post("https://urlhaus-api.abuse.ch/v1/payload/", data={"hash": indicator})
                else:
                    return self.not_available_result(f"URLhaus does not support indicator type '{indicator_type}'")

                if res.status_code != 200:
                    return self.not_available_result(f"URLhaus API returned HTTP {res.status_code}")

                data = res.json()
                query_status = data.get("query_status", "")

                if query_status in ["no_results", "ok_no_match"]:
                    return ThreatIntelResult(
                        provider=self.name,
                        status="Clean",
                        detection_count=0,
                        total_count=1,
                        raw_summary="No malware host or URL matches found in URLhaus database.",
                        details=data
                    )

                if query_status == "ok":
                    url_status = data.get("url_status", "")
                    threat = data.get("threat", "malware_download")
                    urls_count = len(data.get("urls", [])) if "urls" in data else 1
                    status = "Malicious" if url_status in ["online", "active"] else "Suspicious"

                    summary = f"Flagged in URLhaus malware database. Threat type: {threat}."
                    return ThreatIntelResult(
                        provider=self.name,
                        status=status,
                        detection_count=urls_count,
                        total_count=urls_count,
                        raw_summary=summary,
                        details=data
                    )

                return ThreatIntelResult(
                    provider=self.name,
                    status="Clean",
                    detection_count=0,
                    total_count=0,
                    raw_summary=f"URLhaus query status: {query_status}",
                    details=data
                )
        except Exception as e:
            return self.not_available_result(f"Connection error: {str(e)}")
