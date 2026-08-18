import httpx
from backend.app.intelligence.base import BaseIntelProvider
from backend.app.models.schemas import ThreatIntelResult
from backend.app.config import settings

class AlienVaultOTXProvider(BaseIntelProvider):
    def __init__(self):
        super().__init__("AlienVault OTX", settings.OTX_API_KEY)

    async def analyze_indicator(self, indicator: str, indicator_type: str) -> ThreatIntelResult:
        if not self.is_available:
            return self.not_available_result()

        headers = {"X-OTX-API-KEY": self.api_key}
        otx_type_map = {
            "IPv4": "IPv4",
            "IPv6": "IPv6",
            "Domain": "domain",
            "URL": "url",
            "MD5": "file",
            "SHA-1": "file",
            "SHA-256": "file"
        }

        otx_type = otx_type_map.get(indicator_type)
        if not otx_type:
            return self.not_available_result(f"AlienVault OTX does not support indicator type '{indicator_type}'")

        endpoint = f"https://otx.alienvault.com/api/v1/indicators/{otx_type}/{indicator}/general"

        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                res = await client.get(endpoint, headers=headers)
                if res.status_code == 404:
                    return ThreatIntelResult(
                        provider=self.name,
                        status="Clean",
                        detection_count=0,
                        total_count=0,
                        raw_summary="No threat pulses found in AlienVault OTX database.",
                        details={"pulse_count": 0}
                    )
                if res.status_code != 200:
                    return self.not_available_result(f"AlienVault OTX API returned status {res.status_code}")

                data = res.json()
                pulse_info = data.get("pulse_info", {})
                pulses = pulse_info.get("pulses", [])
                count = len(pulses)

                if count > 5:
                    status = "Malicious"
                elif count > 0:
                    status = "Suspicious"
                else:
                    status = "Clean"

                summary = f"Found in {count} threat intelligence pulses on AlienVault OTX."
                return ThreatIntelResult(
                    provider=self.name,
                    status=status,
                    detection_count=count,
                    total_count=count,
                    raw_summary=summary,
                    details={"pulse_count": count, "references": [p.get("name") for p in pulses[:5]]}
                )
        except Exception as e:
            return self.not_available_result(f"Connection error: {str(e)}")
