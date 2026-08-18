from abc import ABC, abstractmethod
from typing import Dict, Any
from backend.app.models.schemas import ThreatIntelResult

class BaseIntelProvider(ABC):
    def __init__(self, name: str, api_key: str = ""):
        self.name = name
        self.api_key = api_key

    @property
    def is_available(self) -> bool:
        return bool(self.api_key and self.api_key.strip())

    def not_available_result(self, reason: str = "API key not configured") -> ThreatIntelResult:
        return ThreatIntelResult(
            provider=self.name,
            status="Not Available",
            detection_count=0,
            total_count=0,
            raw_summary=reason,
            details={"available": False, "reason": reason}
        )

    @abstractmethod
    async def analyze_indicator(self, indicator: str, indicator_type: str) -> ThreatIntelResult:
        pass
