from pydantic import BaseModel, Field
from typing import List, Dict, Any, Optional
from datetime import datetime

class InputDetectionRequest(BaseModel):
    input_value: str

class InputDetectionResponse(BaseModel):
    input_value: str
    detected_type: str  # URL, IPv4, IPv6, Domain, Email, MD5, SHA-1, SHA-256, File, Unknown
    confidence: float
    formatted_type: str

class ScoreContributor(BaseModel):
    factor: str
    score: int
    category: str

class Finding(BaseModel):
    category: str
    finding: str
    severity: str  # "passed", "warning", "failed", "info"
    score_contribution: int

class ThreatIntelResult(BaseModel):
    provider: str
    status: str  # "Clean", "Suspicious", "Malicious", "Not Available"
    detection_count: int = 0
    total_count: int = 0
    raw_summary: str
    details: Dict[str, Any] = {}

class AnalysisRequest(BaseModel):
    input_value: str
    input_type: Optional[str] = None  # Auto-detect if None

class AnalysisResponse(BaseModel):
    id: str
    input_value: str
    input_type: str
    risk_score: int
    classification: str  # "LOW RISK", "SUSPICIOUS", "HIGH RISK"
    reasons: List[str]
    score_contributors: List[ScoreContributor]
    findings: List[Finding]
    threat_intel: List[ThreatIntelResult]
    technical_details: Dict[str, Any]
    created_at: datetime

class AnalysisSummary(BaseModel):
    id: str
    input_value: str
    input_type: str
    risk_score: int
    classification: str
    created_at: datetime

class DashboardStats(BaseModel):
    total_analyses: int
    high_risk_count: int
    suspicious_count: int
    low_risk_count: int
    recent_analyses: List[AnalysisSummary]

# Authentication Schemas
class UserRegister(BaseModel):
    username: str
    email: str
    password: str

class UserLogin(BaseModel):
    username: str
    password: str

class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: Dict[str, Any]

class UserResponse(BaseModel):
    id: int
    username: str
    email: str
    created_at: datetime

class SettingsUpdateRequest(BaseModel):
    virustotal_api_key: Optional[str] = None
    abuseipdb_api_key: Optional[str] = None
    google_safe_browsing_api_key: Optional[str] = None
    otx_api_key: Optional[str] = None
