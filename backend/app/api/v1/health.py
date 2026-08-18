from fastapi import APIRouter
from backend.app.config import settings

router = APIRouter()

@router.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": settings.PROJECT_NAME,
        "version": settings.VERSION,
        "providers_status": {
            "virustotal": bool(settings.VIRUSTOTAL_API_KEY),
            "abuseipdb": bool(settings.ABUSEIPDB_API_KEY),
            "google_safe_browsing": bool(settings.GOOGLE_SAFE_BROWSING_API_KEY),
            "alienvault_otx": bool(settings.OTX_API_KEY),
            "urlhaus": True  # Always enabled via free public API
        }
    }
