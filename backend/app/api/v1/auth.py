import hashlib
from datetime import datetime, timedelta
import jwt
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.app.database.connection import get_db
from backend.app.models.db_models import UserDB
from backend.app.models.schemas import UserRegister, UserLogin, Token, UserResponse, SettingsUpdateRequest
from backend.app.config import settings

router = APIRouter()

def hash_password(password: str) -> str:
    return hashlib.sha256((password + settings.SECRET_KEY).encode()).hexdigest()

def create_access_token(data: dict) -> str:
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)

@router.post("/auth/register", response_model=Token)
def register(user_in: UserRegister, db: Session = Depends(get_db)):
    existing = db.query(UserDB).filter((UserDB.username == user_in.username) | (UserDB.email == user_in.email)).first()
    if existing:
        raise HTTPException(status_code=400, detail="Username or Email already registered.")

    new_user = UserDB(
        username=user_in.username,
        email=user_in.email,
        hashed_password=hash_password(user_in.password)
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    token = create_access_token({"sub": new_user.username, "user_id": new_user.id})
    return Token(
        access_token=token,
        token_type="bearer",
        user={"id": new_user.id, "username": new_user.username, "email": new_user.email}
    )

@router.post("/auth/login", response_model=Token)
def login(user_in: UserLogin, db: Session = Depends(get_db)):
    hashed = hash_password(user_in.password)
    user = db.query(UserDB).filter(UserDB.username == user_in.username, UserDB.hashed_password == hashed).first()
    if not user:
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    token = create_access_token({"sub": user.username, "user_id": user.id})
    return Token(
        access_token=token,
        token_type="bearer",
        user={"id": user.id, "username": user.username, "email": user.email}
    )

@router.post("/settings/keys")
def update_settings(req: SettingsUpdateRequest):
    if req.virustotal_api_key is not None:
        settings.VIRUSTOTAL_API_KEY = req.virustotal_api_key
    if req.abuseipdb_api_key is not None:
        settings.ABUSEIPDB_API_KEY = req.abuseipdb_api_key
    if req.google_safe_browsing_api_key is not None:
        settings.GOOGLE_SAFE_BROWSING_API_KEY = req.google_safe_browsing_api_key
    if req.otx_api_key is not None:
        settings.OTX_API_KEY = req.otx_api_key

    return {"message": "API key settings updated successfully", "providers": {
        "virustotal": bool(settings.VIRUSTOTAL_API_KEY),
        "abuseipdb": bool(settings.ABUSEIPDB_API_KEY),
        "google_safe_browsing": bool(settings.GOOGLE_SAFE_BROWSING_API_KEY),
        "alienvault_otx": bool(settings.OTX_API_KEY)
    }}
