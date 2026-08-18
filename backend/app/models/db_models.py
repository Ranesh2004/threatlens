import uuid
from datetime import datetime
from sqlalchemy import Column, String, Integer, Float, DateTime, ForeignKey, Text, JSON
from sqlalchemy.orm import relationship
from backend.app.database.connection import Base

class UserDB(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    email = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    analyses = relationship("AnalysisDB", back_populates="user")

class AnalysisDB(Base):
    __tablename__ = "analyses"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    input_value = Column(String, nullable=False, index=True)
    input_type = Column(String, nullable=False, index=True)
    risk_score = Column(Integer, nullable=False)
    classification = Column(String, nullable=False)
    reasons = Column(JSON, default=list)
    score_contributors = Column(JSON, default=list)
    technical_details = Column(JSON, default=dict)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)

    user = relationship("UserDB", back_populates="analyses")
    findings = relationship("FindingDB", back_populates="analysis", cascade="all, delete-orphan")
    threat_intel = relationship("ThreatIntelDB", back_populates="analysis", cascade="all, delete-orphan")

class FindingDB(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    analysis_id = Column(String, ForeignKey("analyses.id"), nullable=False)
    category = Column(String, nullable=False)
    finding = Column(String, nullable=False)
    severity = Column(String, nullable=False)  # passed, warning, failed, info
    score_contribution = Column(Integer, default=0)

    analysis = relationship("AnalysisDB", back_populates="findings")

class ThreatIntelDB(Base):
    __tablename__ = "threat_intelligence"

    id = Column(Integer, primary_key=True, index=True)
    analysis_id = Column(String, ForeignKey("analyses.id"), nullable=False)
    provider = Column(String, nullable=False)
    status = Column(String, nullable=False)
    detection_count = Column(Integer, default=0)
    total_count = Column(Integer, default=0)
    raw_summary = Column(Text, nullable=True)
    checked_at = Column(DateTime, default=datetime.utcnow)

    analysis = relationship("AnalysisDB", back_populates="threat_intel")
