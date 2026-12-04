"""SQLAlchemy models. SQLite for local dev, PostgreSQL (JSONB) when DATABASE_URL points to it."""
import os, datetime as dt
from sqlalchemy import (create_engine, String, Integer, Boolean, DateTime, Text, ForeignKey,
                        JSON, UniqueConstraint, CheckConstraint, Index)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from sqlalchemy.dialects.postgresql import JSONB

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./selfheal.db")
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {})
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
J = JSON().with_variant(JSONB(), "postgresql")
now = lambda: dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)

class Base(DeclarativeBase): pass

class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (CheckConstraint("severity BETWEEN 1 AND 4"), Index("ix_inc_status", "status"))
    id: Mapped[str] = mapped_column(String(20), primary_key=True)
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    service: Mapped[str] = mapped_column(String(50))
    severity: Mapped[int] = mapped_column(Integer)
    severity_reason: Mapped[str] = mapped_column(Text)
    source: Mapped[str] = mapped_column(String(20), default="manual")
    status: Mapped[str] = mapped_column(String(30), default="received")
    category: Mapped[str] = mapped_column(String(30), default="Unknown")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=now)
    resolved_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)

class LogRecord(Base):
    __tablename__ = "log_records"
    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    ts: Mapped[str] = mapped_column(String(40), default="")
    level: Mapped[str] = mapped_column(String(10))
    service: Mapped[str] = mapped_column(String(50))
    message: Mapped[str] = mapped_column(Text)
    fields: Mapped[dict] = mapped_column(J, default=dict)
    pattern: Mapped[str | None] = mapped_column(String(30), nullable=True)

class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    kind: Mapped[str] = mapped_column(String(20))   # log_group | knowledge
    ref: Mapped[str] = mapped_column(String(80))
    summary: Mapped[str] = mapped_column(Text)
    data: Mapped[dict] = mapped_column(J, default=dict)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=now)

class Analysis(Base):
    __tablename__ = "analyses"
    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    kind: Mapped[str] = mapped_column(String(20))   # classification | rca
    data: Mapped[dict] = mapped_column(J)
    provider: Mapped[str] = mapped_column(String(30), default="deterministic")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=now)

class Remediation(Base):
    __tablename__ = "remediations"
    __table_args__ = (UniqueConstraint("idempotency_key"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    action: Mapped[str] = mapped_column(String(40))
    service: Mapped[str] = mapped_column(String(50))
    risk_class: Mapped[str] = mapped_column(String(12))
    risk: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(20), default="proposed")
    plan: Mapped[dict] = mapped_column(J)
    before: Mapped[dict | None] = mapped_column(J, nullable=True)
    after: Mapped[dict | None] = mapped_column(J, nullable=True)
    result: Mapped[dict | None] = mapped_column(J, nullable=True)
    idempotency_key: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=now)
    executed_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)

class Approval(Base):
    __tablename__ = "approvals"
    id: Mapped[int] = mapped_column(primary_key=True)
    remediation_id: Mapped[int] = mapped_column(ForeignKey("remediations.id"), index=True)
    incident_id: Mapped[str] = mapped_column(String(20), index=True)
    status: Mapped[str] = mapped_column(String(10), default="pending")
    requested_by: Mapped[str] = mapped_column(String(50))
    requested_at: Mapped[dt.datetime] = mapped_column(DateTime, default=now)
    decided_by: Mapped[str | None] = mapped_column(String(50), nullable=True)
    decided_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    note: Mapped[str] = mapped_column(Text, default="")

class Verification(Base):
    __tablename__ = "verifications"
    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    remediation_id: Mapped[int | None] = mapped_column(nullable=True)
    result: Mapped[str] = mapped_column(String(30))
    before: Mapped[dict] = mapped_column(J, default=dict)
    after: Mapped[dict] = mapped_column(J, default=dict)
    summary: Mapped[str] = mapped_column(Text)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=now)

class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[str | None] = mapped_column(String(20), index=True, nullable=True)
    ts: Mapped[dt.datetime] = mapped_column(DateTime, default=now, index=True)
    actor: Mapped[str] = mapped_column(String(50))
    event: Mapped[str] = mapped_column(String(80))
    detail: Mapped[dict] = mapped_column(J, default=dict)

class Runbook(Base):
    __tablename__ = "runbooks"
    __table_args__ = (UniqueConstraint("slug", "version"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    slug: Mapped[str] = mapped_column(String(60), index=True)
    title: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(20))
    body: Mapped[str] = mapped_column(Text)
    tags: Mapped[list] = mapped_column(J, default=list)
    version: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=now)

class ProviderConfig(Base):          # non-secret settings
    __tablename__ = "ai_provider_config"
    id: Mapped[int] = mapped_column(primary_key=True)
    primary: Mapped[str] = mapped_column(String(20), default="ollama")
    ollama_url: Mapped[str] = mapped_column(String(200), default="http://localhost:11434")
    ollama_model: Mapped[str] = mapped_column(String(80), default="llama3.1:8b")
    fallback: Mapped[str] = mapped_column(String(20), default="none")
    fallback_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    fb_base_url: Mapped[str] = mapped_column(String(200), default="")
    fb_model: Mapped[str] = mapped_column(String(80), default="")
    last_tested: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    status: Mapped[str] = mapped_column(String(200), default="Not tested")

class Credential(Base):              # secrets live in their own table, encrypted
    __tablename__ = "ai_credentials"
    id: Mapped[int] = mapped_column(primary_key=True)
    provider: Mapped[str] = mapped_column(String(20), unique=True)
    enc_key: Mapped[str] = mapped_column(Text)
    masked: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=now)

def get_db():
    db = SessionLocal()
    try: yield db
    finally: db.close()
