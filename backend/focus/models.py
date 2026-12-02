"""Relational state for accounts, pairing, policies, delivery and retry safety.

Desired policy and observed delivery are separate rows: an ACK is never used as
proof that the OS is still blocking. Device versions live for the lifetime of a
device and therefore do not reset when a new session begins. All timestamps use
UTC. SQLAlchemy's timezone handling differs on SQLite; service code normalizes
loaded timestamps before comparison.
"""

from datetime import datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import (JSON, BigInteger, DateTime, ForeignKey, Index, Integer,
                        String, Text, UniqueConstraint, text)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def identifier() -> str:
    """Return a random opaque identifier; IDs carry no authorization authority."""
    return str(uuid4())


class Base(DeclarativeBase):
    """Shared metadata consumed by Alembic and the test database factory."""


class Account(Base):
    __tablename__ = "accounts"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=identifier)
    auth_subject: Mapped[str] = mapped_column(String(512), unique=True)


class Device(Base):
    __tablename__ = "devices"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=identifier)
    account_id: Mapped[str] = mapped_column(ForeignKey("accounts.id"), index=True)
    name: Mapped[str] = mapped_column(String(80))
    platform: Mapped[str] = mapped_column(String(16))
    credential_hash: Mapped[str] = mapped_column(String(64), unique=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    policy_version: Mapped[int] = mapped_column(BigInteger, default=0)
    health: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class PairingToken(Base):
    __tablename__ = "pairing_tokens"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    account_id: Mapped[str] = mapped_column(ForeignKey("accounts.id"))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class FocusSession(Base):
    __tablename__ = "sessions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=identifier)
    account_id: Mapped[str] = mapped_column(ForeignKey("accounts.id"), index=True)
    starts_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    state: Mapped[str] = mapped_column(String(16))
    __table_args__ = (Index("one_active_session_per_account", "account_id", unique=True,
                           postgresql_where=text("state = 'ACTIVE'"),
                           sqlite_where=text("state = 'ACTIVE'")),)


class SessionDevice(Base):
    __tablename__ = "session_devices"
    session_id: Mapped[str] = mapped_column(ForeignKey("sessions.id"), primary_key=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id"), primary_key=True)


class Rule(Base):
    __tablename__ = "rules"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=identifier)
    session_id: Mapped[str] = mapped_column(ForeignKey("sessions.id"), index=True)
    type: Mapped[str] = mapped_column(String(24))
    value: Mapped[str] = mapped_column(String(253))
    matching_mode: Mapped[str] = mapped_column(String(32))


class DevicePolicy(Base):
    __tablename__ = "device_policies"
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id"), primary_key=True)
    policy_version: Mapped[int] = mapped_column(BigInteger)
    session_id: Mapped[str | None] = mapped_column(ForeignKey("sessions.id"))
    state: Mapped[str] = mapped_column(String(16))
    rules: Mapped[list[dict]] = mapped_column(JSON, default=list)
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Delivery(Base):
    __tablename__ = "deliveries"
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id"), primary_key=True)
    policy_version: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    session_id: Mapped[str | None] = mapped_column(ForeignKey("sessions.id"))
    applied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(16), default="pending")
    error: Mapped[str | None] = mapped_column(Text)


class IdempotencyKey(Base):
    __tablename__ = "idempotency_keys"
    account_id: Mapped[str] = mapped_column(ForeignKey("accounts.id"), primary_key=True)
    operation: Mapped[str] = mapped_column(String(32), primary_key=True)
    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    request_hash: Mapped[str] = mapped_column(String(64))
    response: Mapped[dict] = mapped_column(JSON)


class RateBucket(Base):
    """Durable counters shared by workers; the key hashes account/IP identifiers."""
    __tablename__ = "rate_buckets"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    window: Mapped[int] = mapped_column(Integer, primary_key=True)
    count: Mapped[int] = mapped_column(Integer, default=0)
