"""Transactional policy coordinator, independent of HTTP and OS enforcement.

Every mutation locks the account before its devices (sorted by ID). PostgreSQL
therefore serializes session starts, cancellation, revocation and expiry across
API workers. SQLite is a single-worker development option, not a replacement
for these production locking guarantees. Callers own commit/rollback.
"""

import json
import math
from datetime import UTC, datetime, timedelta

from fastapi import HTTPException
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .auth import digest, new_token
from .contracts import EnrollInput, SessionInput
from .models import (Account, Delivery, Device, DevicePolicy, FocusSession,
                     IdempotencyKey, PairingToken, RateBucket, Rule, SessionDevice)


def now() -> datetime:
    """Use aware UTC at the service boundary; agents use local monotonic time."""
    return datetime.now(UTC)


def aware(value: datetime) -> datetime:
    """Recover UTC semantics when SQLite returns a naive stored timestamp."""
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def iso(value: datetime | None) -> str | None:
    """Emit one RFC3339 representation for Kotlin, Go and external clients."""
    return aware(value).isoformat().replace("+00:00", "Z") if value else None


def lock_account(db: Session, account_id: str) -> Account:
    """Take the common first lock for all account-owned state mutations."""
    return db.scalar(select(Account).where(Account.id == account_id).with_for_update())


def rate_limit(db: Session, identity: str, limit: int, seconds: int = 300) -> bool:
    """Atomically count attempts, including failures, across API workers.

    This transaction is committed before authentication/token redemption so an
    invalid request cannot roll back its rate-limit charge. Reverse proxies must
    not let callers forge the client address; X-Forwarded-For is not read here.
    """
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    from sqlalchemy.dialects.sqlite import insert as sqlite_insert
    window = int(now().timestamp()) // seconds
    insert = pg_insert if db.bind.dialect.name == "postgresql" else sqlite_insert
    statement = insert(RateBucket).values(key=digest(identity), window=window, count=1)
    statement = statement.on_conflict_do_update(
        index_elements=[RateBucket.key, RateBucket.window],
        set_={"count": RateBucket.count + 1}).returning(RateBucket.count)
    count = db.scalar(statement)
    db.commit()
    return count <= limit


def publish(db: Session, device: Device, session_id: str | None, state: str,
            rules: list[dict], expires_at: datetime | None) -> None:
    """Replace the entire desired snapshot and create a pending delivery.

    Versions only increase, including cancellation/expiry. Windows never gets
    Android package rules. Updating desired state never marks it as applied.
    """
    device.policy_version += 1
    policy = db.get(DevicePolicy, device.id)
    if not policy:
        policy = DevicePolicy(device_id=device.id)
        db.add(policy)
    policy.policy_version = device.policy_version
    policy.session_id = session_id
    policy.state = state
    policy.rules = [r for r in rules if r["type"] == "domain" or device.platform == "android"]
    policy.issued_at = now()
    policy.expires_at = expires_at
    db.add(Delivery(device_id=device.id, policy_version=device.policy_version,
                    session_id=session_id, status="pending"))
    db.flush()


def finish(db: Session, session: FocusSession, state: str) -> None:
    """Clear every still-owned policy without overwriting unrelated revisions."""
    session.state = state
    device_ids = select(SessionDevice.device_id).where(SessionDevice.session_id == session.id)
    devices = db.scalars(select(Device).where(Device.id.in_(device_ids)).order_by(Device.id).with_for_update()).all()
    for device in devices:
        policy = db.get(DevicePolicy, device.id)
        if policy and policy.session_id == session.id:
            publish(db, device, session.id, "ENDED", [], None)
    db.flush()


def expire(db: Session, account_id: str) -> None:
    """Reconcile expired rows; devices do not depend on this worker to unblock."""
    active = db.scalar(select(FocusSession).where(FocusSession.account_id == account_id,
                                                FocusSession.state == "ACTIVE"))
    if active and aware(active.expires_at) <= now():
        finish(db, active, "EXPIRED")


def pairing(db: Session, account_id: str) -> dict:
    """Return a 5-minute, 256-bit one-use secret; store only its digest."""
    token = new_token("pair_")
    expiry = now() + timedelta(minutes=5)
    db.add(PairingToken(token_hash=digest(token), account_id=account_id, expires_at=expiry))
    return {"token": token, "expires_at": iso(expiry)}


def enroll(db: Session, body: EnrollInput) -> dict:
    """Atomically consume a pairing token and issue a device-only credential.

    UPDATE ... RETURNING prevents two clients redeeming the same token. If device
    creation fails, the whole transaction rolls back, including consumption.
    """
    account_id = db.scalar(update(PairingToken).where(
        PairingToken.token_hash == digest(body.token), PairingToken.consumed_at.is_(None),
        PairingToken.expires_at > now()).values(consumed_at=now()).returning(PairingToken.account_id))
    if not account_id:
        raise HTTPException(400, "Pairing token is invalid, expired or already used")
    credential = new_token("device_")
    device = Device(account_id=account_id, name=body.name.strip(), platform=body.platform,
                    credential_hash=digest(credential), policy_version=0, health={})
    db.add(device)
    db.flush()
    db.add(DevicePolicy(device_id=device.id, policy_version=0, session_id=None,
                        state="INACTIVE", rules=[], issued_at=now(), expires_at=None))
    return {"device_id": device.id, "device_token": credential, "platform": device.platform}


def session_view(db: Session, session: FocusSession) -> dict:
    """Show desired and delivered revisions alongside a session's rules."""
    devices = db.execute(select(Device).join(SessionDevice, SessionDevice.device_id == Device.id)
                         .where(SessionDevice.session_id == session.id)).all()
    deliveries = []
    for (device,) in devices:
        # Historical session views must not borrow a later session's revision.
        delivery = db.scalar(select(Delivery).where(Delivery.device_id == device.id,
                                                   Delivery.session_id == session.id)
                             .order_by(Delivery.policy_version.desc()).limit(1))
        deliveries.append({"device_id": device.id, "name": device.name,
                           "policy_version": delivery.policy_version if delivery else 0,
                           "status": delivery.status if delivery else "pending",
                           "error": delivery.error if delivery else None})
    rules = db.scalars(select(Rule).where(Rule.session_id == session.id)).all()
    return {"id": session.id, "state": session.state, "starts_at": iso(session.starts_at),
            "expires_at": iso(session.expires_at), "deliveries": deliveries,
            "rules": [{"type": r.type, "value": r.value, "matching_mode": r.matching_mode} for r in rules]}


def start(db: Session, account_id: str, body: SessionInput, key: str) -> dict:
    """Create session, target links, rules and versioned snapshots atomically.

    Replay is checked before the active-session guard: a network retry returns
    its original result, while reusing a key with changed inputs returns 409.
    """
    lock_account(db, account_id)
    request_hash = digest(json.dumps(body.model_dump(), sort_keys=True, separators=(",", ":")))
    prior = db.get(IdempotencyKey, (account_id, "start", key))
    if prior:
        if prior.request_hash != request_hash:
            raise HTTPException(409, "Idempotency key was used for another request")
        return prior.response
    expire(db, account_id)
    if db.scalar(select(FocusSession).where(FocusSession.account_id == account_id, FocusSession.state == "ACTIVE")):
        raise HTTPException(409, "A focus session is already active")
    devices = db.scalars(select(Device).where(Device.id.in_(body.device_ids), Device.account_id == account_id,
                                              Device.revoked_at.is_(None)).order_by(Device.id).with_for_update()).all()
    if len(devices) != len(body.device_ids):
        raise HTTPException(403, "Every target must be an owned, non-revoked device")
    rules = [r.model_dump() for r in body.rules]
    if any(d.platform == "windows" for d in devices) and not any(r["type"] == "domain" for r in rules):
        raise HTTPException(422, "Windows targets need at least one domain rule")
    timestamp = now()
    session = FocusSession(account_id=account_id, starts_at=timestamp,
                           expires_at=timestamp + timedelta(seconds=body.duration_seconds), state="ACTIVE")
    db.add(session)
    db.flush()
    for rule in rules:
        db.add(Rule(session_id=session.id, **rule))
    for device in devices:
        db.add(SessionDevice(session_id=session.id, device_id=device.id))
        publish(db, device, session.id, "ACTIVE", rules, session.expires_at)
    db.flush()
    response = session_view(db, session)
    db.add(IdempotencyKey(account_id=account_id, operation="start", key=key,
                          request_hash=request_hash, response=response))
    return response


def policy_view(db: Session, device: Device) -> dict:
    """Compute remaining TTL on fetch; never grant a fresh full session TTL."""
    lock_account(db, device.account_id)
    expire(db, device.account_id)
    db.refresh(device)
    if device.revoked_at:
        raise HTTPException(401, "Device was revoked")
    policy = db.get(DevicePolicy, device.id)
    timestamp = now()
    ttl = max(0, math.floor((aware(policy.expires_at) - timestamp).total_seconds())) if policy.expires_at else 0
    return {"schema_version": 1, "device_id": device.id, "policy_version": policy.policy_version,
            "session_id": policy.session_id, "state": policy.state,
            "issued_at": iso(policy.issued_at), "server_time": iso(timestamp),
            "expires_at": iso(policy.expires_at), "ttl_seconds": ttl, "rules": policy.rules}
