"""FastAPI composition root and authenticated REST endpoints.

The app factory accepts a database URL for isolated integration tests. Database
transactions end at the request boundary; errors always roll back. No endpoint
accepts browsing activity. Secrets are returned once and responses are no-store.
"""

import asyncio
from contextlib import asynccontextmanager, suppress

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session, sessionmaker

from . import service
from .auth import Authenticator
from .config import Settings
from .contracts import AckInput, EnrollInput, HeartbeatInput, SessionInput
from .models import Account, Base, Delivery, Device, FocusSession


def create_app(settings: Settings | None = None) -> FastAPI:
    """Configure persistence, identities and a best-effort expiry reconciler."""
    settings = settings or Settings.from_env()
    settings.validate()
    engine = create_engine(settings.database_url, pool_pre_ping=True,
                           connect_args={"check_same_thread": False, "timeout": 20} if settings.database_url.startswith("sqlite") else {})
    factory = sessionmaker(engine, expire_on_commit=False)
    auth = Authenticator(settings)
    if settings.environment != "production":
        Base.metadata.create_all(engine)  # Production uses checked-in Alembic migrations.

    def reconcile():
        """Lock each affected account independently so large sweeps stay bounded."""
        with factory() as db:
            ids = db.scalars(select(FocusSession.account_id).where(FocusSession.state == "ACTIVE")).all()
        for account_id in sorted(set(ids)):
            with factory.begin() as db:
                service.lock_account(db, account_id)
                service.expire(db, account_id)

    @asynccontextmanager
    async def lifespan(_app):
        async def worker():
            while True:
                # Failure is logged without tokens or payloads; lazy endpoint
                # reconciliation remains available if this background pass fails.
                try:
                    await asyncio.to_thread(reconcile)
                except Exception:
                    import logging
                    logging.getLogger("focus.expiry").error("Expiry reconciliation failed; retrying")
                await asyncio.sleep(15)
        task = asyncio.create_task(worker())
        yield
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
        engine.dispose()

    api = FastAPI(title="Eat the Frog API", version="0.1.0", lifespan=lifespan)
    api.state.session_factory = factory
    api.state.engine = engine
    bearer = HTTPBearer()

    @api.middleware("http")
    async def response_privacy(request: Request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    def database():
        """Commit only successful handlers; close connections even on errors."""
        with factory() as db:
            try:
                yield db
                db.commit()
            except Exception:
                db.rollback()
                raise

    def account(credentials: HTTPAuthorizationCredentials = Depends(bearer), db: Session = Depends(database)):
        return auth.account(db, credentials.credentials)

    def device(credentials: HTTPAuthorizationCredentials = Depends(bearer), db: Session = Depends(database)):
        return auth.device(db, credentials.credentials)

    @api.get("/healthz", tags=["operations"])
    def health(db: Session = Depends(database)):
        """Readiness checks the database without revealing configuration."""
        db.execute(text("SELECT 1"))
        return {"status": "ok"}

    @api.post("/v1/devices/pairing", status_code=201, tags=["accounts"])
    def create_pairing(owner: Account = Depends(account), db: Session = Depends(database)):
        if not service.rate_limit(db, "pair:" + owner.id, 20):
            raise HTTPException(429, "Pairing limit reached", headers={"Retry-After": "300"})
        return service.pairing(db, owner.id)

    @api.post("/v1/devices/enroll", status_code=201, tags=["enrollment"])
    def enroll(body: EnrollInput, request: Request, db: Session = Depends(database)):
        if not service.rate_limit(db, "enroll:" + request.client.host, 30):
            raise HTTPException(429, "Enrollment limit reached", headers={"Retry-After": "300"})
        return service.enroll(db, body)

    @api.get("/v1/devices", tags=["accounts"])
    def devices(owner: Account = Depends(account), db: Session = Depends(database)):
        service.lock_account(db, owner.id)
        service.expire(db, owner.id)
        rows = db.scalars(select(Device).where(Device.account_id == owner.id, Device.revoked_at.is_(None)).order_by(Device.name)).all()
        return [{"id": d.id, "name": d.name, "platform": d.platform,
                 "desired_version": d.policy_version, "last_seen": service.iso(d.last_seen),
                 "fresh": bool(d.last_seen and (service.now() - service.aware(d.last_seen)).total_seconds() < 90),
                 "health": d.health} for d in rows]

    @api.delete("/v1/devices/{device_id}", status_code=204, tags=["accounts"])
    def revoke(device_id: str, owner: Account = Depends(account), db: Session = Depends(database)):
        service.lock_account(db, owner.id)
        target = db.scalar(select(Device).where(Device.id == device_id, Device.account_id == owner.id).with_for_update())
        if not target:
            raise HTTPException(404, "Device not found")
        if not target.revoked_at:
            target.revoked_at = service.now()
            service.publish(db, target, None, "ENDED", [], None)
        return Response(status_code=204)

    @api.post("/v1/sessions", status_code=201, tags=["accounts"])
    def start_session(body: SessionInput, owner: Account = Depends(account), db: Session = Depends(database),
                      idempotency_key: str = Header(min_length=8, max_length=128)):
        return service.start(db, owner.id, body, idempotency_key)

    @api.get("/v1/sessions/current", tags=["accounts"])
    def current(owner: Account = Depends(account), db: Session = Depends(database)):
        service.lock_account(db, owner.id)
        service.expire(db, owner.id)
        row = db.scalar(select(FocusSession).where(FocusSession.account_id == owner.id, FocusSession.state == "ACTIVE"))
        return service.session_view(db, row) if row else None

    @api.post("/v1/sessions/{session_id}/end", tags=["accounts"])
    def end(session_id: str, owner: Account = Depends(account), db: Session = Depends(database)):
        service.lock_account(db, owner.id)
        row = db.scalar(select(FocusSession).where(FocusSession.id == session_id, FocusSession.account_id == owner.id))
        if not row:
            raise HTTPException(404, "Session not found")
        if row.state == "ACTIVE":
            service.finish(db, row, "ENDED")
        return service.session_view(db, row)

    @api.get("/v1/devices/me/policy", tags=["agents"])
    def policy(agent: Device = Depends(device), db: Session = Depends(database)):
        return service.policy_view(db, agent)

    @api.post("/v1/devices/me/ack", tags=["agents"])
    def ack(body: AckInput, agent: Device = Depends(device), db: Session = Depends(database)):
        service.lock_account(db, agent.account_id)
        db.refresh(agent)
        if agent.revoked_at:
            raise HTTPException(401, "Device was revoked")
        if body.policy_version != agent.policy_version:
            raise HTTPException(409, "ACK must match the current desired version")
        delivery = db.get(Delivery, (agent.id, body.policy_version))
        if delivery is None:
            if body.policy_version == 0:
                return {"accepted": True}
            raise HTTPException(409, "Unknown delivery")
        delivery.status, delivery.error = body.status, body.error
        delivery.applied_at = service.now()
        return {"accepted": True}

    @api.post("/v1/devices/me/heartbeat", tags=["agents"])
    def heartbeat(body: HeartbeatInput, agent: Device = Depends(device), db: Session = Depends(database)):
        service.lock_account(db, agent.account_id)
        db.refresh(agent)
        if agent.revoked_at:
            raise HTTPException(401, "Device was revoked")
        if body.applied_version > agent.policy_version:
            raise HTTPException(409, "Unknown applied version")
        agent.last_seen, agent.health = service.now(), body.model_dump()
        return {"accepted": True, "server_time": service.iso(service.now())}

    return api
