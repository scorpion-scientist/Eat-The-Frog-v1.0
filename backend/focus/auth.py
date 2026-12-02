"""Separate account OIDC identities from random, device-scoped credentials.

Only a SHA-256 digest of high-entropy device/pairing tokens is persisted. Account
tokens are verified with the configured issuer's keys, explicit audience and
RS256 allowlist. A device credential can never call an account endpoint.
"""

import hashlib
import secrets

import jwt
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import Settings
from .models import Account, Device


def digest(token: str) -> str:
    """Hash random tokens for lookup; this is not a password hashing function."""
    return hashlib.sha256(token.encode()).hexdigest()


def new_token(prefix: str) -> str:
    """Generate 256 random bits; prefixes distinguish secrets at call sites."""
    return prefix + secrets.token_urlsafe(32)


class Authenticator:
    """Own the reusable JWKS cache without retaining incoming bearer tokens."""
    def __init__(self, settings: Settings):
        self.settings = settings
        self.keys = jwt.PyJWKClient(settings.oidc_jwks_url, cache_keys=True) if settings.oidc_jwks_url else None

    def account(self, db: Session, token: str) -> Account:
        """Resolve a verified subject and create its account on first sign-in."""
        cfg = self.settings
        if cfg.environment != "production" and cfg.dev_token and secrets.compare_digest(token, cfg.dev_token):
            subject = "development:local-owner"
        elif self.keys:
            try:
                claims = jwt.decode(token, self.keys.get_signing_key_from_jwt(token).key,
                                    algorithms=["RS256"], audience=cfg.oidc_audience,
                                    issuer=cfg.oidc_issuer,
                                    options={"require": ["exp", "iat", "sub", "iss", "aud"]})
                subject = f"{cfg.oidc_issuer}|{claims['sub']}"
                if len(subject) > 512:
                    raise ValueError("Subject too long")
            except (jwt.PyJWTError, ValueError) as exc:
                raise HTTPException(401, "Invalid account token") from exc
        else:
            raise HTTPException(401, "Account sign-in is not configured")
        account = db.scalar(select(Account).where(Account.auth_subject == subject))
        if not account:
            # The nested transaction contains only first-login uniqueness races.
            from sqlalchemy.exc import IntegrityError
            try:
                with db.begin_nested():
                    account = Account(auth_subject=subject)
                    db.add(account)
                    db.flush()
            except IntegrityError:
                account = db.scalar(select(Account).where(Account.auth_subject == subject))
        return account

    @staticmethod
    def device(db: Session, token: str) -> Device:
        """Reject revoked devices even when they still possess the old secret."""
        device = db.scalar(select(Device).where(Device.credential_hash == digest(token), Device.revoked_at.is_(None)))
        if not device:
            raise HTTPException(401, "Invalid or revoked device credential")
        return device
