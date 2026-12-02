"""Verify actual RSA JWT validation without a live identity provider.

Only JWKS transport is replaced; signature, issuer, audience and expiry checks
remain real. These tests prevent configuration from becoming token decoding
without authentication.
"""
from datetime import timedelta
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from focus.auth import Authenticator
from focus.config import Settings
from focus.models import Base
from focus.service import now


def test_production_settings_reject_unsafe_defaults():
    with pytest.raises(ValueError):
        Settings(environment="production").validate()
    with pytest.raises(ValueError):
        Settings(environment="production", database_url="postgresql+psycopg://unused",
                 dev_token="x" * 32).validate()


def test_oidc_checks_signature_issuer_audience_and_expiry():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    auth = Authenticator(Settings(oidc_issuer="https://issuer.example/", oidc_audience="focus-api"))
    auth.keys = SimpleNamespace(get_signing_key_from_jwt=lambda _: SimpleNamespace(key=key.public_key()))
    claims = {"iss": "https://issuer.example/", "aud": "focus-api", "sub": "owner",
              "iat": now(), "exp": now() + timedelta(minutes=5)}
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        account = auth.account(db, jwt.encode(claims, key, algorithm="RS256"))
        assert account.auth_subject.endswith("|owner")
        for invalid in [{"aud": "different-api"}, {"iss": "https://attacker.example/"},
                        {"exp": now() - timedelta(seconds=1)}]:
            with pytest.raises(HTTPException) as error:
                auth.account(db, jwt.encode(claims | invalid, key, algorithm="RS256"))
            assert error.value.status_code == 401
        wrong_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with pytest.raises(HTTPException):
            auth.account(db, jwt.encode(claims, wrong_key, algorithm="RS256"))
