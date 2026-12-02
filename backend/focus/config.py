"""Environment configuration and startup checks for the API trust boundary.

Development bearer authentication is deliberately explicit. Production requires
OIDC and PostgreSQL, so a missing deployment setting cannot silently enable a
shared development account or weaken concurrent-session protection.
"""

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    database_url: str = "sqlite:///./focus.db"
    environment: str = "development"
    dev_token: str = ""
    oidc_issuer: str = ""
    oidc_audience: str = ""
    oidc_jwks_url: str = ""

    @classmethod
    def from_env(cls) -> "Settings":
        """Read only named settings; never log credentials or the database URL."""
        return cls(**{key: os.environ.get(f"FOCUS_{key.upper()}", default)
                      for key, default in {
                          "database_url": "sqlite:///./focus.db",
                          "environment": "development", "dev_token": "",
                          "oidc_issuer": "", "oidc_audience": "", "oidc_jwks_url": ""
                      }.items()})

    def validate(self) -> None:
        """Fail deployment early instead of accepting an unverified identity."""
        if self.environment not in {"development", "production", "test"}:
            raise ValueError("FOCUS_ENVIRONMENT must be development, test or production")
        if self.dev_token and len(self.dev_token) < 32:
            raise ValueError("FOCUS_DEV_TOKEN needs at least 32 characters")
        if self.environment == "production":
            if self.dev_token:
                raise ValueError("Development tokens are forbidden in production")
            if not self.database_url.startswith("postgresql"):
                raise ValueError("Production requires PostgreSQL")
            if not (self.oidc_issuer.startswith("https://") and
                    self.oidc_jwks_url.startswith("https://") and self.oidc_audience):
                raise ValueError("Production requires HTTPS OIDC issuer/JWKS and audience")
