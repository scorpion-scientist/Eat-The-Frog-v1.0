"""Validated public request types shared with generated OpenAPI contracts.

The server canonicalizes domain rules once so Windows and Android can compare
ASCII labels consistently. No wildcard, URL, IP address, or substring blocking is
accepted. Payload limits also bound agent configuration and database growth.
"""

import ipaddress
import re
from typing import Literal

import idna
from pydantic import BaseModel, ConfigDict, Field, model_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RuleInput(StrictModel):
    type: Literal["domain", "android_package"]
    value: str = Field(min_length=1, max_length=253)
    matching_mode: Literal["exact", "domain_and_subdomains"] = "domain_and_subdomains"

    @model_validator(mode="after")
    def canonicalize(self):
        """Canonicalize IDNA without broadening the user's selected domain."""
        if self.type == "android_package":
            if self.matching_mode != "exact" or not re.fullmatch(
                    r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+", self.value):
                raise ValueError("Android packages require an exact Java package name")
            return self
        try:
            value = idna.encode(self.value.strip().rstrip("."), uts46=True).decode().lower()
            if "." not in value or any(not label for label in value.split(".")):
                raise ValueError("Use a full domain name")
            try:
                ipaddress.ip_address(value)
            except ValueError:
                pass
            else:
                raise ValueError("IP rules are not supported")
            self.value = value
        except idna.IDNAError as exc:
            raise ValueError("Invalid domain name") from exc
        return self


class EnrollInput(StrictModel):
    token: str = Field(min_length=20, max_length=128)
    name: str = Field(min_length=1, max_length=80, pattern=r".*\S.*")
    platform: Literal["android", "windows"]


class SessionInput(StrictModel):
    device_ids: list[str] = Field(min_length=1, max_length=32)
    duration_seconds: int = Field(ge=60, le=14400)
    rules: list[RuleInput] = Field(min_length=1, max_length=256)

    @model_validator(mode="after")
    def unique_targets(self):
        """Reject duplicates rather than silently changing a signed-off request."""
        if len(set(self.device_ids)) != len(self.device_ids):
            raise ValueError("Device IDs must be unique")
        return self


class AckInput(StrictModel):
    policy_version: int = Field(ge=0)
    status: Literal["applied", "partial", "failed"]
    error: str | None = Field(default=None, max_length=1000)


class HeartbeatInput(StrictModel):
    applied_version: int = Field(ge=0)
    app_status: Literal["active", "inactive", "denied", "unsupported", "unknown"]
    network_status: Literal["active", "inactive", "degraded", "denied", "unknown"]
    # Probe results describe the supported resolver path, never browsing history.
    dns_probe: Literal["passed", "failed", "unknown"] = "unknown"
