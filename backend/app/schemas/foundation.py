import ipaddress
import re
from datetime import datetime, timezone
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_serializer, model_validator


class WriteModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class TimestampedResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    created_at: datetime
    @field_serializer("created_at")
    def utc_timestamp(self, value: datetime) -> str:
        return value.replace(tzinfo=timezone.utc).isoformat() if value.tzinfo is None else value.isoformat()


class PolicyCreate(WriteModel):
    name: str = Field(min_length=1, max_length=150)
    action: Literal["allow", "block"]
    ip_address: IPvAnyAddress
    protocol: Literal["any", "tcp", "udp", "icmp"] = "any"
    port: int | None = Field(default=None, ge=1, le=65535)
    enabled: bool = True
    @model_validator(mode="after")
    def validate_port(self):
        if self.port is not None and self.protocol not in {"tcp", "udp"}:
            raise ValueError("A port requires TCP or UDP protocol")
        return self


class PolicyUpdate(WriteModel):
    enabled: bool


class PolicyResponse(TimestampedResponse):
    name: str
    action: str
    ip_address: str
    protocol: str
    port: int | None
    enabled: bool


class ActionCreate(WriteModel):
    incident_id: int | None = Field(default=None, gt=0)
    policy_id: int | None = Field(default=None, gt=0)
    action: Literal["block_ip", "unblock_ip"]
    target_ip: IPvAnyAddress
    reason: str | None = Field(default=None, max_length=4000)


class ActionResponse(TimestampedResponse):
    incident_id: int | None
    policy_id: int | None
    action: str
    target_ip: str
    mode: Literal["dry_run"]
    status: Literal["simulated"]
    reason: str | None


class AuditResponse(TimestampedResponse):
    actor: str
    action: str
    resource_type: str
    resource_id: int | None
    details: dict


class IndicatorCreate(WriteModel):
    indicator_type: Literal["ip", "domain", "sha256"]
    value: str = Field(min_length=1, max_length=255)
    reputation: Literal["malicious", "suspicious", "benign", "unknown"] = "unknown"
    confidence: int = Field(default=0, ge=0, le=100)
    source: str = Field(default="manual", min_length=1, max_length=100)
    description: str | None = Field(default=None, max_length=4000)
    @model_validator(mode="after")
    def normalize_indicator(self):
        if self.indicator_type == "ip":
            self.value = str(ipaddress.ip_address(self.value))
        elif self.indicator_type == "sha256":
            if not re.fullmatch(r"[0-9a-fA-F]{64}", self.value):
                raise ValueError("SHA256 requires 64 hexadecimal characters")
            self.value = self.value.lower()
        else:
            try:
                self.value = self.value.rstrip(".").encode("idna").decode("ascii").lower()
            except UnicodeError as exc:
                raise ValueError("Invalid domain") from exc
            if "." not in self.value or len(self.value) > 253 or not all(re.fullmatch(r"(?!-)[a-z0-9-]{1,63}(?<!-)", label) for label in self.value.split(".")):
                raise ValueError("Invalid domain")
        return self


class IndicatorResponse(TimestampedResponse):
    indicator_type: str
    value: str
    reputation: str
    confidence: int
    source: str
    description: str | None
