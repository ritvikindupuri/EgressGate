"""Configuration models and YAML policy loader for EgressGate."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, field_validator


class ProxySettings(BaseModel):
    listen_host: str = "127.0.0.1"
    listen_port: int = 8080
    control_host: str = "127.0.0.1"
    control_port: int = 8440
    max_request_bytes: int = 2_097_152
    connect_timeout_sec: float = 10.0
    request_timeout_sec: float = 30.0
    block_ip_literals: bool = True
    block_private_networks: bool = True
    block_non_standard_ports: bool = True
    allowed_ports: list[int] = Field(default_factory=lambda: [80, 443])
    mitm_enabled: bool = True
    fail_closed_on_dlp: bool = True
    ca_dir: str = ".egressgate/ca"
    audit_log_path: str = ".egressgate/audit.jsonl"


class DlpPattern(BaseModel):
    name: str
    regex: str

    def compiled(self) -> re.Pattern[str]:
        return re.compile(self.regex)


class DlpSettings(BaseModel):
    enabled: bool = True
    redact_audit_logs: bool = True
    block_vault_secret_values: bool = True
    canary_tokens: list[str] = Field(default_factory=list)
    patterns: list[DlpPattern] = Field(default_factory=list)


class CredentialSpec(BaseModel):
    env_var: str | None = None
    static_secret: str | None = None
    placeholder_prefix: str = "eg_ph_"
    inject_header: str = "Authorization"
    inject_format: str = "Bearer {secret}"
    allowed_hosts: list[str] = Field(default_factory=list)


class EgressRule(BaseModel):
    name: str
    hosts: list[str]
    methods: list[str] = Field(default_factory=lambda: ["GET", "HEAD"])
    path_regex: str = "^/.*$"
    inject_credential: str | None = None
    require_mitm: bool = False
    allow_redirects: bool = False

    @field_validator("methods")
    @classmethod
    def _upper_methods(cls, values: list[str]) -> list[str]:
        return [v.upper() for v in values]

    @field_validator("hosts")
    @classmethod
    def _lower_hosts(cls, values: list[str]) -> list[str]:
        return [v.lower().strip() for v in values]


class RolePolicy(BaseModel):
    description: str = ""
    max_requests_per_session: int = 500
    max_bytes_out_per_session: int = 10_485_760
    rules: list[EgressRule] = Field(default_factory=list)


class EgressGateConfig(BaseModel):
    version: str = "1.0"
    proxy: ProxySettings = Field(default_factory=ProxySettings)
    dlp: DlpSettings = Field(default_factory=DlpSettings)
    credentials: dict[str, CredentialSpec] = Field(default_factory=dict)
    roles: dict[str, RolePolicy] = Field(default_factory=dict)
    default_role: str = "airgapped-local"
    require_session_auth: bool = True


DecisionType = Literal["ALLOW", "DENY", "DLP_BLOCK", "CANARY_TRIP", "RATE_LIMIT"]


def load_policy(path: str | Path) -> EgressGateConfig:
    """Load and validate a EgressGate YAML policy file."""
    policy_path = Path(path)
    raw = yaml.safe_load(policy_path.read_text(encoding="utf-8")) or {}
    return EgressGateConfig.model_validate(raw)
