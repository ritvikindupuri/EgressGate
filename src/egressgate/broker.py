"""Credential vault, ephemeral session broker, and role-based policy evaluator."""

from __future__ import annotations

import os
import re
import secrets
import threading
import time
from dataclasses import dataclass, field

from egressgate.config import CredentialSpec, EgressRule, EgressGateConfig, RolePolicy


@dataclass(slots=True)
class SandboxSession:
    session_id: str
    role: str
    proxy_token: str
    created_at: float
    expires_at: float
    placeholders: dict[str, str] = field(default_factory=dict)  # cred_id -> placeholder_token
    revoked: bool = False
    revoke_reason: str | None = None
    requests_used: int = 0
    bytes_out_used: int = 0

    def is_active(self) -> tuple[bool, str | None]:
        if self.revoked:
            return False, self.revoke_reason or "session revoked"
        if time.time() > self.expires_at:
            return False, "session expired"
        return True, None

    def to_public_dict(self) -> dict[str, object]:
        active, reason = self.is_active()
        return {
            "session_id": self.session_id,
            "role": self.role,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "active": active,
            "revoked": self.revoked,
            "revoke_reason": reason,
            "requests_used": self.requests_used,
            "bytes_out_used": self.bytes_out_used,
            "placeholder_credentials": list(self.placeholders.keys()),
        }


class CredentialVault:
    """Host-only credential store. Secrets are resolved on the host and never sent to sandboxes."""

    def __init__(self, specs: dict[str, CredentialSpec]) -> None:
        self._specs = specs

    def resolve_secret(self, cred_id: str) -> tuple[CredentialSpec, str] | None:
        spec = self._specs.get(cred_id)
        if spec is None:
            return None
        if spec.static_secret:
            return spec, spec.static_secret
        if spec.env_var:
            val = os.environ.get(spec.env_var)
            if val:
                return spec, val
        return None

    def all_loaded_secrets(self) -> dict[str, str]:
        loaded: dict[str, str] = {}
        for cred_id in self._specs:
            resolved = self.resolve_secret(cred_id)
            if resolved is not None:
                loaded[cred_id] = resolved[1]
        return loaded


class SessionBroker:
    """Issues and tracks short-lived sandbox sessions and placeholder credentials."""

    def __init__(self, config: EgressGateConfig) -> None:
        self._config = config
        self._lock = threading.Lock()
        self._sessions_by_id: dict[str, SandboxSession] = {}
        self._sessions_by_token: dict[str, SandboxSession] = {}

    def create_session(self, role: str, ttl_seconds: int = 3600) -> SandboxSession:
        if role not in self._config.roles:
            raise ValueError(f"Unknown role: {role!r}. Available: {list(self._config.roles)}")
        now = time.time()
        session_id = f"sbx_{secrets.token_hex(6)}"
        proxy_token = f"eg_sess_{secrets.token_urlsafe(24)}"
        placeholders: dict[str, str] = {}
        for cred_id, spec in self._config.credentials.items():
            placeholders[cred_id] = f"{spec.placeholder_prefix}{secrets.token_urlsafe(18)}"

        session = SandboxSession(
            session_id=session_id,
            role=role,
            proxy_token=proxy_token,
            created_at=now,
            expires_at=now + ttl_seconds,
            placeholders=placeholders,
        )
        with self._lock:
            self._sessions_by_id[session_id] = session
            self._sessions_by_token[proxy_token] = session
        return session

    def authenticate_proxy_token(self, token: str | None) -> SandboxSession | None:
        if not token:
            return None
        with self._lock:
            return self._sessions_by_token.get(token)

    def get_session(self, session_id: str) -> SandboxSession | None:
        with self._lock:
            return self._sessions_by_id.get(session_id)

    def revoke_session(self, session_id: str, reason: str = "revoked by operator") -> bool:
        with self._lock:
            session = self._sessions_by_id.get(session_id)
            if not session:
                return False
            session.revoked = True
            session.revoke_reason = reason
            return True

    def list_sessions(self) -> list[dict[str, object]]:
        with self._lock:
            return [s.to_public_dict() for s in self._sessions_by_id.values()]

    def record_usage(self, session: SandboxSession, bytes_out: int) -> tuple[bool, str | None]:
        policy = self._config.roles.get(session.role)
        with self._lock:
            if policy:
                if session.requests_used + 1 > policy.max_requests_per_session:
                    return False, f"session request quota exceeded ({policy.max_requests_per_session})"
                if session.bytes_out_used + bytes_out > policy.max_bytes_out_per_session:
                    return (
                        False,
                        f"session egress byte quota exceeded ({policy.max_bytes_out_per_session} bytes)",
                    )
            session.requests_used += 1
            session.bytes_out_used += bytes_out
        return True, None


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    allowed: bool
    reason: str
    rule: EgressRule | None = None


def host_matches(pattern: str, host: str) -> bool:
    """Match exact host or wildcard subdomain (*.example.com)."""
    p = pattern.lower().strip()
    h = host.lower().strip()
    if p == h:
        return True
    if p.startswith("*."):
        suffix = p[1:]  # ".example.com"
        return h.endswith(suffix) and len(h) > len(suffix)
    return False


class PolicyEngine:
    """Evaluates default-deny role egress rules and credential host bindings."""

    def __init__(self, config: EgressGateConfig) -> None:
        self._config = config

    def evaluate_connect(self, role_name: str, host: str) -> PolicyDecision:
        """Check whether a role has at least one rule permitting traffic to `host`."""
        role: RolePolicy | None = self._config.roles.get(role_name)
        if role is None:
            return PolicyDecision(allowed=False, reason=f"unknown role {role_name!r}")
        for rule in role.rules:
            if any(host_matches(pattern, host) for pattern in rule.hosts):
                return PolicyDecision(allowed=True, reason=f"matched host rule {rule.name}", rule=rule)
        return PolicyDecision(allowed=False, reason=f"host {host!r} not in allowlist for role {role_name!r}")

    def evaluate_request(
        self,
        role_name: str,
        method: str,
        host: str,
        path: str,
        *,
        is_mitm: bool,
    ) -> PolicyDecision:
        """Evaluate full HTTP method + host + path against the role's allowlist."""
        role: RolePolicy | None = self._config.roles.get(role_name)
        if role is None:
            return PolicyDecision(allowed=False, reason=f"unknown role {role_name!r}")

        upper_method = method.upper()
        path_only = path.split("?", 1)[0] or "/"

        host_matched = False
        method_matched = False
        for rule in role.rules:
            if not any(host_matches(pattern, host) for pattern in rule.hosts):
                continue
            host_matched = True
            if upper_method not in rule.methods:
                continue
            method_matched = True
            if not re.match(rule.path_regex, path_only):
                continue
            if rule.require_mitm and not is_mitm:
                return PolicyDecision(
                    allowed=False,
                    reason=f"rule {rule.name!r} requires TLS inspection (MITM)",
                )
            if rule.inject_credential:
                cred = self._config.credentials.get(rule.inject_credential)
                if (
                    cred
                    and cred.allowed_hosts
                    and not any(host_matches(p, host) for p in cred.allowed_hosts)
                ):
                    return PolicyDecision(
                        allowed=False,
                        reason=f"credential {rule.inject_credential!r} not permitted for host {host!r}",
                    )
            return PolicyDecision(allowed=True, reason=f"allowed by rule {rule.name}", rule=rule)

        if not host_matched:
            return PolicyDecision(allowed=False, reason=f"host {host!r} denied for role {role_name!r}")
        if not method_matched:
            return PolicyDecision(
                allowed=False,
                reason=f"method {upper_method} denied on {host!r} for role {role_name!r}",
            )
        return PolicyDecision(
            allowed=False,
            reason=f"path {path_only!r} denied on {host!r} for role {role_name!r}",
        )
