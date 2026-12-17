"""Structured JSONL audit logging and in-memory telemetry ring buffer."""

from __future__ import annotations

import json
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass(slots=True)
class AuditEvent:
    timestamp: float
    session_id: str
    role: str
    method: str
    host: str
    port: int
    path: str
    resolved_ip: str | None
    decision: str
    reason: str
    rule_name: str | None = None
    injected_credential: str | None = None
    status_code: int | None = None
    bytes_out: int = 0
    bytes_in: int = 0
    latency_ms: float = 0.0
    dlp_matches: list[str] = field(default_factory=list)
    protocol: str = "https"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AuditLogger:
    """Thread-safe JSONL audit logger with recent-event ring buffer for the control plane."""

    def __init__(self, log_path: str | Path | None = None, max_memory_events: int = 1000) -> None:
        self._log_path = Path(log_path) if log_path else None
        if self._log_path is not None:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._events: deque[AuditEvent] = deque(maxlen=max_memory_events)
        self._stats = {
            "total": 0,
            "allow": 0,
            "deny": 0,
            "dlp_block": 0,
            "canary_trip": 0,
            "rate_limit": 0,
            "bytes_out": 0,
            "bytes_in": 0,
        }

    def record(self, event: AuditEvent) -> None:
        with self._lock:
            self._events.append(event)
            self._stats["total"] += 1
            key = event.decision.lower()
            if key in self._stats:
                self._stats[key] += 1
            self._stats["bytes_out"] += event.bytes_out
            self._stats["bytes_in"] += event.bytes_in
            if self._log_path is not None:
                with self._log_path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(event.to_dict(), ensure_ascii=False) + "\n")

    def recent(self, limit: int = 100, decision: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._events)
        if decision:
            items = [e for e in items if e.decision == decision]
        return [e.to_dict() for e in reversed(items[-limit:])]

    def stats(self) -> dict[str, int]:
        with self._lock:
            return dict(self._stats)


def new_event(
    *,
    session_id: str,
    role: str,
    method: str,
    host: str,
    port: int,
    path: str,
    decision: str,
    reason: str,
    resolved_ip: str | None = None,
    rule_name: str | None = None,
    injected_credential: str | None = None,
    status_code: int | None = None,
    bytes_out: int = 0,
    bytes_in: int = 0,
    latency_ms: float = 0.0,
    dlp_matches: list[str] | None = None,
    protocol: str = "https",
) -> AuditEvent:
    return AuditEvent(
        timestamp=time.time(),
        session_id=session_id,
        role=role,
        method=method,
        host=host,
        port=port,
        path=path,
        resolved_ip=resolved_ip,
        decision=decision,
        reason=reason,
        rule_name=rule_name,
        injected_credential=injected_credential,
        status_code=status_code,
        bytes_out=bytes_out,
        bytes_in=bytes_in,
        latency_ms=round(latency_ms, 2),
        dlp_matches=dlp_matches or [],
        protocol=protocol,
    )
