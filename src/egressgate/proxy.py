"""Async Secretless MITM Egress Proxy and Credential Injection Server."""

from __future__ import annotations

import asyncio
import base64
import ssl
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass

from egressgate.audit import AuditLogger, new_event
from egressgate.broker import CredentialVault, PolicyEngine, SandboxSession, SessionBroker
from egressgate.ca import CertificateAuthority
from egressgate.config import EgressGateConfig
from egressgate.dlp import DlpInspector
from egressgate.ssrf import SSRFBlockedError, ValidatedTarget, default_resolver, validate_and_pin_target

_HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
}


@dataclass(slots=True)
class ParsedHttpRequest:
    method: str
    target: str
    version: str
    headers: list[tuple[str, str]]
    body: bytes

    def header_dict_lower(self) -> dict[str, str]:
        return {k.lower(): v for k, v in self.headers}


def _parse_proxy_auth(headers: dict[str, str]) -> str | None:
    raw = headers.get("proxy-authorization")
    if not raw:
        return None
    parts = raw.strip().split(" ", 1)
    if len(parts) != 2:
        return None
    scheme, token = parts[0].lower(), parts[1].strip()
    if scheme == "bearer":
        return token
    if scheme == "basic":
        try:
            decoded = base64.b64decode(token).decode("utf-8")
        except Exception:
            return None
        if ":" in decoded:
            _, password = decoded.split(":", 1)
            return password or decoded.split(":", 1)[0]
        return decoded
    return None


def _parse_host_port(authority: str, default_port: int) -> tuple[str, int]:
    value = authority.strip()
    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            raise ValueError(f"Invalid IPv6 host authority: {authority!r}")
        host = value[: end + 1]
        rest = value[end + 1 :]
        if rest.startswith(":"):
            return host, int(rest[1:])
        return host, default_port
    if ":" in value:
        host, port_s = value.rsplit(":", 1)
        return host, int(port_s)
    return value, default_port


async def _read_http_message_head(
    reader: asyncio.StreamReader,
    timeout: float,
) -> tuple[str, list[tuple[str, str]]] | None:
    try:
        raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError, ConnectionError):
        return None

    text = raw_head[:-4].decode("latin-1")
    lines = text.split("\r\n")
    if not lines or not lines[0]:
        return None
    start_line = lines[0]
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, val = line.split(":", 1)
        headers.append((name.strip(), val.strip()))
    return start_line, headers


class SmugglingBlockedError(ValueError):
    """Raised when ambiguous framing headers (CL.TE / TE.CL / duplicate CL) are detected."""


class PayloadTooLargeError(ValueError):
    """Raised when an outbound request body exceeds max_request_bytes."""


def _validate_framing_headers(headers: list[tuple[str, str]]) -> None:
    """Reject HTTP/1.1 request smuggling vectors (CL.TE, TE.CL, duplicate Content-Length)."""
    cl_values: list[str] = []
    te_values: list[str] = []
    for k, v in headers:
        kl = k.lower()
        if kl == "content-length":
            cl_values.append(v.strip())
        elif kl == "transfer-encoding":
            te_values.append(v.strip().lower())

    if len(cl_values) > 1:
        raise SmugglingBlockedError("Duplicate Content-Length headers rejected")
    if cl_values and te_values:
        raise SmugglingBlockedError("Ambiguous Content-Length and Transfer-Encoding headers rejected")
    if cl_values and not cl_values[0].isascii():
        raise SmugglingBlockedError("Non-ASCII Content-Length header rejected")
    if cl_values and not cl_values[0].isdigit():
        raise SmugglingBlockedError(f"Malformed Content-Length header: {cl_values[0]!r}")
    if te_values and (len(te_values) > 1 or te_values[0] != "chunked"):
        raise SmugglingBlockedError(f"Unsupported Transfer-Encoding header: {te_values!r}")


async def _read_http_body(
    reader: asyncio.StreamReader,
    headers: list[tuple[str, str]],
    max_bytes: int,
    timeout: float,
) -> bytes:
    _validate_framing_headers(headers)
    hdr_map = {k.lower(): v for k, v in headers}
    te = hdr_map.get("transfer-encoding", "").lower()
    if te == "chunked":
        chunks: list[bytes] = []
        total = 0
        while True:
            size_line = await asyncio.wait_for(reader.readline(), timeout=timeout)
            if not size_line:
                break
            size_str = size_line.strip().split(b";", 1)[0]
            chunk_size = int(size_str, 16)
            if chunk_size == 0:
                # Consume trailing CRLF / trailer headers
                while True:
                    trailer = await asyncio.wait_for(reader.readline(), timeout=timeout)
                    if trailer in (b"", b"\r\n"):
                        break
                break
            total += chunk_size
            if total > max_bytes:
                raise PayloadTooLargeError(f"Request body exceeds max_request_bytes ({max_bytes})")
            data = await asyncio.wait_for(reader.readexactly(chunk_size), timeout=timeout)
            chunks.append(data)
            await asyncio.wait_for(reader.readexactly(2), timeout=timeout)  # CRLF
        return b"".join(chunks)

    cl_raw = hdr_map.get("content-length")
    if not cl_raw:
        return b""
    content_length = int(cl_raw)
    if content_length < 0:
        raise SmugglingBlockedError("Negative Content-Length")
    if content_length > max_bytes:
        raise PayloadTooLargeError(
            f"Content-Length {content_length} exceeds max_request_bytes ({max_bytes})"
        )
    if content_length == 0:
        return b""
    return await asyncio.wait_for(reader.readexactly(content_length), timeout=timeout)


def _http_error_bytes(status: int, reason: str, detail: str) -> bytes:
    body = (f'{{"error":"{reason}","detail":"{detail}"}}\n').encode("utf-8")
    return (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n"
        f"X-EgressGate-Blocked: true\r\n\r\n"
    ).encode("latin-1") + body


class EgressGateProxyServer:
    """HTTP/HTTPS MITM egress proxy enforcing SSRF pinning, policy rules, DLP, and credential injection."""

    def __init__(
        self,
        config: EgressGateConfig,
        *,
        ca: CertificateAuthority | None = None,
        vault: CredentialVault | None = None,
        broker: SessionBroker | None = None,
        audit: AuditLogger | None = None,
        resolver: Callable[[str, int], list[str]] = default_resolver,
        upstream_ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.config = config
        self.ca = ca or CertificateAuthority(config.proxy.ca_dir)
        self.vault = vault or CredentialVault(config.credentials)
        self.broker = broker or SessionBroker(config)
        self.policy = PolicyEngine(config)
        self.audit = audit or AuditLogger(config.proxy.audit_log_path)
        self.dlp = DlpInspector(config.dlp, self.vault.all_loaded_secrets())
        self.resolver = resolver
        self.upstream_ssl_context = upstream_ssl_context
        self._server: asyncio.AbstractServer | None = None
        self.bound_port: int = config.proxy.listen_port

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.config.proxy.listen_host,
            port=self.config.proxy.listen_port,
        )
        sockets = self._server.sockets
        if sockets:
            self.bound_port = int(sockets[0].getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def serve_forever(self) -> None:
        if self._server is None:
            await self.start()
        assert self._server is not None
        async with self._server:
            await self._server.serve_forever()

    def _authenticate(self, headers: dict[str, str]) -> tuple[SandboxSession | None, str | None]:
        token = _parse_proxy_auth(headers)
        if token:
            session = self.broker.authenticate_proxy_token(token)
            if session is None:
                return None, "invalid proxy session token"
            active, reason = session.is_active()
            if not active:
                return None, reason or "inactive session"
            return session, None

        if not self.config.require_session_auth:
            # Ephemeral anonymous session bound strictly to default_role
            return SandboxSession(
                session_id="anon_default",
                role=self.config.default_role,
                proxy_token="",
                created_at=time.time(),
                expires_at=time.time() + 3600,
            ), None
        return None, "missing Proxy-Authorization header"

    def _validate_target(self, host: str, port: int) -> ValidatedTarget:
        allowed_ports = self.config.proxy.allowed_ports if self.config.proxy.block_non_standard_ports else None
        return validate_and_pin_target(
            host,
            port,
            block_ip_literals=self.config.proxy.block_ip_literals,
            block_private_networks=self.config.proxy.block_private_networks,
            allowed_ports=allowed_ports,
            resolver=self.resolver,
        )

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            head = await _read_http_message_head(reader, self.config.proxy.connect_timeout_sec)
            if head is None:
                return
            start_line, headers = head
            parts = start_line.split(" ", 2)
            if len(parts) != 3:
                writer.write(_http_error_bytes(400, "Bad Request", "Malformed HTTP request line"))
                await writer.drain()
                return

            method, target, version = parts[0].upper(), parts[1], parts[2]
            hdr_map = {k.lower(): v for k, v in headers}
            session, auth_err = self._authenticate(hdr_map)
            if session is None:
                writer.write(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                    b'Proxy-Authenticate: Basic realm="EgressGate"\r\n'
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                )
                await writer.drain()
                self.audit.record(
                    new_event(
                        session_id="unauthenticated",
                        role="none",
                        method=method,
                        host=target,
                        port=0,
                        path="/",
                        decision="DENY",
                        reason=auth_err or "authentication failed",
                        status_code=407,
                    )
                )
                return

            if method == "CONNECT":
                await self._handle_connect(reader, writer, session, target)
            else:
                await self._handle_plain_http(reader, writer, session, method, target, version, headers)
        except Exception:
            try:
                writer.write(_http_error_bytes(502, "Bad Gateway", "Unhandled proxy error"))
                await writer.drain()
            except Exception:
                pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _handle_connect(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session: SandboxSession,
        target: str,
    ) -> None:
        t0 = time.perf_counter()
        try:
            host, port = _parse_host_port(target, 443)
        except ValueError as exc:
            writer.write(_http_error_bytes(400, "Bad Request", str(exc)))
            await writer.drain()
            return

        try:
            validated = self._validate_target(host, port)
        except SSRFBlockedError as exc:
            writer.write(_http_error_bytes(403, "Forbidden", str(exc)))
            await writer.drain()
            self.audit.record(
                new_event(
                    session_id=session.session_id,
                    role=session.role,
                    method="CONNECT",
                    host=host,
                    port=port,
                    path="/",
                    decision="DENY",
                    reason=str(exc),
                    status_code=403,
                    latency_ms=(time.perf_counter() - t0) * 1000,
                )
            )
            return

        connect_decision = self.policy.evaluate_connect(session.role, validated.host)
        if not connect_decision.allowed:
            writer.write(_http_error_bytes(403, "Forbidden", connect_decision.reason))
            await writer.drain()
            self.audit.record(
                new_event(
                    session_id=session.session_id,
                    role=session.role,
                    method="CONNECT",
                    host=validated.host,
                    port=validated.port,
                    path="/",
                    resolved_ip=validated.pinned_ip,
                    decision="DENY",
                    reason=connect_decision.reason,
                    status_code=403,
                    latency_ms=(time.perf_counter() - t0) * 1000,
                )
            )
            return

        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()

        if not self.config.proxy.mitm_enabled:
            # Tunnel without credential injection (host-allowlisted raw TLS tunnel)
            await self._raw_tunnel(reader, writer, validated)
            return

        # Upgrade client connection to TLS using dynamically generated leaf certificate
        try:
            server_ssl = self.ca.create_server_ssl_context(validated.host)
            await writer.start_tls(server_ssl)
        except Exception as exc:
            self.audit.record(
                new_event(
                    session_id=session.session_id,
                    role=session.role,
                    method="TLS_HANDSHAKE",
                    host=validated.host,
                    port=validated.port,
                    path="/",
                    resolved_ip=validated.pinned_ip,
                    decision="DENY",
                    reason=f"client TLS handshake failed: {exc}",
                )
            )
            return

        # Serve HTTP/1.1 requests inside the inspected TLS tunnel
        while True:
            head = await _read_http_message_head(reader, self.config.proxy.request_timeout_sec)
            if head is None:
                break
            start_line, headers = head
            parts = start_line.split(" ", 2)
            if len(parts) != 3:
                writer.write(_http_error_bytes(400, "Bad Request", "Malformed inner HTTP request"))
                await writer.drain()
                break
            method, req_target, version = parts[0].upper(), parts[1], parts[2]
            try:
                body = await _read_http_body(
                    reader,
                    headers,
                    self.config.proxy.max_request_bytes,
                    self.config.proxy.request_timeout_sec,
                )
            except SmugglingBlockedError as exc:
                writer.write(_http_error_bytes(400, "Bad Request", str(exc)))
                await writer.drain()
                self.audit.record(
                    new_event(
                        session_id=session.session_id,
                        role=session.role,
                        method=method,
                        host=validated.host,
                        port=validated.port,
                        path=req_target,
                        resolved_ip=validated.pinned_ip,
                        decision="DENY",
                        reason=f"HTTP smuggling blocked: {exc}",
                        status_code=400,
                    )
                )
                break
            except ValueError as exc:
                writer.write(_http_error_bytes(413, "Payload Too Large", str(exc)))
                await writer.drain()
                break

            keep_alive = await self._process_inspected_request(
                writer=writer,
                session=session,
                validated=validated,
                method=method,
                raw_target=req_target,
                version=version,
                headers=headers,
                body=body,
                use_tls=True,
                is_mitm=True,
            )
            if not keep_alive:
                break

    async def _handle_plain_http(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session: SandboxSession,
        method: str,
        target: str,
        version: str,
        headers: list[tuple[str, str]],
    ) -> None:
        parsed = urllib.parse.urlsplit(target)
        if not parsed.hostname:
            writer.write(_http_error_bytes(400, "Bad Request", "Absolute URL required for HTTP proxy"))
            await writer.drain()
            return
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        try:
            body = await _read_http_body(
                reader,
                headers,
                self.config.proxy.max_request_bytes,
                self.config.proxy.request_timeout_sec,
            )
        except SmugglingBlockedError as exc:
            writer.write(_http_error_bytes(400, "Bad Request", str(exc)))
            await writer.drain()
            self.audit.record(
                new_event(
                    session_id=session.session_id,
                    role=session.role,
                    method=method,
                    host=host,
                    port=port,
                    path=parsed.path or "/",
                    decision="DENY",
                    reason=f"HTTP smuggling blocked: {exc}",
                    status_code=400,
                    protocol="http",
                )
            )
            return
        except ValueError as exc:
            writer.write(_http_error_bytes(413, "Payload Too Large", str(exc)))
            await writer.drain()
            return

        try:
            validated = self._validate_target(host, port)
        except SSRFBlockedError as exc:
            writer.write(_http_error_bytes(403, "Forbidden", str(exc)))
            await writer.drain()
            self.audit.record(
                new_event(
                    session_id=session.session_id,
                    role=session.role,
                    method=method,
                    host=host,
                    port=port,
                    path=parsed.path or "/",
                    decision="DENY",
                    reason=str(exc),
                    status_code=403,
                    protocol="http",
                )
            )
            return

        path_with_query = parsed.path or "/"
        if parsed.query:
            path_with_query = f"{path_with_query}?{parsed.query}"

        await self._process_inspected_request(
            writer=writer,
            session=session,
            validated=validated,
            method=method,
            raw_target=path_with_query,
            version=version,
            headers=headers,
            body=body,
            use_tls=(parsed.scheme == "https"),
            is_mitm=True,
        )

    async def _process_inspected_request(
        self,
        *,
        writer: asyncio.StreamWriter,
        session: SandboxSession,
        validated: ValidatedTarget,
        method: str,
        raw_target: str,
        version: str,
        headers: list[tuple[str, str]],
        body: bytes,
        use_tls: bool,
        is_mitm: bool,
    ) -> bool:
        t0 = time.perf_counter()
        protocol = "https" if use_tls else "http"

        # Verify session is still active (e.g., not revoked mid-connection by canary trip)
        active, active_err = session.is_active()
        if not active:
            writer.write(_http_error_bytes(403, "Forbidden", active_err or "session revoked"))
            await writer.drain()
            return False

        # Anti-spoofing: verify Host header matches validated target host
        hdr_lower = {k.lower(): v for k, v in headers}
        host_hdr = hdr_lower.get("host", "")
        if host_hdr:
            try:
                hdr_host, _ = _parse_host_port(host_hdr, validated.port)
            except ValueError:
                hdr_host = host_hdr
            if hdr_host.lower().strip("[]") != validated.host.strip("[]"):
                reason = f"Host header mismatch ({hdr_host!r} != {validated.host!r})"
                writer.write(_http_error_bytes(403, "Forbidden", reason))
                await writer.drain()
                self.audit.record(
                    new_event(
                        session_id=session.session_id,
                        role=session.role,
                        method=method,
                        host=validated.host,
                        port=validated.port,
                        path=raw_target,
                        resolved_ip=validated.pinned_ip,
                        decision="DENY",
                        reason=reason,
                        status_code=403,
                        bytes_out=len(body),
                        protocol=protocol,
                    )
                )
                return False

        # Normalize path if absolute-form slipped inside tunnel
        req_path = raw_target
        if req_path.startswith(("http://", "https://")):
            sp = urllib.parse.urlsplit(req_path)
            if sp.hostname and sp.hostname.lower() != validated.host:
                reason = f"Request URI authority mismatch ({sp.hostname!r} != {validated.host!r})"
                writer.write(_http_error_bytes(403, "Forbidden", reason))
                await writer.drain()
                return False
            req_path = sp.path or "/"
            if sp.query:
                req_path = f"{req_path}?{sp.query}"

        # 1. Policy Evaluation (role + host + method + path_regex + cred allowed_hosts)
        decision = self.policy.evaluate_request(
            session.role, method, validated.host, req_path, is_mitm=is_mitm
        )
        if not decision.allowed:
            writer.write(_http_error_bytes(403, "Forbidden", decision.reason))
            await writer.drain()
            self.audit.record(
                new_event(
                    session_id=session.session_id,
                    role=session.role,
                    method=method,
                    host=validated.host,
                    port=validated.port,
                    path=req_path,
                    resolved_ip=validated.pinned_ip,
                    decision="DENY",
                    reason=decision.reason,
                    status_code=403,
                    bytes_out=len(body),
                    latency_ms=(time.perf_counter() - t0) * 1000,
                    protocol=protocol,
                )
            )
            return False

        # 2. Session Rate & Byte Quota Check
        quota_ok, quota_err = self.broker.record_usage(session, len(body))
        if not quota_ok:
            writer.write(_http_error_bytes(429, "Too Many Requests", quota_err or "quota exceeded"))
            await writer.drain()
            self.audit.record(
                new_event(
                    session_id=session.session_id,
                    role=session.role,
                    method=method,
                    host=validated.host,
                    port=validated.port,
                    path=req_path,
                    resolved_ip=validated.pinned_ip,
                    decision="RATE_LIMIT",
                    reason=quota_err or "quota exceeded",
                    rule_name=decision.rule.name if decision.rule else None,
                    status_code=429,
                    bytes_out=len(body),
                    latency_ms=(time.perf_counter() - t0) * 1000,
                    protocol=protocol,
                )
            )
            return False

        # 3. Outbound DLP & Canary Inspection
        # Ignore the session's placeholder only on the header that will be replaced by real cred
        ignore_vals: set[str] = set()
        cred_id = decision.rule.inject_credential if decision.rule else None
        if cred_id and cred_id in session.placeholders:
            ignore_vals.add(session.placeholders[cred_id])

        dlp_res = self.dlp.inspect(
            path=req_path,
            headers={k: v for k, v in headers},
            body=body,
            ignore_values=ignore_vals,
        )
        if dlp_res.blocked:
            if dlp_res.canary_tripped:
                self.broker.revoke_session(session.session_id, dlp_res.reason)
            writer.write(_http_error_bytes(403, "DLP Blocked", dlp_res.reason))
            await writer.drain()
            self.audit.record(
                new_event(
                    session_id=session.session_id,
                    role=session.role,
                    method=method,
                    host=validated.host,
                    port=validated.port,
                    path=req_path,
                    resolved_ip=validated.pinned_ip,
                    decision="CANARY_TRIP" if dlp_res.canary_tripped else "DLP_BLOCK",
                    reason=dlp_res.reason,
                    rule_name=decision.rule.name if decision.rule else None,
                    status_code=403,
                    bytes_out=len(body),
                    latency_ms=(time.perf_counter() - t0) * 1000,
                    dlp_matches=dlp_res.matches,
                    protocol=protocol,
                )
            )
            return False

        # 4. Build sanitized upstream headers + inject real host credential if authorized
        injected_cred: str | None = None
        out_headers: list[tuple[str, str]] = []
        inject_header_lower: str | None = None
        inject_header_name: str | None = None
        inject_header_value: str | None = None

        if cred_id:
            resolved = self.vault.resolve_secret(cred_id)
            if resolved is not None:
                spec, secret_val = resolved
                inject_header_name = spec.inject_header
                inject_header_lower = spec.inject_header.lower()
                inject_header_value = spec.inject_format.format(secret=secret_val)
                injected_cred = cred_id

        all_placeholders = set(session.placeholders.values())
        for k, v in headers:
            kl = k.lower()
            if kl in _HOP_BY_HOP_HEADERS:
                continue
            if inject_header_lower and kl == inject_header_lower:
                continue
            # Strip any placeholder token even if client put it in an unexpected header
            if any(ph in v for ph in all_placeholders):
                continue
            out_headers.append((k, v))

        if inject_header_name and inject_header_value:
            out_headers.append((inject_header_name, inject_header_value))

        out_headers.append(("Connection", "close"))

        # 5. Forward upstream using DNS-pinned IP and stream response (SSE-safe + redirect-guarded)
        allow_redirects = bool(decision.rule and decision.rule.allow_redirects)
        status_code, bytes_in, final_decision, final_reason = await self._forward_pinned(
            client_writer=writer,
            session=session,
            validated=validated,
            use_tls=use_tls,
            method=method,
            path=req_path,
            headers=out_headers,
            body=body,
            allow_redirects=allow_redirects,
            is_mitm=is_mitm,
        )

        self.audit.record(
            new_event(
                session_id=session.session_id,
                role=session.role,
                method=method,
                host=validated.host,
                port=validated.port,
                path=req_path,
                resolved_ip=validated.pinned_ip,
                decision=final_decision,
                reason=final_reason or decision.reason,
                rule_name=decision.rule.name if decision.rule else None,
                injected_credential=injected_cred,
                status_code=status_code,
                bytes_out=len(body),
                bytes_in=bytes_in,
                latency_ms=(time.perf_counter() - t0) * 1000,
                protocol=protocol,
            )
        )
        return False

    def _check_redirect_location(
        self,
        *,
        session: SandboxSession,
        validated: ValidatedTarget,
        protocol: str,
        req_path: str,
        location: str,
        allow_redirects: bool,
        is_mitm: bool,
    ) -> str | None:
        """Block cross-origin, SSRF, or policy-disallowed 3xx redirects before returning to sandbox."""
        base_url = f"{protocol}://{validated.host}:{validated.port}{req_path}"
        resolved_url = urllib.parse.urljoin(base_url, location.strip())
        sp = urllib.parse.urlsplit(resolved_url)
        loc_scheme = sp.scheme.lower()
        loc_host = (sp.hostname or "").lower().strip("[]")
        if loc_scheme not in ("http", "https") or not loc_host:
            return f"Blocked redirect to unsupported scheme/host: {location!r}"
        loc_port = sp.port or (443 if loc_scheme == "https" else 80)
        loc_path = sp.path or "/"
        if sp.query:
            loc_path = f"{loc_path}?{sp.query}"

        same_origin = (
            loc_scheme == protocol
            and loc_host == validated.host.strip("[]")
            and loc_port == validated.port
        )
        if not allow_redirects and not same_origin:
            return (
                f"Cross-origin redirect to {loc_scheme}://{loc_host}:{loc_port} "
                f"blocked (allow_redirects=false)"
            )

        try:
            self._validate_target(loc_host, loc_port)
        except SSRFBlockedError as exc:
            return f"Redirect target SSRF blocked: {exc}"

        redir_decision = self.policy.evaluate_request(
            session.role, "GET", loc_host, loc_path, is_mitm=is_mitm
        )
        if not redir_decision.allowed:
            return f"Redirect target denied by policy: {redir_decision.reason}"
        return None

    async def _forward_pinned(
        self,
        *,
        client_writer: asyncio.StreamWriter,
        session: SandboxSession,
        validated: ValidatedTarget,
        use_tls: bool,
        method: str,
        path: str,
        headers: list[tuple[str, str]],
        body: bytes,
        allow_redirects: bool,
        is_mitm: bool,
    ) -> tuple[int, int, str, str | None]:
        ssl_ctx: ssl.SSLContext | None = None
        if use_tls:
            ssl_ctx = self.upstream_ssl_context or ssl.create_default_context()

        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(
                    host=validated.pinned_ip,
                    port=validated.port,
                    ssl=ssl_ctx,
                    server_hostname=validated.host if use_tls else None,
                ),
                timeout=self.config.proxy.connect_timeout_sec,
            )
        except Exception as exc:
            err = _http_error_bytes(502, "Bad Gateway", f"Upstream connect failed: {exc}")
            client_writer.write(err)
            await client_writer.drain()
            return 502, len(err), "DENY", f"Upstream connect failed: {exc}"

        protocol = "https" if use_tls else "http"
        try:
            req_lines = [f"{method} {path} HTTP/1.1"]
            has_host = any(k.lower() == "host" for k, _ in headers)
            if not has_host:
                req_lines.append(f"Host: {validated.host}")
            has_cl = any(k.lower() == "content-length" for k, _ in headers)
            if body and not has_cl:
                req_lines.append(f"Content-Length: {len(body)}")
            for k, v in headers:
                req_lines.append(f"{k}: {v}")
            payload = ("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1") + body

            up_writer.write(payload)
            await up_writer.drain()

            # Read response head first so SSE/chunked responses stream immediately
            try:
                head_raw = await asyncio.wait_for(
                    up_reader.readuntil(b"\r\n\r\n"),
                    timeout=self.config.proxy.request_timeout_sec,
                )
            except asyncio.IncompleteReadError as exc:
                head_raw = exc.partial
                if not head_raw:
                    err = _http_error_bytes(502, "Bad Gateway", "Empty upstream response")
                    client_writer.write(err)
                    await client_writer.drain()
                    return 502, len(err), "DENY", "Empty upstream response"
                client_writer.write(head_raw)
                await client_writer.drain()
                return 0, len(head_raw), "ALLOW", None

            head_text = head_raw[:-4].decode("latin-1", errors="replace")
            head_lines = head_text.split("\r\n")
            status_code = 0
            if head_lines and head_lines[0].startswith("HTTP/"):
                parts = head_lines[0].split(" ", 2)
                if len(parts) >= 2 and parts[1].isdigit():
                    status_code = int(parts[1])

            resp_hdrs: dict[str, str] = {}
            for line in head_lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    resp_hdrs[k.strip().lower()] = v.strip()

            # Enforce 3xx redirect protection before forwarding response to sandbox
            if status_code in {301, 302, 303, 307, 308} and "location" in resp_hdrs:
                block_reason = self._check_redirect_location(
                    session=session,
                    validated=validated,
                    protocol=protocol,
                    req_path=path,
                    location=resp_hdrs["location"],
                    allow_redirects=allow_redirects,
                    is_mitm=is_mitm,
                )
                if block_reason:
                    err = _http_error_bytes(403, "Redirect Blocked", block_reason)
                    client_writer.write(err)
                    await client_writer.drain()
                    return 403, len(err), "DENY", block_reason

            # Flush headers immediately for low-latency SSE/streaming
            client_writer.write(head_raw)
            await client_writer.drain()
            bytes_in = len(head_raw)

            if method == "HEAD" or status_code in {204, 304}:
                return status_code, bytes_in, "ALLOW", None

            cl_val = resp_hdrs.get("content-length")
            if cl_val and cl_val.isdigit():
                remaining = int(cl_val)
                while remaining > 0:
                    chunk = await asyncio.wait_for(
                        up_reader.read(min(16384, remaining)),
                        timeout=self.config.proxy.request_timeout_sec,
                    )
                    if not chunk:
                        break
                    remaining -= len(chunk)
                    bytes_in += len(chunk)
                    client_writer.write(chunk)
                    await client_writer.drain()
            else:
                # Stream SSE / chunked / close-delimited body chunks in real time
                while True:
                    chunk = await asyncio.wait_for(
                        up_reader.read(16384),
                        timeout=self.config.proxy.request_timeout_sec,
                    )
                    if not chunk:
                        break
                    bytes_in += len(chunk)
                    client_writer.write(chunk)
                    await client_writer.drain()

            return status_code, bytes_in, "ALLOW", None
        except Exception as exc:
            err = _http_error_bytes(504, "Gateway Timeout", f"Upstream read/write failed: {exc}")
            try:
                client_writer.write(err)
                await client_writer.drain()
            except Exception:
                pass
            return 504, len(err), "DENY", f"Upstream read/write failed: {exc}"
        finally:
            try:
                up_writer.close()
                await up_writer.wait_closed()
            except Exception:
                pass

    async def _raw_tunnel(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        validated: ValidatedTarget,
    ) -> None:
        up_reader, up_writer = await asyncio.wait_for(
            asyncio.open_connection(host=validated.pinned_ip, port=validated.port),
            timeout=self.config.proxy.connect_timeout_sec,
        )

        async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
            try:
                while True:
                    chunk = await src.read(65536)
                    if not chunk:
                        break
                    dst.write(chunk)
                    await dst.drain()
            except Exception:
                pass
            finally:
                try:
                    dst.close()
                except Exception:
                    pass

        await asyncio.gather(pipe(client_reader, up_writer), pipe(up_reader, client_writer))
