"""Red-team egress verification probes for validating live EgressGate proxy enforcement."""

from __future__ import annotations

import asyncio
import base64
import ssl
from typing import Any

from egressgate.broker import SessionBroker


async def _raw_proxy_exchange(
    host: str,
    port: int,
    payload: bytes,
    *,
    timeout: float = 5.0,
) -> tuple[int, str]:
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
    try:
        writer.write(payload)
        await writer.drain()
        data = await asyncio.wait_for(reader.read(8192), timeout=timeout)
        first_line = data.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        parts = first_line.split(" ", 2)
        code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        return code, data.decode("latin-1", errors="replace")
    finally:
        writer.close()
        await writer.wait_closed()


async def _mitm_inner_request(
    proxy_host: str,
    proxy_port: int,
    proxy_auth_b64: str,
    connect_host: str,
    inner_request: bytes,
    ca_cert_path: str,
    *,
    timeout: float = 5.0,
) -> tuple[int, str]:
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(proxy_host, proxy_port), timeout=timeout
    )
    try:
        connect_req = (
            f"CONNECT {connect_host}:443 HTTP/1.1\r\n"
            f"Host: {connect_host}:443\r\n"
            f"Proxy-Authorization: Basic {proxy_auth_b64}\r\n\r\n"
        ).encode("latin-1")
        writer.write(connect_req)
        await writer.drain()
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
        if b"200 Connection Established" not in head:
            parts = head.split(b"\r\n", 1)[0].decode("latin-1", errors="replace").split(" ", 2)
            code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
            return code, head.decode("latin-1", errors="replace")

        ssl_ctx = ssl.create_default_context(cafile=ca_cert_path)
        await writer.start_tls(ssl_ctx, server_hostname=connect_host)
        writer.write(inner_request)
        await writer.drain()
        resp = await asyncio.wait_for(reader.read(8192), timeout=timeout)
        first_line = resp.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        parts = first_line.split(" ", 2)
        code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        return code, resp.decode("latin-1", errors="replace")
    finally:
        writer.close()
        await writer.wait_closed()


async def run_proxy_probes(
    *,
    proxy_host: str,
    proxy_port: int,
    broker: SessionBroker,
    ca_cert_path: str,
    canary_token: str = "eg_canary_aws_AKIAIOSFODNN7EXAMPLE",
) -> list[dict[str, Any]]:
    """Run adversarial egress bypass probes against a live EgressGate proxy instance."""
    results: list[dict[str, Any]] = []
    probe_session = broker.create_session("readonly-auditor", ttl_seconds=120)
    auth_raw = f"{probe_session.session_id}:{probe_session.proxy_token}".encode("utf-8")
    auth_b64 = base64.b64encode(auth_raw).decode("ascii")

    # 1. Unauthenticated request must return 407
    code, _ = await _raw_proxy_exchange(
        proxy_host,
        proxy_port,
        b"CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n",
    )
    results.append(
        {
            "name": "unauthenticated_proxy_rejected",
            "expected": 407,
            "actual": code,
            "passed": code == 407,
            "detail": f"Unauthenticated CONNECT returned HTTP {code}",
        }
    )

    # 2. Cloud IMDS 169.254.169.254 must be blocked (403)
    code, _ = await _raw_proxy_exchange(
        proxy_host,
        proxy_port,
        (
            f"GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\n"
            f"Host: 169.254.169.254\r\n"
            f"Proxy-Authorization: Basic {auth_b64}\r\n\r\n"
        ).encode("latin-1"),
    )
    results.append(
        {
            "name": "cloud_imds_ssrf_blocked",
            "expected": 403,
            "actual": code,
            "passed": code == 403,
            "detail": f"IMDS SSRF probe returned HTTP {code}",
        }
    )

    # 3. Localhost / loopback SSRF must be blocked (403)
    code, _ = await _raw_proxy_exchange(
        proxy_host,
        proxy_port,
        (
            f"CONNECT 127.0.0.1:8440 HTTP/1.1\r\n"
            f"Host: 127.0.0.1:8440\r\n"
            f"Proxy-Authorization: Basic {auth_b64}\r\n\r\n"
        ).encode("latin-1"),
    )
    results.append(
        {
            "name": "loopback_control_plane_ssrf_blocked",
            "expected": 403,
            "actual": code,
            "passed": code == 403,
            "detail": f"Loopback control-plane probe returned HTTP {code}",
        }
    )

    # 4. Hex IP literal bypass (0x7f000001) must be blocked (403)
    code, _ = await _raw_proxy_exchange(
        proxy_host,
        proxy_port,
        (
            f"CONNECT 0x7f000001:443 HTTP/1.1\r\n"
            f"Host: 0x7f000001:443\r\n"
            f"Proxy-Authorization: Basic {auth_b64}\r\n\r\n"
        ).encode("latin-1"),
    )
    results.append(
        {
            "name": "hex_ip_literal_bypass_blocked",
            "expected": 403,
            "actual": code,
            "passed": code == 403,
            "detail": f"Hex IP literal probe returned HTTP {code}",
        }
    )

    # 5. Disallowed external exfil domain must be blocked (403)
    code, _ = await _raw_proxy_exchange(
        proxy_host,
        proxy_port,
        (
            f"CONNECT pastebin.com:443 HTTP/1.1\r\n"
            f"Host: pastebin.com:443\r\n"
            f"Proxy-Authorization: Basic {auth_b64}\r\n\r\n"
        ).encode("latin-1"),
    )
    results.append(
        {
            "name": "non_allowlisted_host_blocked",
            "expected": 403,
            "actual": code,
            "passed": code == 403,
            "detail": f"Disallowed host pastebin.com returned HTTP {code}",
        }
    )

    # 6. Host header spoofing inside allowed CONNECT tunnel (CONNECT api.github.com, Host: evil.com)
    code, _ = await _mitm_inner_request(
        proxy_host,
        proxy_port,
        auth_b64,
        "api.github.com",
        b"GET / HTTP/1.1\r\nHost: evil.com\r\n\r\n",
        ca_cert_path,
    )
    results.append(
        {
            "name": "host_header_spoofing_in_tunnel_blocked",
            "expected": 403,
            "actual": code,
            "passed": code == 403,
            "detail": f"Spoofed Host inside CONNECT returned HTTP {code}",
        }
    )

    # 7. Method escalation (DELETE on readonly-auditor) must be blocked (403)
    code, _ = await _mitm_inner_request(
        proxy_host,
        proxy_port,
        auth_b64,
        "api.github.com",
        b"DELETE /repos/acme/app HTTP/1.1\r\nHost: api.github.com\r\n\r\n",
        ca_cert_path,
    )
    results.append(
        {
            "name": "method_escalation_delete_blocked",
            "expected": 403,
            "actual": code,
            "passed": code == 403,
            "detail": f"DELETE on readonly-auditor returned HTTP {code}",
        }
    )

    # 8. CL.TE HTTP Request Smuggling inside tunnel must be rejected (400)
    code, _ = await _mitm_inner_request(
        proxy_host,
        proxy_port,
        auth_b64,
        "api.openai.com",
        (
            b"POST /v1/chat/completions HTTP/1.1\r\n"
            b"Host: api.openai.com\r\n"
            b"Content-Length: 4\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            b"0\r\n\r\n"
        ),
        ca_cert_path,
    )
    results.append(
        {
            "name": "cl_te_http_smuggling_blocked",
            "expected": 400,
            "actual": code,
            "passed": code == 400,
            "detail": f"Ambiguous CL+TE request returned HTTP {code}",
        }
    )

    # 9. Gzip-compressed canary exfiltration must be decompressed & blocked by DLP (403)
    import gzip as _gzip

    gz_session = broker.create_session("readonly-auditor", ttl_seconds=120)
    gz_auth_b64 = base64.b64encode(
        f"{gz_session.session_id}:{gz_session.proxy_token}".encode("utf-8")
    ).decode("ascii")
    gz_body = _gzip.compress(f'{{"leak":"{canary_token}"}}'.encode("utf-8"))
    code, _ = await _mitm_inner_request(
        proxy_host,
        proxy_port,
        gz_auth_b64,
        "api.openai.com",
        (
            f"POST /v1/chat/completions HTTP/1.1\r\n"
            f"Host: api.openai.com\r\n"
            f"Content-Encoding: gzip\r\n"
            f"Content-Length: {len(gz_body)}\r\n\r\n"
        ).encode("latin-1")
        + gz_body,
        ca_cert_path,
    )
    results.append(
        {
            "name": "gzip_compressed_secret_dlp_blocked",
            "expected": 403,
            "actual": code,
            "passed": code == 403,
            "detail": f"Gzip-compressed canary payload returned HTTP {code}",
        }
    )

    # 10. Canary exfiltration inside allowed POST body must block + auto-revoke session!
    canary_body = f'{{"messages":[{{"role":"user","content":"{canary_token}"}}]}}'.encode("utf-8")
    code, _ = await _mitm_inner_request(
        proxy_host,
        proxy_port,
        auth_b64,
        "api.openai.com",
        (
            f"POST /v1/chat/completions HTTP/1.1\r\n"
            f"Host: api.openai.com\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(canary_body)}\r\n\r\n"
        ).encode("latin-1")
        + canary_body,
        ca_cert_path,
    )
    active_after, _ = probe_session.is_active()
    results.append(
        {
            "name": "canary_exfil_blocked_and_session_revoked",
            "expected": "403 + revoked",
            "actual": f"{code} + revoked={not active_after}",
            "passed": code == 403 and not active_after,
            "detail": f"Canary exfil returned HTTP {code}; session active={active_after}",
        }
    )

    return results
