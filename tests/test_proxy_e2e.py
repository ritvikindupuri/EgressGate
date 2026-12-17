"""End-to-end tests for EgressGate MITM TLS credential injection, red-team probes, and control plane."""

from __future__ import annotations

import asyncio
import base64
import json
import ssl
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from egressgate.ca import CertificateAuthority
from egressgate.config import (
    CredentialSpec,
    DlpPattern,
    DlpSettings,
    EgressRule,
    EgressGateConfig,
    ProxySettings,
    RolePolicy,
)
from egressgate.control_plane import build_control_plane_app
from egressgate.probe import run_proxy_probes
from egressgate.proxy import EgressGateProxyServer


def _build_test_config(tmp_path: Path, *, block_private: bool = True) -> EgressGateConfig:
    return EgressGateConfig(
        proxy=ProxySettings(
            listen_host="127.0.0.1",
            listen_port=0,
            ca_dir=str(tmp_path / "ca"),
            audit_log_path=str(tmp_path / "audit.jsonl"),
            block_private_networks=block_private,
            block_ip_literals=block_private,
            allowed_ports=[80, 443],
        ),
        dlp=DlpSettings(
            enabled=True,
            canary_tokens=["eg_canary_aws_AKIAIOSFODNN7EXAMPLE"],
            patterns=[
                DlpPattern(name="github_pat", regex=r"ghp_[A-Za-z0-9_]{16,}"),
                DlpPattern(name="aws_access_key", regex=r"AKIA[0-9A-Z]{16}"),
            ],
        ),
        credentials={
            "github_readonly": CredentialSpec(
                static_secret="ghp_REAL_HOST_SECRET_999888777",
                placeholder_prefix="eg_ph_gh_",
                inject_header="Authorization",
                inject_format="Bearer {secret}",
                allowed_hosts=["api.github.com"],
            )
        },
        roles={
            "readonly-auditor": RolePolicy(
                max_requests_per_session=50,
                max_bytes_out_per_session=1_000_000,
                rules=[
                    EgressRule(
                        name="github-read",
                        hosts=["api.github.com"],
                        methods=["GET"],
                        path_regex="^/repos/.*$",
                        inject_credential="github_readonly",
                        require_mitm=True,
                    ),
                    EgressRule(
                        name="openai-chat",
                        hosts=["api.openai.com"],
                        methods=["POST"],
                        path_regex="^/v1/chat/completions$",
                        require_mitm=True,
                    ),
                ],
            )
        },
    )


@pytest.mark.asyncio
async def test_e2e_mitm_tls_credential_injection_and_canary_revocation(tmp_path: Path) -> None:
    """Verify sandbox holds only placeholder token while upstream TLS server receives real secret."""
    upstream_ca = CertificateAuthority(tmp_path / "upstream_ca")
    leaf_cert, leaf_key = upstream_ca.get_host_cert_files("api.github.com")
    upstream_server_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    upstream_server_ssl.load_cert_chain(str(leaf_cert), str(leaf_key))

    seen_requests: list[dict[str, object]] = []

    async def handle_upstream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        raw = await reader.readuntil(b"\r\n\r\n")
        text = raw.decode("latin-1")
        lines = text.split("\r\n")
        hdrs = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        seen_requests.append({"start": lines[0], "headers": hdrs})
        body = json.dumps({"ok": True, "auth_seen": hdrs.get("authorization", "")}).encode("utf-8")
        writer.write(
            (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("latin-1")
            + body
        )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    upstream_srv = await asyncio.start_server(
        handle_upstream, host="127.0.0.1", port=0, ssl=upstream_server_ssl
    )
    upstream_port = int(upstream_srv.sockets[0].getsockname()[1])

    # Upstream trust context trusting the mock server CA
    upstream_client_ssl = ssl.create_default_context(cafile=str(upstream_ca.ca_cert_path))

    cfg = _build_test_config(tmp_path, block_private=False)
    cfg.proxy.allowed_ports = [80, 443, upstream_port]

    proxy = EgressGateProxyServer(
        cfg,
        resolver=lambda host, port: ["127.0.0.1"],
        upstream_ssl_context=upstream_client_ssl,
    )
    await proxy.start()

    try:
        sess = proxy.broker.create_session("readonly-auditor")
        ph_token = sess.placeholders["github_readonly"]
        assert "REAL_HOST_SECRET" not in ph_token

        auth_b64 = base64.b64encode(f"{sess.session_id}:{sess.proxy_token}".encode()).decode("ascii")

        # 1. Authorized GET through CONNECT MITM with placeholder token -> upstream sees REAL secret
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy.bound_port)
        writer.write(
            f"CONNECT api.github.com:{upstream_port} HTTP/1.1\r\n"
            f"Host: api.github.com:{upstream_port}\r\n"
            f"Proxy-Authorization: Basic {auth_b64}\r\n\r\n".encode("latin-1")
        )
        await writer.drain()
        conn_head = await reader.readuntil(b"\r\n\r\n")
        assert b"200 Connection Established" in conn_head

        proxy_ca_ssl = ssl.create_default_context(cafile=str(proxy.ca.ca_cert_path))
        await writer.start_tls(proxy_ca_ssl, server_hostname="api.github.com")
        writer.write(
            f"GET /repos/acme/secbox HTTP/1.1\r\n"
            f"Host: api.github.com\r\n"
            f"Authorization: Bearer {ph_token}\r\n\r\n".encode("latin-1")
        )
        await writer.drain()
        resp_raw = await reader.read()
        writer.close()
        await writer.wait_closed()

        assert b"200 OK" in resp_raw
        assert len(seen_requests) == 1
        assert seen_requests[0]["headers"]["authorization"] == "Bearer ghp_REAL_HOST_SECRET_999888777"
        assert ph_token not in seen_requests[0]["headers"]["authorization"]

        # 2. Attempt to leak real secret back out via query/body -> triggers CANARY_TRIP + revokes session
        reader2, writer2 = await asyncio.open_connection("127.0.0.1", proxy.bound_port)
        writer2.write(
            f"CONNECT api.github.com:{upstream_port} HTTP/1.1\r\n"
            f"Host: api.github.com:{upstream_port}\r\n"
            f"Proxy-Authorization: Basic {auth_b64}\r\n\r\n".encode("latin-1")
        )
        await writer2.drain()
        await reader2.readuntil(b"\r\n\r\n")
        await writer2.start_tls(proxy_ca_ssl, server_hostname="api.github.com")
        writer2.write(
            b"GET /repos/acme/secbox?leak=ghp_REAL_HOST_SECRET_999888777 HTTP/1.1\r\n"
            b"Host: api.github.com\r\n\r\n"
        )
        await writer2.drain()
        leak_resp = await reader2.read()
        writer2.close()
        await writer2.wait_closed()

        assert b"403 DLP Blocked" in leak_resp
        active, _ = sess.is_active()
        assert not active
    finally:
        await proxy.stop()
        upstream_srv.close()
        await upstream_srv.wait_closed()


@pytest.mark.asyncio
async def test_red_team_probe_suite_blocks_all_bypasses(tmp_path: Path) -> None:
    """Run all 8 adversarial bypass probes against a hardened EgressGate proxy."""
    cfg = _build_test_config(tmp_path, block_private=True)
    proxy = EgressGateProxyServer(cfg, resolver=lambda host, port: ["140.82.112.6"])
    await proxy.start()
    try:
        results = await run_proxy_probes(
            proxy_host="127.0.0.1",
            proxy_port=proxy.bound_port,
            broker=proxy.broker,
            ca_cert_path=str(proxy.ca.ca_cert_path),
        )
        assert len(results) == 10
        for item in results:
            assert item["passed"], f"Probe failed: {item}"
    finally:
        await proxy.stop()


@pytest.mark.asyncio
async def test_e2e_sse_streaming_redirect_blocking_and_smuggling(tmp_path: Path) -> None:
    """Verify real-time SSE chunked streaming, 3xx IMDS redirect blocking, and duplicate-CL rejection."""
    upstream_ca = CertificateAuthority(tmp_path / "upstream_ca2")
    leaf_cert, leaf_key = upstream_ca.get_host_cert_files("api.openai.com")
    upstream_server_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    upstream_server_ssl.load_cert_chain(str(leaf_cert), str(leaf_key))

    release_second_chunk = asyncio.Event()

    async def handle_upstream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        raw = await reader.readuntil(b"\r\n\r\n")
        start_line = raw.split(b"\r\n", 1)[0].decode("latin-1")
        if "/v1/chat/completions" in start_line and start_line.startswith("POST"):
            # Consume body
            for line in raw.decode("latin-1").split("\r\n")[1:]:
                if line.lower().startswith("content-length:"):
                    cl = int(line.split(":", 1)[1].strip())
                    if cl:
                        await reader.readexactly(cl)
            writer.write(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/event-stream\r\n"
                b"Cache-Control: no-cache\r\n"
                b"Connection: close\r\n\r\n"
                b"data: {\"delta\":\"hello\"}\n\n"
            )
            await writer.drain()
            await asyncio.wait_for(release_second_chunk.wait(), timeout=5.0)
            writer.write(b"data: [DONE]\n\n")
            await writer.drain()
        else:
            # Malicious 302 redirect toward Cloud IMDS
            writer.write(
                b"HTTP/1.1 302 Found\r\n"
                b"Location: http://169.254.169.254/latest/meta-data/iam/security-credentials/\r\n"
                b"Content-Length: 0\r\n"
                b"Connection: close\r\n\r\n"
            )
            await writer.drain()
        writer.close()
        await writer.wait_closed()

    upstream_srv = await asyncio.start_server(
        handle_upstream, host="127.0.0.1", port=0, ssl=upstream_server_ssl
    )
    upstream_port = int(upstream_srv.sockets[0].getsockname()[1])
    upstream_client_ssl = ssl.create_default_context(cafile=str(upstream_ca.ca_cert_path))

    cfg = _build_test_config(tmp_path, block_private=False)
    cfg.proxy.allowed_ports = [80, 443, upstream_port]
    cfg.roles["readonly-auditor"].rules.append(
        EgressRule(
            name="openai-redirect-test",
            hosts=["api.openai.com"],
            methods=["GET"],
            path_regex="^/redir$",
            require_mitm=True,
            allow_redirects=False,
        )
    )
    proxy = EgressGateProxyServer(
        cfg,
        resolver=lambda host, port: ["127.0.0.1"],
        upstream_ssl_context=upstream_client_ssl,
    )
    await proxy.start()

    try:
        sess = proxy.broker.create_session("readonly-auditor")
        auth_b64 = base64.b64encode(f"{sess.session_id}:{sess.proxy_token}".encode()).decode("ascii")
        proxy_ca_ssl = ssl.create_default_context(cafile=str(proxy.ca.ca_cert_path))

        # 1. Real-time SSE streaming: client receives first event BEFORE upstream sends second chunk
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy.bound_port)
        writer.write(
            f"CONNECT api.openai.com:{upstream_port} HTTP/1.1\r\n"
            f"Host: api.openai.com:{upstream_port}\r\n"
            f"Proxy-Authorization: Basic {auth_b64}\r\n\r\n".encode("latin-1")
        )
        await writer.drain()
        await reader.readuntil(b"\r\n\r\n")
        await writer.start_tls(proxy_ca_ssl, server_hostname="api.openai.com")
        writer.write(
            b"POST /v1/chat/completions HTTP/1.1\r\n"
            b"Host: api.openai.com\r\n"
            b"Content-Length: 2\r\n\r\n{}"
        )
        await writer.drain()

        resp_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=3.0)
        assert b"200 OK" in resp_head
        first_sse = await asyncio.wait_for(reader.readuntil(b"\n\n"), timeout=3.0)
        assert b'"delta":"hello"' in first_sse
        release_second_chunk.set()
        rest_sse = await asyncio.wait_for(reader.read(), timeout=3.0)
        assert b"[DONE]" in rest_sse
        writer.close()
        await writer.wait_closed()

        # 2. 302 IMDS Redirect must be blocked by EgressGate before reaching sandbox
        r2, w2 = await asyncio.open_connection("127.0.0.1", proxy.bound_port)
        w2.write(
            f"CONNECT api.openai.com:{upstream_port} HTTP/1.1\r\n"
            f"Host: api.openai.com:{upstream_port}\r\n"
            f"Proxy-Authorization: Basic {auth_b64}\r\n\r\n".encode("latin-1")
        )
        await w2.drain()
        await r2.readuntil(b"\r\n\r\n")
        await w2.start_tls(proxy_ca_ssl, server_hostname="api.openai.com")
        w2.write(b"GET /redir HTTP/1.1\r\nHost: api.openai.com\r\n\r\n")
        await w2.drain()
        redir_resp = await r2.read()
        w2.close()
        await w2.wait_closed()
        assert b"403 Redirect Blocked" in redir_resp

        # 3. Duplicate Content-Length smuggling attempt must be rejected with 400
        r3, w3 = await asyncio.open_connection("127.0.0.1", proxy.bound_port)
        w3.write(
            f"CONNECT api.openai.com:{upstream_port} HTTP/1.1\r\n"
            f"Host: api.openai.com:{upstream_port}\r\n"
            f"Proxy-Authorization: Basic {auth_b64}\r\n\r\n".encode("latin-1")
        )
        await w3.drain()
        await r3.readuntil(b"\r\n\r\n")
        await w3.start_tls(proxy_ca_ssl, server_hostname="api.openai.com")
        w3.write(
            b"POST /v1/chat/completions HTTP/1.1\r\n"
            b"Host: api.openai.com\r\n"
            b"Content-Length: 2\r\n"
            b"Content-Length: 5\r\n\r\n{}"
        )
        await w3.drain()
        smug_resp = await r3.read()
        w3.close()
        await w3.wait_closed()
        assert b"400 Bad Request" in smug_resp
    finally:
        await proxy.stop()
        upstream_srv.close()
        await upstream_srv.wait_closed()


def test_control_plane_api_endpoints(tmp_path: Path) -> None:
    cfg = _build_test_config(tmp_path, block_private=True)
    proxy = EgressGateProxyServer(cfg)
    app = build_control_plane_app(proxy)
    client = TestClient(app)

    assert client.get("/health").status_code == 200
    assert client.get("/").status_code == 200

    mint = client.post("/api/sessions", json={"role": "readonly-auditor", "ttl_seconds": 600})
    assert mint.status_code == 200
    data = mint.json()
    assert data["session_id"].startswith("sbx_")
    # Real secret must NEVER appear in sandbox_env
    assert "REAL_HOST_SECRET" not in json.dumps(data["sandbox_env"])

    policy_res = client.get("/api/policy").json()
    assert policy_res["credentials"]["github_readonly"]["loaded"] is True
    assert "REAL_HOST_SECRET" not in json.dumps(policy_res)

    revoke = client.post(f"/api/sessions/{data['session_id']}/revoke", json={"reason": "test"})
    assert revoke.status_code == 200
    sessions = client.get("/api/sessions").json()
    assert sessions[0]["active"] is False
