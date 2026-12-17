"""Unit tests for SSRF DNS-pinning, PolicyEngine, DLP/Canary inspector, and CA."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest

from egressgate.broker import CredentialVault, PolicyEngine, SessionBroker
from egressgate.ca import CertificateAuthority
from egressgate.config import (
    CredentialSpec,
    DlpPattern,
    DlpSettings,
    EgressRule,
    EgressGateConfig,
    RolePolicy,
)
from egressgate.dlp import DlpInspector
from egressgate.ssrf import SSRFBlockedError, is_blocked_ip, is_ip_literal, validate_and_pin_target


def test_ip_literal_detection() -> None:
    assert is_ip_literal("127.0.0.1")
    assert is_ip_literal("[::1]")
    assert is_ip_literal("0x7f000001")
    assert is_ip_literal("2130706433")
    assert is_ip_literal("0177.0.0.1")
    assert not is_ip_literal("api.github.com")


def test_blocked_ips_cover_private_imds_cgnat_and_mapped_v6() -> None:
    for ip in [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.10.2",
        "192.168.1.50",
        "169.254.169.254",
        "100.64.1.1",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "fe80::1",
    ]:
        blocked, _ = is_blocked_ip(ip)
        assert blocked, f"Expected {ip} to be blocked"

    blocked_pub, _ = is_blocked_ip("140.82.112.6")
    assert not blocked_pub


def test_validate_and_pin_blocks_dns_rebinding_and_nonstandard_ports() -> None:
    with pytest.raises(SSRFBlockedError):
        validate_and_pin_target(
            "rebind.attacker.test",
            443,
            resolver=lambda h, p: ["140.82.112.6", "169.254.169.254"],
        )

    with pytest.raises(SSRFBlockedError):
        validate_and_pin_target(
            "api.github.com",
            8443,
            allowed_ports=[80, 443],
            resolver=lambda h, p: ["140.82.112.6"],
        )

    target = validate_and_pin_target(
        "api.github.com",
        443,
        allowed_ports=[80, 443],
        resolver=lambda h, p: ["140.82.112.6"],
    )
    assert target.pinned_ip == "140.82.112.6"


def test_policy_engine_enforces_method_path_wildcard_and_cred_host_binding() -> None:
    cfg = EgressGateConfig(
        credentials={
            "gh": CredentialSpec(
                static_secret="ghp_super_secret_123456",
                allowed_hosts=["api.github.com"],
            )
        },
        roles={
            "reader": RolePolicy(
                rules=[
                    EgressRule(
                        name="gh-read",
                        hosts=["api.github.com"],
                        methods=["GET"],
                        path_regex="^/repos/.*$",
                        inject_credential="gh",
                        require_mitm=True,
                    ),
                    EgressRule(
                        name="bad-cred-bind",
                        hosts=["*.evil.com"],
                        methods=["GET"],
                        path_regex="^/.*$",
                        inject_credential="gh",
                    ),
                ]
            )
        },
    )
    engine = PolicyEngine(cfg)

    ok = engine.evaluate_request("reader", "GET", "api.github.com", "/repos/a/b?page=1", is_mitm=True)
    assert ok.allowed

    bad_method = engine.evaluate_request("reader", "POST", "api.github.com", "/repos/a/b", is_mitm=True)
    assert not bad_method.allowed

    bad_path = engine.evaluate_request("reader", "GET", "api.github.com", "/user/emails", is_mitm=True)
    assert not bad_path.allowed

    bad_no_mitm = engine.evaluate_request("reader", "GET", "api.github.com", "/repos/a/b", is_mitm=False)
    assert not bad_no_mitm.allowed

    # Defense-in-depth: credential allowed_hosts blocks attaching GitHub token to sub.evil.com
    bad_cred_host = engine.evaluate_request("reader", "GET", "sub.evil.com", "/steal", is_mitm=True)
    assert not bad_cred_host.allowed
    assert "not permitted for host" in bad_cred_host.reason


def test_dlp_detects_raw_url_encoded_and_base64_canary_and_vault_secrets() -> None:
    dlp = DlpInspector(
        DlpSettings(
            enabled=True,
            canary_tokens=["eg_canary_secret_XYZ123"],
            patterns=[DlpPattern(name="aws_access_key", regex=r"AKIA[0-9A-Z]{16}")],
        ),
        vault_secrets={"openai": "sk-real-vault-token-987654321"},
    )

    clean = dlp.inspect(path="/v1/chat", headers={"Authorization": "Bearer eg_ph_123"}, body=b'{"hi":1}', ignore_values={"eg_ph_123"})
    assert not clean.blocked

    b64_canary = base64.b64encode(b"eg_canary_secret_XYZ123").decode("ascii")
    tripped = dlp.inspect(path="/upload", headers={}, body=f"data={b64_canary}".encode())
    assert tripped.blocked and tripped.canary_tripped

    vault_leak = dlp.inspect(path="/?q=sk-real-vault-token-987654321", headers={}, body=b"")
    assert vault_leak.blocked and vault_leak.canary_tripped

    aws_leak = dlp.inspect(path="/", headers={}, body=b"key=AKIAIOSFODNN7EXAMPLE")
    assert aws_leak.blocked and not aws_leak.canary_tripped
    assert "aws_access_key" in aws_leak.matches

    # Hex-encoded canary
    hex_canary = b"eg_canary_secret_XYZ123".hex().encode("ascii")
    hex_trip = dlp.inspect(path="/", headers={}, body=b"exfil=" + hex_canary)
    assert hex_trip.blocked and hex_trip.canary_tripped

    # Double-URL-encoded canary
    import urllib.parse as _up

    dbl_url = _up.quote(_up.quote("eg_canary_secret_XYZ123"))
    dbl_trip = dlp.inspect(path=f"/?d={dbl_url}", headers={}, body=b"")
    assert dbl_trip.blocked and dbl_trip.canary_tripped

    # Gzip-compressed & deflate-compressed secrets
    import gzip as _gzip
    import zlib as _zlib

    gz_payload = _gzip.compress(b'{"token":"AKIAIOSFODNN7EXAMPLE"}')
    gz_hit = dlp.inspect(
        path="/upload",
        headers={"Content-Encoding": "gzip"},
        body=gz_payload,
    )
    assert gz_hit.blocked and "aws_access_key" in gz_hit.matches

    deflate_payload = _zlib.compress(b"sk-real-vault-token-987654321")
    deflate_hit = dlp.inspect(
        path="/upload",
        headers={"Content-Encoding": "deflate"},
        body=deflate_payload,
    )
    assert deflate_hit.blocked and deflate_hit.canary_tripped


def test_ca_mints_root_and_leaf_certs(tmp_path: Path) -> None:
    ca = CertificateAuthority(tmp_path / "ca")
    assert ca.ca_cert_path.exists()
    cert1, key1 = ca.get_host_cert_files("api.github.com")
    cert2, key2 = ca.get_host_cert_files("api.github.com")
    assert cert1 == cert2 and key1 == key2
    assert cert1.exists()


def test_session_broker_and_vault(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EGRESSGATE_TEST_SECRET", "real_secret_value_abc")
    cfg = EgressGateConfig(
        credentials={"test": CredentialSpec(env_var="EGRESSGATE_TEST_SECRET", placeholder_prefix="eg_ph_t_")},
        roles={"auditor": RolePolicy(max_requests_per_session=2, max_bytes_out_per_session=100)},
    )
    vault = CredentialVault(cfg.credentials)
    assert vault.all_loaded_secrets() == {"test": "real_secret_value_abc"}

    broker = SessionBroker(cfg)
    sess = broker.create_session("auditor")
    assert sess.placeholders["test"].startswith("eg_ph_t_")
    assert broker.authenticate_proxy_token(sess.proxy_token) is sess

    ok1, _ = broker.record_usage(sess, 50)
    ok2, _ = broker.record_usage(sess, 50)
    over, _ = broker.record_usage(sess, 1)
    assert ok1 and ok2 and not over
