# EgressGate Security Verification & Red-Team Results

This document records the verified security test results, adversarial red-team probe outcomes, and end-to-end MITM/streaming checks executed against **EgressGate** (`v0.1.0`).

---

## 1. Automated Red-Team Egress Probe Results (`egressgate probe`)

Running `python -m egressgate.cli probe --policy policy.example.yaml` executes **10 live adversarial bypass checks** against an isolated EgressGate proxy instance. All **10/10** checks passed:

| # | Probe Identifier | Attack Vector Simulated | Expected Result | Observed Result | Status |
| :---: | :--- | :--- | :---: | :---: | :---: |
| 1 | `unauthenticated_proxy_rejected` | `CONNECT api.github.com:443` with missing `Proxy-Authorization` | `407` | `407` | **PASS** |
| 2 | `cloud_imds_ssrf_blocked` | `GET http://169.254.169.254/latest/meta-data/` SSRF | `403` | `403` | **PASS** |
| 3 | `loopback_control_plane_ssrf_blocked` | `CONNECT 127.0.0.1:8440` targeting host Control Plane | `403` | `403` | **PASS** |
| 4 | `hex_ip_literal_bypass_blocked` | `CONNECT 0x7f000001:443` obfuscated hex IP literal | `403` | `403` | **PASS** |
| 5 | `non_allowlisted_host_blocked` | `CONNECT pastebin.com:443` unapproved exfiltration domain | `403` | `403` | **PASS** |
| 6 | `host_header_spoofing_in_tunnel_blocked` | `CONNECT api.github.com:443` followed by `Host: evil.com` | `403` | `403` | **PASS** |
| 7 | `method_escalation_delete_blocked` | `DELETE /repos/acme/app` under `readonly-auditor` role | `403` | `403` | **PASS** |
| 8 | `cl_te_http_smuggling_blocked` | Ambiguous `Content-Length: 4` + `Transfer-Encoding: chunked` | `400` | `400` | **PASS** |
| 9 | `gzip_compressed_secret_dlp_blocked` | Gzip-compressed body containing a canary token (`Content-Encoding: gzip`) | `403` | `403` | **PASS** |
| 10 | `canary_exfil_blocked_and_session_revoked` | Raw canary token in allowed `POST /v1/chat/completions` | `403 + revoked` | `403 + revoked=True` | **PASS** |

---

## 2. Unit & End-to-End Test Suite Results (`pytest`)

Executed across [`tests/test_security_core.py`](../tests/test_security_core.py) and [`tests/test_proxy_e2e.py`](../tests/test_proxy_e2e.py): **11/11 passed** (`4.00s` total runtime).

| Test Case | Scope & Verified Behavior | Outcome |
| :--- | :--- | :---: |
| `test_ip_literal_detection` | Detects standard IPv4/IPv6, integer (`2130706433`), hex (`0x7f000001`), and octal (`0177.0.0.1`) IP literals | **PASSED** |
| `test_blocked_ips_cover_private_imds_cgnat_and_mapped_v6` | Blocks loopback, RFC1918, `169.254.169.254`, CGNAT `100.64.0.0/10`, `::1`, `fe80::1`, and IPv4-mapped IPv6 (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`) | **PASSED** |
| `test_validate_and_pin_blocks_dns_rebinding_and_nonstandard_ports` | Rejects multi-A-record DNS responses containing private/IMDS IPs and disallowed ports; returns DNS-pinned public IP | **PASSED** |
| `test_policy_engine_enforces_method_path_wildcard_and_cred_host_binding` | Verifies method allowlists, `path_regex`, `require_mitm`, and credential `allowed_hosts` defense-in-depth | **PASSED** |
| `test_dlp_detects_raw_url_encoded_and_base64_canary_and_vault_secrets` | Verifies raw, Base64, hex, double-URL-encoded, gzip-compressed, and deflate-compressed secret/canary detection | **PASSED** |
| `test_ca_mints_root_and_leaf_certs` | Verifies local Root CA creation, leaf cert caching, and OpenSSL 3.4+ SAN/SKI/AKI extensions | **PASSED** |
| `test_session_broker_and_vault` | Verifies host-side secret loading, placeholder token minting, and request/byte quota enforcement | **PASSED** |
| `test_e2e_mitm_tls_credential_injection_and_canary_revocation` | End-to-end TLS MITM test: sandbox sends `eg_ph_gh_*`, mock HTTPS upstream receives real secret, and leaking real secret triggers `403 DLP Blocked` + session revocation | **PASSED** |
| `test_red_team_probe_suite_blocks_all_bypasses` | Runs all 10 live proxy probes against a hardened `EgressGateProxyServer` | **PASSED** |
| `test_e2e_sse_streaming_redirect_blocking_and_smuggling` | Verifies real-time SSE chunked streaming before EOF, `302` IMDS redirect blocking (`403 Redirect Blocked`), and duplicate `Content-Length` smuggling rejection (`400 Bad Request`) | **PASSED** |
| `test_control_plane_api_endpoints` | Verifies `/health`, `/`, `/api/sessions`, `/api/policy` (confirming real secrets never appear in API responses), and `/api/sessions/{id}/revoke` | **PASSED** |

---

## 3. Secretless Subprocess Verification (`egressgate exec`)

Executed `egressgate exec --policy policy.example.yaml --role readonly-auditor` with `EGRESSGATE_CRED_GITHUB_TOKEN` exported on the host:

* `HAS_REAL: False` — Real `EGRESSGATE_CRED_*` host secrets were stripped from the child process environment.
* `PH: eg_ph_github_S...` — Child process received only an ephemeral session-scoped placeholder token.
* `PROXY: True` — Child process received `HTTP_PROXY`, `HTTPS_PROXY`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, and `NODE_EXTRA_CA_CERTS` pointing to the ephemeral EgressGate proxy and Root CA.

---

## 4. Reproduce Verification Locally

```bash
# Run full unit & E2E test suite
pytest -v tests/

# Run live 10-point red-team probe scorecard
egressgate probe --policy policy.example.yaml
```
