# EgressGate Technical Documentation

Engineering reference for **EgressGate**: threat model, TLS inspection mechanics, DNS-pinning SSRF defense, HTTP request smuggling & redirect controls, DLP engine, and Control Plane API reference.

---

## 1. Threat Model & Design Principles

Inspired by the zero-trust egress architecture of Perplexity SPACE and the network-bypass findings from *Escaping SPACE*, EgressGate assumes the AI agent sandbox is **compromised or untrusted by default** (e.g., via indirect prompt injection, malicious repository hooks, or rogue MCP/package dependencies).

1. **Zero Real Credentials Inside the Sandbox:** API keys (`GITHUB_TOKEN`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`) live only in the host-side `CredentialVault`. Sandboxes hold ephemeral placeholder tokens (`eg_ph_*`) and a session-scoped proxy credential (`eg_sess_*`).
2. **Default-Deny Role-Based Egress:** Every outbound HTTP/HTTPS request must match an active session's role across `host`, `method`, `path_regex`, and `credential.allowed_hosts`.
3. **Host-Side DNS Resolution & IP Pinning:** The proxy never trusts sandbox DNS answers or raw IP addresses. Every hostname is resolved on the host, validated against blocklists, and connected directly by its pinned IP.

---

## 2. Egress Request Pipeline (`src/egressgate/proxy.py`)

Every connection hitting `EgressGateProxyServer` passes through the following ordered security gates:

1. **Proxy Authentication (`_authenticate`):** Extracts `Proxy-Authorization` (`Basic session_id:proxy_token` or `Bearer proxy_token`). Missing, unknown, expired, or revoked sessions are rejected with `407 Proxy Authentication Required`.
2. **SSRF & Port Validation (`src/egressgate/ssrf.py`):**
   - Rejects raw IPv4/IPv6 literals as well as integer (`2130706433`), hex (`0x7f000001`), and octal (`0177.0.0.1`) encodings when `block_ip_literals: true`.
   - Rejects internal hostnames (`localhost`, `localhost.localdomain`, `metadata.google.internal`) and non-allowlisted ports.
   - Resolves DNS on the proxy host and verifies **every** returned IP address is globally routable (blocking loopback, RFC1918, link-local/IMDS `169.254.0.0/16` and `fd00:ec2::/64`, CGNAT `100.64.0.0/10`, multicast, and IPv4-mapped IPv6 addresses).
   - Pins `ValidatedTarget.pinned_ip` so TCP/TLS connects directly to the validated IP (preventing TOCTOU DNS rebinding) while passing `server_hostname` for upstream SNI and certificate verification.
3. **Ephemeral TLS Interception (`src/egressgate/ca.py`):**
   - Generates a local Root CA (`egressgate-ca.crt` / `egressgate-ca.key`) and caches per-host leaf RSA-2048 certificates signed with SAN, SubjectKeyIdentifier (`SKI`), and AuthorityKeyIdentifier (`AKI`) for strict OpenSSL 3.4+ TLS validation.
4. **HTTP/1.1 Framing & Anti-Spoofing Guards:**
   - `_validate_framing_headers()` blocks duplicate `Content-Length`, simultaneous `Content-Length` + `Transfer-Encoding`, malformed `Content-Length`, and non-`chunked` `Transfer-Encoding` with `400 Bad Request`.
   - Verifies inner `Host` headers and absolute request URIs match the `CONNECT` tunnel target host (`403 Forbidden` on mismatch).
5. **Quota & DLP / Canary Inspection (`src/egressgate/dlp.py`, `src/egressgate/broker.py`):**
   - Enforces `max_requests_per_session` and `max_bytes_out_per_session` (`429 Too Many Requests`).
   - Decompresses `Content-Encoding: gzip` / `deflate` (and `\x1f\x8b` payloads) up to a `4 MiB` cap (`_MAX_DECOMPRESSED_BYTES`), generates raw, 2-pass URL-decoded, Base64, URL-safe Base64, and hex representations, and scans against regex patterns, vault secrets, and canary tokens.
   - Any canary or vault-secret hit returns `403 DLP Blocked`, logs `CANARY_TRIP`, and immediately revokes the sandbox session.
6. **Credential Replacement & Streaming Passthrough:**
   - Strips hop-by-hop headers and all session placeholder tokens, injects the host secret header (`Authorization` or `x-api-key`) only if `rule.inject_credential` matches `credential.allowed_hosts`, and streams upstream headers + body chunks (`16 KiB`) in real time (supporting LLM SSE `stream: true`).
   - Upstream `301`/`302`/`303`/`307`/`308` `Location` headers are validated against `allow_redirects`, SSRF rules, and role policy before returning to the sandbox (`403 Redirect Blocked` on violation).

---

## 3. Policy Configuration Schema (`src/egressgate/config.py`)

```yaml
version: "1.0"
proxy:
  listen_host: "127.0.0.1"
  listen_port: 8080
  control_host: "127.0.0.1"
  control_port: 8440
  max_request_bytes: 2097152
  block_ip_literals: true
  block_private_networks: true
  block_non_standard_ports: true
  allowed_ports: [80, 443]
  mitm_enabled: true
```

* **`credentials.<id>`**: Maps `env_var` (or `static_secret`) to `placeholder_prefix`, `inject_header`, `inject_format`, and `allowed_hosts`.
* **`roles.<role>`**: Defines `max_requests_per_session`, `max_bytes_out_per_session`, and ordered `rules` (`hosts`, `methods`, `path_regex`, `inject_credential`, `require_mitm`, `allow_redirects`).

---

## 4. Control Plane REST API (`src/egressgate/control_plane.py`)

When `EGRESSGATE_ADMIN_TOKEN` is set on the host, all `/api/*` endpoints require `Authorization: Bearer <EGRESSGATE_ADMIN_TOKEN>`.

| Method & Path | Purpose |
| :--- | :--- |
| `GET /` | Serves the EgressGate SOC Control Plane HTML console |
| `GET /health` | Returns proxy status, bound port, and `mitm_enabled` flag |
| `GET /api/stats` | Returns aggregate counts (`total`, `allow`, `deny`, `dlp_block`, `canary_trip`, `rate_limit`, `bytes_out`, `bytes_in`) |
| `GET /api/events?limit=100&decision=...` | Returns recent structured audit events from the in-memory ring buffer |
| `GET /api/sessions` | Lists active and revoked sandbox sessions with usage counters |
| `POST /api/sessions` | Mints a new session (`{role, ttl_seconds}`) and returns `sandbox_env` containing only placeholder tokens |
| `POST /api/sessions/{session_id}/revoke` | Immediately revokes an active session (`{reason}`) |
| `GET /api/policy` | Returns proxy, role, DLP config, and credential load status (never exposes secret values) |
| `POST /api/probe` | Executes the 10-point red-team probe suite against the live proxy |

---

## 5. Structured Audit Log Format (`src/egressgate/audit.py`)

Events are appended to `.egressgate/audit.jsonl` with fields:
`timestamp`, `session_id`, `role`, `method`, `host`, `port`, `path`, `resolved_ip`, `decision` (`ALLOW`, `DENY`, `DLP_BLOCK`, `CANARY_TRIP`, `RATE_LIMIT`), `reason`, `rule_name`, `injected_credential`, `status_code`, `bytes_out`, `bytes_in`, `latency_ms`, `dlp_matches`, and `protocol`.
