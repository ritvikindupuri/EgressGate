<p align="center">
  <img src="docs/assets/logo.png" alt="EgressGate Official Icon" width="96" />
</p>

<h1 align="center">EgressGate</h1>

<p align="center">
  <strong>Secretless Egress Proxy, Credential Broker, and Anti-Exfiltration Policy Engine for AI Agent Sandboxes</strong>
</p>

<p align="center">
  <a href="docs/RESULTS.md">Security Results &amp; Probe Scorecard</a> &bull;
  <a href="docs/EgressGate_Technical_Documentation.pdf">Technical Documentation (PDF)</a> &bull;
  <a href="docs/TECHNICAL_DOCUMENTATION.md">Technical Documentation</a> &bull;
  <a href="policy.example.yaml">Example Policy</a> &bull;
  <a href="docker/docker-compose.yml">Docker Compose Isolation</a> &bull;
  <a href="LICENSE">Apache-2.0 License</a>
</p>

---

## Overview

**EgressGate** is an enterprise-ready egress security gateway and credential broker built for organizations running autonomous AI coding agents, MCP servers, and untrusted code inside sandboxes.

Modern AI agents need access to external APIs (such as GitHub, OpenAI, Anthropic, and package registries) to complete real work—yet storing raw API keys or Personal Access Tokens inside an agent's environment means a single indirect prompt injection, malicious repository script, or compromised dependency can exfiltrate those credentials. Inspired by the zero-trust egress architecture of **Perplexity SPACE** and the network-bypass lessons from *Escaping SPACE*, EgressGate eliminates secrets inside the sandbox altogether:

* The sandbox receives **only ephemeral placeholder tokens** (`eg_ph_*`) and a session-scoped proxy credential (`eg_sess_*`).
* All outbound HTTP/HTTPS traffic passes through EgressGate's **external TLS-inspecting proxy** on the trusted host.
* EgressGate enforces **DNS-pinned SSRF protection**, **role-based method/path allowlists**, **HTTP request smuggling & redirect guards**, and **compressed/encoded DLP & canary tripwires**—injecting real host credentials *only* outside the sandbox on explicitly authorized requests.

For verified test outcomes and live red-team probe scores, see **[Security Results & Probe Scorecard](docs/RESULTS.md)**. For protocol internals and REST API schemas, see the **[Technical Documentation](docs/TECHNICAL_DOCUMENTATION.md)**.

---

## Key Features

* **Zero-Secret Sandbox Credential Injection:**
  Real host secrets (`EGRESSGATE_CRED_*`) never enter agent processes or containers. EgressGate issues dummy placeholders (`eg_ph_github_*`, `eg_ph_openai_*`, `eg_ph_anthropic_*`), strips them at the proxy boundary, and injects the real credential only when `host`, `method`, `path_regex`, and `credential.allowed_hosts` all match.
* **DNS-Pinning SSRF & Bypass Prevention:**
  Resolves DNS exclusively on the host proxy, blocks raw IPv4/IPv6 literals as well as integer (`2130706433`), hex (`0x7f000001`), and octal (`0177.0.0.1`) IP encodings, blocks RFC1918, loopback, CGNAT (`100.64.0.0/10`), and Cloud IMDS (`169.254.169.254`), and connects directly to the validated **pinned IP** to defeat DNS rebinding.
* **HTTP/1.1 Framing, Anti-Spoofing & Redirect Guards:**
  Rejects CL.TE / TE.CL HTTP request smuggling (duplicate `Content-Length` or ambiguous `Content-Length` + `Transfer-Encoding`), prevents `Host`-header spoofing inside `CONNECT` tunnels, and blocks upstream `301`/`302`/`303`/`307`/`308` redirects targeting cross-origin, SSRF, or policy-denied destinations.
* **Outbound DLP & Canary Auto-Revocation:**
  Inspects outbound paths, headers, and bodies across raw, two-pass URL-decoded, Base64, URL-safe Base64, hex, and bounded **gzip / deflate** decompressed views. Detecting a canary token or host vault secret immediately blocks the request (`403`), logs `CANARY_TRIP`, and **auto-revokes** the sandbox session.
* **Real-Time SSE & Streaming Passthrough:**
  Flushes response headers immediately and streams `16 KiB` chunks directly to the sandbox without waiting for EOF, preserving low-latency Server-Sent Events (`stream: true`) for LLM and MCP clients.
* **Role-Based Quotas, SOC Control Plane & Automated Red-Team Probes:**
  Enforces per-session request and egress byte budgets (`429`), records structured JSONL audit logs (`.egressgate/audit.jsonl`), serves a live dark-mode Security Operations Console (`:8440`), and includes a 10-point built-in adversarial verification suite (`egressgate probe`).

---

## System Architecture

<p align="center">
  <img src="docs/assets/architecture.png" alt="EgressGate Secretless Egress Proxy & Credential Broker Architecture" width="100%" />
</p>

<p align="center">
  <em><strong>Figure 1: EgressGate Secretless Egress Proxy &amp; Credential Broker Architecture</strong></em>
</p>

### Step-by-Step Architecture Flow

1. **`1` Placeholder Egress Request (`Sandbox -> Proxy`):** The isolated AI agent holds zero real credentials and routes all HTTP/HTTPS traffic—using its session proxy token, placeholder API tokens, and EgressGate's Root CA certificate—to the external EgressGate TLS Egress Proxy.
2. **`2` TLS Inspection, Smuggling & Policy Evaluation (`Proxy -> Policy Engine`):** EgressGate authenticates the session (`Proxy-Authorization`), dynamically issues a host-specific leaf TLS certificate to inspect HTTPS payloads, rejects malformed/smuggled framing or spoofed `Host` headers, and evaluates the request against the session role's `host`, `method`, `path_regex`, and quota rules.
3. **`3` Host-Only Secret Injection (`Policy Engine <-> Credential Vault`):** Only when a rule explicitly authorizes credential injection and the destination matches the credential's `allowed_hosts` scope does EgressGate strip the placeholder token and retrieve the real credential from the host-only vault.
4. **`4` DNS-Pinned Upstream Forwarding & Streaming (`Gateway -> Approved APIs`):** EgressGate resolves the destination domain on the host, validates all returned IPs against private/IMDS blocklists, connects directly to the pinned public IP, checks any `3xx` `Location` redirects against policy, and streams response chunks (including SSE) back to the sandbox.
5. **`5` Block & Auto-Revoke on Violation (`Gateway -> Blocked Egress`):** Any attempt to reach Cloud IMDS (`169.254.169.254`), localhost/RFC1918 networks, obfuscated IP literals, disallowed domains, disallowed HTTP methods, or exfiltrate canary/vault secrets (raw, Base64, hex, URL-encoded, or gzip/deflate-compressed) is blocked at the boundary; canary or vault-secret hits immediately revoke the session.
6. **`6` Live Audit Telemetry & Session Control (`Gateway -> Control Plane`):** Every `ALLOW`, `DENY`, `DLP_BLOCK`, `CANARY_TRIP`, and `RATE_LIMIT` decision is streamed to the structured JSONL audit log and displayed in the Control Plane Console, where security teams mint/revoke sessions and run live red-team probes.

---

## Tech Stack

| Layer | Technologies & Standards |
| :--- | :--- |
| **Runtime & CLI** | Python 3.11+, `asyncio`, Typer, Rich |
| **TLS & Cryptography** | `cryptography` (X.509 Root CA & ephemeral SAN/SKI/AKI leaf certificates), Python `ssl` (TLS 1.2+) |
| **Policy & Validation** | Pydantic v2, PyYAML (`policy.yaml`), `ipaddress` / host DNS pinning |
| **Control Plane & Web UI** | FastAPI, Uvicorn, HTML5/CSS/JavaScript SOC Console |
| **Container Isolation** | Docker Engine, `docker-compose` (`internal: true` network, `--cap-drop=ALL`, `no-new-privileges`) |
| **Testing & Quality** | `pytest`, `pytest-asyncio`, `httpx` / FastAPI `TestClient`, Ruff |

---

## Setup Instructions

### Option A: Local / Host Installation (Recommended for Development & Testing)

#### 1. Clone and install EgressGate

```bash
git clone <your-repo-url> egressgate
cd egressgate
pip install -e ".[dev]"
```

#### 2. Initialize policy and the local Root CA

```bash
egressgate init
```

This creates `policy.yaml` (from [`policy.example.yaml`](policy.example.yaml)) and generates your Root CA certificate at `.egressgate/ca/egressgate-ca.crt`.

#### 3. Export real credentials on the **host** only

```bash
# Linux / macOS
export EGRESSGATE_CRED_GITHUB_TOKEN="ghp_your_real_github_token"
export EGRESSGATE_CRED_OPENAI_KEY="sk-your_real_openai_key"
export EGRESSGATE_CRED_ANTHROPIC_KEY="sk-ant-your_real_anthropic_key"
export EGRESSGATE_ADMIN_TOKEN="replace-with-strong-admin-token"
```

```powershell
# Windows PowerShell
$env:EGRESSGATE_CRED_GITHUB_TOKEN="ghp_your_real_github_token"
$env:EGRESSGATE_CRED_OPENAI_KEY="sk-your_real_openai_key"
$env:EGRESSGATE_CRED_ANTHROPIC_KEY="sk-ant-your_real_anthropic_key"
$env:EGRESSGATE_ADMIN_TOKEN="replace-with-strong-admin-token"
```

#### 4. Verify your installation with the Red-Team Probe Suite

```bash
egressgate probe --policy policy.yaml
```

All 10 security probes should report **`PASS`**. See **[Security Results & Probe Scorecard](docs/RESULTS.md)** for full probe definitions.

#### 5. Start the Egress Proxy and SOC Control Plane

```bash
egressgate serve --policy policy.yaml
```

* **Egress Proxy:** `http://127.0.0.1:8080`
* **SOC Control Plane UI:** `http://127.0.0.1:8440`

---

### Option B: Hardened Two-Network Docker Compose Deployment

For strict OS-level enforcement where the agent container has **no direct internet route** (`internal: true`) and cannot bypass the proxy using raw sockets or custom DNS:

```bash
cd docker
export EGRESSGATE_CRED_GITHUB_TOKEN="ghp_your_real_github_token"
export EGRESSGATE_CRED_OPENAI_KEY="sk-your_real_openai_key"
export EGRESSGATE_ADMIN_TOKEN="replace-with-strong-admin-token"
docker compose up --build -d
```

---

## Usage Guide

### 1. Walkthrough: Using the SOC Control Plane Console (`http://127.0.0.1:8440`)

1. **Open the Console:** Start EgressGate with `egressgate serve --policy policy.yaml` and navigate to **`http://127.0.0.1:8440`** in your browser.
2. **Inspect Top Telemetry Cards:** View real-time counters across the header bar: **Total Requests**, **Allowed**, **Denied / SSRF**, **DLP Blocks**, **Canary Trips**, and **Bytes Out**.
3. **Check Vault & Proxy Readiness:** In the **Vault & Red-Team Probe Status** panel (top-right), verify the active proxy address (`127.0.0.1:8080`) and confirm each configured credential shows **`vault loaded`** (green) rather than `unset` (amber).
4. **Mint a Secretless Sandbox Session:**
   * Locate the **Sandbox Session Broker** card (top-left).
   * Click the role dropdown and select a least-privilege role (for example, `readonly-auditor`, `triage-responder`, or `airgapped-local`).
   * Click **`+ Mint Session`**.
   * Copy the generated **`Sandbox Env (zero real keys)`** block (`HTTP_PROXY`, `HTTPS_PROXY`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, and `eg_ph_*` placeholder tokens) into your sandbox or container environment.
5. **Run the Live Red-Team Self-Test:**
   * Click **`Run Red-Team Self-Test`** in the top-right header bar.
   * Wait ~1–2 seconds for the **Score: 10/10 checks blocked as expected** summary to appear inside **Vault & Red-Team Probe Status**, listing each `PASS` badge.
6. **Monitor & Filter Live Egress Traffic:**
   * Scroll to the **Live Egress Audit Feed** table at the bottom.
   * Use the **`All Decisions`** dropdown filter (`ALLOW`, `DENY`, `DLP_BLOCK`, `CANARY_TRIP`) to isolate blocked SSRF/smuggling attempts or secret-leak alerts, inspecting `Session / Role`, `Request`, `Resolved IP`, `Cred Injected`, and `Reason`.
   * Click **`Refresh`** in the header anytime (the console also auto-refreshes every 5 seconds).
7. **Trigger the Session Kill Switch:**
   * If an agent behaves suspiciously in **Sandbox Session Broker**, click the red **`Revoke`** button on its row. The session badge switches from `ACTIVE` to `REVOKED`, and all subsequent requests using that token are immediately blocked.

---

### 2. Walkthrough: Running Secretless Commands via CLI (`egressgate exec`)

Launch any local agent, script, or tool inside an ephemeral EgressGate-protected session:

```bash
egressgate exec --policy policy.yaml --role readonly-auditor -- python my_agent.py
```

**What happens step-by-step:**
1. EgressGate starts an ephemeral proxy on an auto-selected loopback port (`127.0.0.1:<port>`).
2. EgressGate mints a short-lived session (`sbx_*`) bound to `readonly-auditor`.
3. EgressGate **strips all `EGRESSGATE_CRED_*` and configured credential env vars** from the child process environment.
4. EgressGate injects `HTTP_PROXY`, `HTTPS_PROXY`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `EGRESSGATE_SESSION_ID`, and placeholder variables (`GITHUB_TOKEN=eg_ph_github_...`, `OPENAI_KEY=eg_ph_openai_...`).
5. When `my_agent.py` exits, EgressGate prints the egress summary (`total`, `allow`, `deny`, `dlp`, `canary`) and shuts down the ephemeral proxy.

---

### 3. Walkthrough: Hardened Docker Container Launch (`egressgate docker-cmd`)

Generate a hardened `docker run` command with all Linux capabilities dropped (`--cap-drop=ALL`), privilege escalation disabled (`--security-opt=no-new-privileges:true`), PID limits (`--pids-limit=256`), read-only CA mount, and proxy routing:

```bash
egressgate docker-cmd --policy policy.yaml --role readonly-auditor --proxy-port 8080 --image python:3.12-slim
```

Copy and execute the printed `docker run ...` command to drop into a secretless container backed by your running EgressGate proxy.

---

### 4. Walkthrough: Customizing Roles, Rules, and DLP (`policy.yaml`)

Edit `policy.yaml` to enforce least-privilege egress per agent persona:

* **Add a credential binding (`credentials:`):** Specify `env_var`, `placeholder_prefix`, `inject_header`, `inject_format`, and strict `allowed_hosts` so credentials can never be injected toward unintended domains.
* **Define a role (`roles:`):** Set `max_requests_per_session`, `max_bytes_out_per_session`, and list `rules` with `hosts` (exact or `*.domain.com`), `methods`, `path_regex`, `inject_credential`, `require_mitm: true`, and `allow_redirects: false`.
* **Add DLP patterns & canary tokens (`dlp:`):** Register organization-specific secret regexes and honeypot `canary_tokens` that automatically trigger `CANARY_TRIP` and revoke compromised sessions.

---

### 5. Walkthrough: Running Tests & Exporting Probe JSON

```bash
# Run the full automated unit & E2E test suite
pytest -v tests/

# Output machine-readable probe results for CI/CD gates
egressgate probe --policy policy.yaml --json
```

---

## Documentation & Results

* **[Security Results & Probe Scorecard (`docs/RESULTS.md`)](docs/RESULTS.md):** Full results table for all 10 live red-team probes, all 11 unit/E2E TLS MITM & streaming tests, and `egressgate exec` secret-stripping verification.
* **[Technical Documentation PDF (`docs/EgressGate_Technical_Documentation.pdf`)](docs/EgressGate_Technical_Documentation.pdf):** Polished technical documentation covering the system architecture, request pipeline, credential brokering, SSRF and TLS controls, DLP, control plane, and verification.
* **[Technical Documentation (`docs/TECHNICAL_DOCUMENTATION.md`)](docs/TECHNICAL_DOCUMENTATION.md):** Threat model, 6-stage egress pipeline internals, policy schema reference, Control Plane REST API specification, and JSONL audit log schema.

---

## License

Licensed under the [Apache-2.0 License](LICENSE).
