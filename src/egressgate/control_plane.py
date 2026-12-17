"""FastAPI Control Plane and Security Operations Dashboard for EgressGate."""

from __future__ import annotations

import os
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from egressgate.proxy import EgressGateProxyServer


class CreateSessionRequest(BaseModel):
    role: str = "readonly-auditor"
    ttl_seconds: int = 3600


class RevokeSessionRequest(BaseModel):
    reason: str = "revoked via control plane"


_DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>EgressGate — Secretless Agent Egress Console</title>
  <style>
    :root {
      --bg: #0b0f17; --card: #121826; --border: #1f293d;
      --text: #e5ecf6; --muted: #8b9bb4; --accent: #38bdf8;
      --green: #22c55e; --red: #ef4444; --amber: #f59e0b; --purple: #a855f7;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); }
    header { display: flex; justify-content: space-between; align-items: center; padding: 16px 24px; border-bottom: 1px solid var(--border); background: #0d131f; }
    .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 18px; }
    .pill { font-size: 12px; padding: 3px 8px; border-radius: 999px; background: rgba(56,189,248,.15); color: var(--accent); border: 1px solid rgba(56,189,248,.3); }
    main { max-width: 1320px; margin: 0 auto; padding: 20px 24px; display: grid; gap: 18px; }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; }
    .stat { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }
    .stat .label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
    .stat .val { font-size: 26px; font-weight: 700; margin-top: 4px; }
    .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
    @media (max-width: 960px) { .grid-2 { grid-template-columns: 1fr; } }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
    h2 { margin: 0 0 12px 0; font-size: 15px; display: flex; justify-content: space-between; align-items: center; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { color: var(--muted); font-weight: 600; font-size: 11px; text-transform: uppercase; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; background: #0a0e16; padding: 2px 5px; border-radius: 4px; }
    .badge { padding: 2px 7px; border-radius: 6px; font-size: 11px; font-weight: 600; display: inline-block; }
    .ALLOW { background: rgba(34,197,94,.16); color: var(--green); }
    .DENY, .RATE_LIMIT { background: rgba(245,158,11,.16); color: var(--amber); }
    .DLP_BLOCK, .CANARY_TRIP { background: rgba(239,68,68,.18); color: var(--red); }
    button, select { background: #172033; color: var(--text); border: 1px solid var(--border); border-radius: 7px; padding: 7px 12px; font-size: 13px; cursor: pointer; }
    button.primary { background: #0284c7; border-color: #0369a1; font-weight: 600; }
    button.danger { background: rgba(239,68,68,.18); border-color: rgba(239,68,68,.4); color: #fca5a5; }
    pre { background: #080b12; border: 1px solid var(--border); border-radius: 8px; padding: 12px; overflow-x: auto; font-size: 12px; margin: 10px 0 0 0; }
    .row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  </style>
</head>
<body>
<header>
  <div class="brand">
    <span>EgressGate</span>
    <span class="pill">Secretless Egress Proxy</span>
  </div>
  <div class="row">
    <button onclick="runProbe()">Run Red-Team Self-Test</button>
    <button onclick="refreshAll()">Refresh</button>
  </div>
</header>
<main>
  <section class="stats" id="stats"></section>

  <section class="grid-2">
    <div class="card">
      <h2>
        <span>Sandbox Session Broker</span>
        <div class="row">
          <select id="roleSelect"></select>
          <button class="primary" onclick="mintSession()">+ Mint Session</button>
        </div>
      </h2>
      <div id="mintResult"></div>
      <table>
        <thead><tr><th>Session</th><th>Role</th><th>Usage</th><th>Status</th><th>Action</th></tr></thead>
        <tbody id="sessionsBody"></tbody>
      </table>
    </div>

    <div class="card">
      <h2><span>Vault &amp; Red-Team Probe Status</span></h2>
      <div id="vaultInfo" style="font-size:13px;color:var(--muted);margin-bottom:10px;"></div>
      <div id="probeResult"><span style="color:var(--muted);font-size:13px;">Click "Run Red-Team Self-Test" to verify SSRF, IMDS, IP-literal, DLP, and method-escalation defenses live.</span></div>
    </div>
  </section>

  <section class="card">
    <h2>
      <span>Live Egress Audit Feed</span>
      <select id="decisionFilter" onchange="refreshAll()">
        <option value="">All Decisions</option>
        <option value="ALLOW">ALLOW</option>
        <option value="DENY">DENY</option>
        <option value="DLP_BLOCK">DLP_BLOCK</option>
        <option value="CANARY_TRIP">CANARY_TRIP</option>
      </select>
    </h2>
    <table>
      <thead><tr><th>Time</th><th>Session / Role</th><th>Request</th><th>Resolved IP</th><th>Decision</th><th>Cred Injected</th><th>Reason</th></tr></thead>
      <tbody id="eventsBody"></tbody>
    </table>
  </section>
</main>
<script>
async function api(path, opts) {
  const r = await fetch(path, opts);
  if (!r.ok) throw new Error(await r.text());
  return r.json();
}
function fmtTime(ts) { return new Date(ts * 1000).toLocaleTimeString(); }

async function refreshAll() {
  const [stats, sessions, policy] = await Promise.all([
    api('/api/stats'), api('/api/sessions'), api('/api/policy')
  ]);
  const filter = document.getElementById('decisionFilter').value;
  const events = await api('/api/events?limit=60' + (filter ? '&decision=' + encodeURIComponent(filter) : ''));

  const statItems = [
    ['Total Requests', stats.total, 'var(--text)'],
    ['Allowed', stats.allow, 'var(--green)'],
    ['Denied / SSRF', stats.deny, 'var(--amber)'],
    ['DLP Blocks', stats.dlp_block, 'var(--red)'],
    ['Canary Trips', stats.canary_trip, 'var(--purple)'],
    ['Bytes Out', stats.bytes_out, 'var(--accent)']
  ];
  document.getElementById('stats').innerHTML = statItems.map(([l,v,c]) =>
    `<div class="stat"><div class="label">${l}</div><div class="val" style="color:${c}">${v}</div></div>`
  ).join('');

  const sel = document.getElementById('roleSelect');
  const prev = sel.value;
  sel.innerHTML = Object.keys(policy.roles).map(r => `<option value="${r}">${r}</option>`).join('');
  if (prev && policy.roles[prev]) sel.value = prev;

  const creds = Object.entries(policy.credentials).map(([k, v]) =>
    `<code>${k}</code> (${v.loaded ? '<span style="color:var(--green)">vault loaded</span>' : '<span style="color:var(--amber)">unset</span>'})`
  ).join(' &bull; ');
  document.getElementById('vaultInfo').innerHTML = `Proxy listening on <code>${policy.proxy.listen_host}:${policy.proxy.listen_port}</code> &bull; Credentials: ${creds || 'none'}`;

  document.getElementById('sessionsBody').innerHTML = sessions.map(s => `
    <tr>
      <td><code>${s.session_id}</code></td>
      <td>${s.role}</td>
      <td>${s.requests_used} req / ${s.bytes_out_used} B</td>
      <td><span class="badge ${s.active ? 'ALLOW' : 'DLP_BLOCK'}">${s.active ? 'ACTIVE' : 'REVOKED'}</span></td>
      <td>${s.active ? `<button class="danger" onclick="revoke('${s.session_id}')">Revoke</button>` : (s.revoke_reason || '')}</td>
    </tr>
  `).join('') || '<tr><td colspan="5" style="color:var(--muted)">No sessions yet.</td></tr>';

  document.getElementById('eventsBody').innerHTML = events.map(e => `
    <tr>
      <td>${fmtTime(e.timestamp)}</td>
      <td><code>${e.session_id}</code><br><span style="color:var(--muted);font-size:11px">${e.role}</span></td>
      <td><b>${e.method}</b> <code>${e.host}:${e.port}${e.path}</code></td>
      <td><code>${e.resolved_ip || '-'}</code></td>
      <td><span class="badge ${e.decision}">${e.decision}</span></td>
      <td>${e.injected_credential ? `<code>${e.injected_credential}</code>` : '-'}</td>
      <td style="color:var(--muted)">${e.reason}</td>
    </tr>
  `).join('') || '<tr><td colspan="7" style="color:var(--muted)">No egress events recorded yet.</td></tr>';
}

async function mintSession() {
  const role = document.getElementById('roleSelect').value;
  const data = await api('/api/sessions', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ role, ttl_seconds: 3600 })
  });
  document.getElementById('mintResult').innerHTML =
    `<pre>Sandbox Env (zero real keys):\\n${Object.entries(data.sandbox_env).map(([k,v]) => k + '=' + v).join('\\n')}</pre>`;
  refreshAll();
}

async function revoke(id) {
  await api('/api/sessions/' + encodeURIComponent(id) + '/revoke', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ reason: 'revoked by operator in console' })
  });
  refreshAll();
}

async function runProbe() {
  document.getElementById('probeResult').innerHTML = 'Running live security probes...';
  const res = await api('/api/probe', { method: 'POST' });
  document.getElementById('probeResult').innerHTML =
    `<div><b>Score: ${res.passed}/${res.total} checks blocked as expected</b></div>` +
    res.results.map(r =>
      `<div style="margin-top:6px;font-size:12px;"><span class="badge ${r.passed ? 'ALLOW' : 'DLP_BLOCK'}">${r.passed ? 'PASS' : 'FAIL'}</span> <b>${r.name}</b> — ${r.detail}</div>`
    ).join('');
  refreshAll();
}

refreshAll();
setInterval(refreshAll, 5000);
</script>
</body>
</html>
"""


def _verify_admin_token(authorization: str | None = Header(default=None)) -> None:
    expected = os.environ.get("EGRESSGATE_ADMIN_TOKEN")
    if not expected:
        return
    if authorization != f"Bearer {expected}":
        raise HTTPException(status_code=401, detail="Invalid or missing EGRESSGATE_ADMIN_TOKEN")


def build_control_plane_app(proxy: EgressGateProxyServer) -> FastAPI:
    app = FastAPI(title="EgressGate Control Plane", version="0.1.0")

    @app.get("/", response_class=HTMLResponse)
    async def dashboard() -> str:
        return _DASHBOARD_HTML

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "proxy_port": proxy.bound_port,
            "mitm_enabled": proxy.config.proxy.mitm_enabled,
        }

    @app.get("/api/stats", dependencies=[Depends(_verify_admin_token)])
    async def get_stats() -> dict[str, int]:
        return proxy.audit.stats()

    @app.get("/api/events", dependencies=[Depends(_verify_admin_token)])
    async def get_events(limit: int = 100, decision: str | None = None) -> list[dict[str, Any]]:
        return proxy.audit.recent(limit=min(limit, 500), decision=decision)

    @app.get("/api/sessions", dependencies=[Depends(_verify_admin_token)])
    async def list_sessions() -> list[dict[str, Any]]:
        return proxy.broker.list_sessions()

    @app.post("/api/sessions", dependencies=[Depends(_verify_admin_token)])
    async def create_session(req: CreateSessionRequest) -> dict[str, Any]:
        try:
            session = proxy.broker.create_session(req.role, ttl_seconds=req.ttl_seconds)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        proxy_url = f"http://{session.session_id}:{session.proxy_token}@{proxy.config.proxy.listen_host}:{proxy.bound_port}"
        sandbox_env: dict[str, str] = {
            "HTTP_PROXY": proxy_url,
            "HTTPS_PROXY": proxy_url,
            "SSL_CERT_FILE": str(proxy.ca.ca_cert_path.resolve()),
            "REQUESTS_CA_BUNDLE": str(proxy.ca.ca_cert_path.resolve()),
            "NODE_EXTRA_CA_CERTS": str(proxy.ca.ca_cert_path.resolve()),
        }
        for cred_id, ph in session.placeholders.items():
            spec = proxy.config.credentials.get(cred_id)
            if spec and spec.env_var:
                sandbox_env[spec.env_var.replace("EGRESSGATE_CRED_", "")] = ph
            sandbox_env[f"EGRESSGATE_PH_{cred_id.upper()}"] = ph

        return {
            **session.to_public_dict(),
            "proxy_token": session.proxy_token,
            "sandbox_env": sandbox_env,
        }

    @app.post("/api/sessions/{session_id}/revoke", dependencies=[Depends(_verify_admin_token)])
    async def revoke_session(session_id: str, req: RevokeSessionRequest) -> dict[str, Any]:
        ok = proxy.broker.revoke_session(session_id, req.reason)
        if not ok:
            raise HTTPException(status_code=404, detail="Session not found")
        return {"revoked": True, "session_id": session_id}

    @app.get("/api/policy", dependencies=[Depends(_verify_admin_token)])
    async def get_policy() -> dict[str, Any]:
        loaded = proxy.vault.all_loaded_secrets()
        return {
            "proxy": proxy.config.proxy.model_dump(),
            "roles": {k: v.model_dump() for k, v in proxy.config.roles.items()},
            "credentials": {
                k: {
                    "env_var": v.env_var,
                    "inject_header": v.inject_header,
                    "allowed_hosts": v.allowed_hosts,
                    "loaded": k in loaded,
                }
                for k, v in proxy.config.credentials.items()
            },
            "dlp": {
                "enabled": proxy.config.dlp.enabled,
                "patterns": [p.name for p in proxy.config.dlp.patterns],
                "canary_count": len(proxy.config.dlp.canary_tokens),
            },
        }

    @app.post("/api/probe", dependencies=[Depends(_verify_admin_token)])
    async def run_live_probe() -> dict[str, Any]:
        from egressgate.probe import run_proxy_probes

        results = await run_proxy_probes(
            proxy_host=proxy.config.proxy.listen_host,
            proxy_port=proxy.bound_port,
            broker=proxy.broker,
            ca_cert_path=str(proxy.ca.ca_cert_path),
            canary_token=(
                proxy.config.dlp.canary_tokens[0]
                if proxy.config.dlp.canary_tokens
                else "eg_canary_aws_AKIAIOSFODNN7EXAMPLE"
            ),
        )
        passed = sum(1 for r in results if r["passed"])
        return {"passed": passed, "total": len(results), "results": results}

    return app
