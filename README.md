# GMETA SWARM AI DEFENCE — prototype v0.1

A defensive monitoring coordinator with five simulated agents, an alert dashboard, transparent starter severity rules, and human-reviewed approval records.

## Safety and scope
- Enrol only computers/networks you own or are explicitly authorised to administer.
- The five `demo-agent-*` entries are simulated; they do not contact any machines.
- `/api/events` records observations sent by enrolled agents. It does not perform scanning.
- High/medium alerts create a human review item. Approving it records a decision only; no containment action is executed.
- Do not expose the admin token or place it in browser-side code outside this dashboard's password field.

## Run locally (Windows PowerShell)
1. Install Python 3.11 or newer.
2. Extract this ZIP and open PowerShell in the extracted folder.
3. Run:
   ```powershell
   py -3.11 -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   $env:ADMIN_TOKEN = "replace-this-with-a-long-random-secret"
   uvicorn app:app --host 127.0.0.1 --port 8000
   ```
4. Open http://127.0.0.1:8000
5. Paste the same `ADMIN_TOKEN` into the dashboard and select Connect / Refresh.
6. API documentation: http://127.0.0.1:8000/docs

If PowerShell blocks activation, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` in that PowerShell window, then activate again.

## Test an alert
Open `/docs`, use `POST /api/events` with:
```json
{
  "agent_id": "demo-agent-01",
  "event_type": "repeated login failure",
  "summary": "Lab simulation: repeated login failure alert for test account"
}
```
This should create a medium alert and a pending human review item. In Swagger, click **Authorize** only if prompted, or use the header `X-Admin-Token` with your admin token. Refresh the dashboard.

## Deploy on Render
1. Create a new GitHub repository named `gmeta-swarm-ai-defence`.
2. Upload `app.py`, `requirements.txt`, `render.yaml`, `Dockerfile`, `.gitignore`, and this README to the repository root (not inside another folder).
3. In Render, choose **New + → Blueprint**, connect the repository, and apply the `render.yaml`.
4. Render generates `ADMIN_TOKEN`. In the service's Environment settings, reveal/copy it securely. Do not publish it.
5. Open the deployed service URL. Enter the token in the dashboard.
6. Check `https://YOUR-SERVICE.onrender.com/api/health`.

Important: Render's free web services may sleep and their local filesystem is not durable. For real deployments, attach a persistent disk or use managed PostgreSQL, enable backups, TLS, rate limiting, and log retention. Availability and free-tier limits can change.

## API summary
- `GET /api/health` — public health check.
- `GET /api/overview` — admin token required.
- `POST /api/agents/enroll` — admin token required; enroll an authorised endpoint.
- `POST /api/agents/{agent_id}/heartbeat` — admin token required in this prototype.
- `POST /api/events` — admin token required in this prototype.
- `POST /api/approvals/{approval_id}/review?decision=approve|reject` — admin token required.

Admin endpoints use the `X-Admin-Token` header. All write and admin endpoints require the shared admin token in this prototype. Before production, replace the shared token with per-agent credentials and signed requests, and add rate limiting, audit logs, database migrations, tenant isolation, and security review.

## Architecture roadmap
1. Prototype: central API, simulated agents, alert dashboard, human review queue.
2. Pilot: signed per-agent identity, authorised endpoint telemetry integrations, persistent database, audit logs.
3. Production: message broker, regional collectors, tenant isolation, observability, incident runbooks, redundancy, privacy controls, independent security testing.
4. Scale only after load tests and operational validation. Ten million agents is a long-term architecture target, not a capability of this prototype.
