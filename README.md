# Bulkhead

**Bulkhead is a security and governance layer for AI agents and MCP-based systems.** It gives operators one place to register agent identities, approve trusted MCP servers and tool manifests, enforce least-privilege access, inspect policy decisions, and maintain an audit trail.

Bulkhead is a working security-focused application and demonstration environment—not a claim that arbitrary agent behavior is safe. Every upstream server and tool must be explicitly trusted, and production deployment requires additional infrastructure controls.

![Bulkhead Overview page](docs/images/bulkhead-overview.png)

## What Bulkhead does

- **Agent identity:** register agents, issue and rotate one-time credentials, and assign tool permissions.
- **Trusted upstream registry:** bind calls to administrator-registered MCP server IDs instead of caller-provided URLs.
- **Manifest integrity:** hash tool names, descriptions, input schemas, and upstream identity together; quarantine changed or unbound manifests until explicit approval.
- **Gateway enforcement:** authenticate the agent, verify session ownership and upstream state, validate manifests, enforce permissions and information-flow policies, then forward only allowed calls.
- **Approval and emergency controls:** require explicit administrator actions for manifest approval, revocation, reapproval, and emergency disable.
- **Information-flow controls:** track `PUBLIC`, `PRIVATE`, `UNTRUSTED`, and `SENSITIVE` session labels; sensitive external transfers can require human review or be denied by policy.
- **Accountability:** store tool-call decisions and approval transitions in a hash-chained audit log, with an endpoint to verify the chain.
- **Operations:** expose Prometheus metrics, controlled replay/evaluation endpoints, and a React operator dashboard.

## How it works

```mermaid
flowchart LR
    Operator[Administrator] -->|JWT| UI[React dashboard]
    Agent[AI agent] -->|Agent token + tool request| API[FastAPI gateway]
    UI --> API
    API --> Identity[Agent and session checks]
    Identity --> Registry[Approved upstream registry]
    Registry --> Manifest[Server-bound manifest verification]
    Manifest --> Policy[Permission, approval, and information-flow policy]
    Policy -->|Allow only| Transport[Identity-pinned MCP transport]
    Transport --> MCP[Registered MCP server]
    API --> DB[(SQLite / PostgreSQL)]
    Identity --> DB
    Registry --> DB
    Manifest --> DB
    Policy --> DB
    API --> Audit[Hash-chained audit records]
    Audit --> DB
```

### Gateway decision sequence

For each MCP tool call, Bulkhead:

1. Authenticates the dashboard request and the agent credential.
2. Checks that the session belongs to the calling agent.
3. Loads the registered server by `server_id` and requires its status to be approved.
4. Resolves the endpoint from that server record; arbitrary `upstream_url` overrides are rejected.
5. Connects through the secure transport, verifies upstream identity, and obtains the current tool manifest.
6. Recomputes the deterministic hash bound to server ID, canonical endpoint, server fingerprint, and tool content. A mismatch quarantines the manifest.
7. Separately checks manifest approval, agent permission, call-bound human approval where applicable, and information-flow policy.
8. Forwards only an allowed request and records the security decision.

An approved manifest does **not** grant every agent permission to use that tool. Manifest trust and agent authorization are distinct checks.

## Upstream trust and security model

- Server registration and approval are administrator-controlled. A newly registered server is pending; approving a server does not approve any of its tools.
- Production upstreams must use HTTPS and a SHA-256 leaf-certificate fingerprint verified out of band. Changed endpoints or fingerprints return a server to pending and quarantine its manifests.
- DNS answers are validated at connection time and the transport connects directly to a vetted address. Redirects, unsupported transports, endpoint escapes, and unsafe private, loopback, link-local, reserved, or metadata destinations are rejected.
- The development-only private/loopback exception requires all of: `APP_ENV=development`, `ALLOW_PRIVATE_MCP_DEVELOPMENT=true`, and the server's `allow_private_development` option. HTTP development fingerprints identify local configuration; they are not cryptographic proof of a server.
- Upstream authentication secrets are referenced through configuration and are not stored in the server registry. The current resolver reads `BULKHEAD_MCP_AUTH_<REFERENCE>` from the backend environment.
- Application-level checks are defense in depth. Production deployments must also restrict API-container egress, protect metadata services, manage secrets, and secure administrator credentials.

See [docs/security-model.md](docs/security-model.md), [docs/threat-model.md](docs/threat-model.md), and [docs/architecture.md](docs/architecture.md) for design details and remaining limitations.

## Application features

| Area | What it provides |
| --- | --- |
| Overview | Product introduction and explanation of Bulkhead's security model |
| Agent Registry | Agent records, tool permissions, one-time credential display, and credential rotation |
| MCP Gateway | Registered-server tool discovery and authenticated tool-call forwarding |
| Upstream Servers | Administrator-controlled registration, identity verification, approval, reconfiguration, and disable |
| Tool Registry | Server-scoped manifest inspection, approval, revocation, and emergency disable |
| Approval History | Immutable manifest transition history with administrator, reason, and hashes |
| Security Policies | Permission, taint, and manifest-policy summaries |
| Approval Center | Review pending human approvals for sensitive actions |
| Audit Logs | Inspect audit records and verify the hash chain |
| Session Explorer | Review session labels and recorded tool-call trajectories |
| Replay Engine | Replay recorded metadata as a simulation; it does not call upstream tools |
| Security Evaluation | Run local policy scenarios and report measured results, not external benchmarks |
| A2A | Publish agent cards and record permission-controlled communication decisions; this is not a full A2A transport implementation |

The bundled demo MCP server exposes `public_lookup`, `private_lookup`, and `external_send`. Its `external_send` handler is simulated; do not assume arbitrary registered upstream tools have no external side effects.

## Architecture and technology

| Layer | Technology |
| --- | --- |
| Dashboard | React 18, TypeScript, Vite, Lucide icons |
| API | Python 3.12+, FastAPI, Pydantic |
| Persistence | SQLAlchemy; SQLite for local development and PostgreSQL in Docker Compose |
| MCP client | Official Python MCP SDK with a custom identity-pinning HTTP transport |
| Policy | OPA/Rego when available, with a local fallback decision path |
| Observability | Prometheus metrics; Prometheus and Grafana are included in Compose |
| Supporting services | Redis is provisioned in Compose for future coordination; the current gateway state is persisted in the database |

### Source layout

```text
backend/
  app/
    api/          FastAPI routes (auth, agents, gateway, manifests, upstreams, audit, ...)
    core/         configuration, database setup, authentication, observability
    mcp/          demo server, MCP proxy, secure outbound transport
    models/       SQLAlchemy persistence models
    schemas/      API request/response schemas
    services/     manifest, policy, taint, registry, replay, and audit services
  tests/          Pytest API and transport-security tests
frontend/
  src/            React application, API client, and page-scoped styles
docs/             Architecture, API, threat, and security-model documentation
infrastructure/   OPA policies, Prometheus configuration, and Grafana provisioning
docker-compose.yml
```

## Getting started

### Requirements

- Python 3.12 or newer
- Node.js 20 or newer and npm
- Docker Compose v2 for the containerized setup

### Local development on Windows

Use separate terminals for the demo upstream, API, and dashboard.

**1. Install backend dependencies and start the API**

```powershell
cd backend
py -3.13 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[test]"
$env:APP_ENV = "development"
$env:ALLOW_PRIVATE_MCP_DEVELOPMENT = "true" # local demo only; never use in production
uvicorn app.main:app --reload --port 8000
```

The default database is `backend/bulkhead.db`. On a fresh database, the application seeds a development administrator:

- Email: `admin@example.com`
- Password: `admin123`

These are demonstration credentials only. Replace them and set a strong `JWT_SECRET` before any shared or production deployment.

**2. Start the bundled MCP demo server**

```powershell
cd backend
.venv\Scripts\Activate.ps1
python -m app.mcp.upstream
```

**3. Start the dashboard**

```powershell
cd frontend
npm ci
npm run dev
```

Open [http://localhost:5173](http://localhost:5173). The API documentation is available at [http://localhost:8000/docs](http://localhost:8000/docs).

**4. Register and approve the demo tools**

1. Sign in as the development administrator.
2. In **Upstream Servers**, register `http://127.0.0.1:8010/mcp` and enable the per-server private-development option.
3. Verify and explicitly approve the server. Server approval does not approve tools.
4. In **Tool Registry**, discover tools, inspect the current server-bound manifest, and explicitly approve only the tools you intend to use.
5. In **Agent Registry**, create an agent with narrowly scoped permissions and copy its one-time credential. Rotate the credential if it is lost.
6. In **MCP Gateway**, provide the agent credential, select the registered server, and submit a tool call.

### Docker Compose

From the project root:

```powershell
docker compose up --build
```

Compose starts the frontend, API, PostgreSQL, Redis, OPA, the bundled MCP server, Prometheus, and Grafana. Register the demo MCP endpoint as `http://mcp-demo:8010/mcp`; enable the per-server private-development option. Compose enables the application-wide development exception, which is intentionally unsuitable for production.

| Service | Local address |
| --- | --- |
| Dashboard | [http://localhost:5173](http://localhost:5173) |
| API | [http://localhost:8000](http://localhost:8000) |
| OpenAPI docs | [http://localhost:8000/docs](http://localhost:8000/docs) |
| Prometheus | [http://localhost:9090](http://localhost:9090) |
| Grafana | [http://localhost:3000](http://localhost:3000) |

Compose credentials and secrets are development defaults. Replace them before any non-local deployment; do not expose the demo setup as-is.

## API overview

The API is versioned under `/api/v1`. Important routes include:

| Route | Purpose |
| --- | --- |
| `POST /auth/login` | Authenticate a dashboard user |
| `GET/POST /agents` | List or register agents; registration returns a one-time agent token |
| `POST /agents/{agent_id}/credential/rotate` | Revoke the current agent token and issue a new one |
| `/upstream-servers` | Register, verify, approve, modify, list, or disable upstream servers |
| `GET /gateway/tools?server_id=...` | Discover tools from an approved registered server |
| `POST /gateway/tools/call` | Execute a tool call after gateway security checks |
| `/manifests/{server_id}/{tool_name}/...` | Approve, revoke, or emergency-disable a server-scoped tool manifest |
| `/manifests/history` | Inspect immutable manifest transition history |
| `/approvals` | Review pending human approvals |
| `/audit/records`, `/audit/verify` | Inspect and validate the audit chain |
| `/sessions` | Inspect sessions and recorded tool-call trajectories |
| `/replay` and `/evaluations` | Run local simulation and policy-evaluation workflows |
| `/a2a` | Manage agent cards and record authorization decisions |
| `/metrics` | Expose Prometheus metrics |

Gateway calls require both `Authorization: Bearer <dashboard-JWT>` and `X-Agent-Token: <agent-token>`. The JSON body includes `agent_id`, `session_id`, `server_id`, `tool_name`, and `arguments`. Caller-provided upstream URLs are not accepted.

See [docs/api-documentation.md](docs/api-documentation.md) for route details.

## Tests and build

```powershell
cd backend
.venv\Scripts\python.exe -m pytest -q
```

```powershell
cd frontend
npm ci
npm run build
```

The backend tests cover manifest isolation across server identities, approval and revocation enforcement, agent authorization, stale approvals, unsafe destinations, DNS pinning, redirect rejection, and audit behavior.

## Configuration and production notes

| Setting | Purpose |
| --- | --- |
| `DATABASE_URL` | SQLAlchemy database URL; SQLite is the local default |
| `JWT_SECRET` | Signing secret for dashboard access tokens; set a unique high-entropy value |
| `JWT_ALGORITHM` | JWT signing algorithm |
| `ACCESS_TOKEN_MINUTES` | Dashboard token lifetime |
| `APP_ENV` | Environment mode; production must not be `development` |
| `ALLOW_PRIVATE_MCP_DEVELOPMENT` | Development-only global switch for private/loopback HTTP MCP endpoints |
| `OPA_URL` | OPA policy service URL |
| `BULKHEAD_MCP_AUTH_<REFERENCE>` | Environment-backed bearer credential referenced by an upstream server |

Before production use:

- Replace all development passwords, JWT secrets, PostgreSQL credentials, and Grafana credentials.
- Use HTTPS for upstream MCP services and verify certificate fingerprints out of band.
- Keep private/loopback development settings disabled.
- Store upstream secrets in a managed secret system and restrict access to them.
- Enforce network egress allowlists and isolate metadata services in addition to application URL/DNS checks.
- Use least-privilege database credentials, backups, protected administrator accounts, and externally anchored audit checkpoints.

Bulkhead provides application-level controls; deployment security, identity federation, key management, network policy, incident response, and operational audit retention remain deployment responsibilities.
