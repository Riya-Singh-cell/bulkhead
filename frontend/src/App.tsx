import { useEffect, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import {
  ArrowRight,
  ArrowUpRight,
  Activity,
  Bot,
  Cable,
  CheckCircle2,
  FileClock,
  Fingerprint,
  History,
  LayoutDashboard,
  LockKeyhole,
  Server,
  Settings,
  ShieldCheck,
  ShieldQuestion,
  Siren,
  Users,
} from "lucide-react";
import { authenticatedFetch, login } from "./services/api";

type Page =
  | "Overview"
  | "Agent Registry"
  | "MCP Gateway"
  | "Upstream Servers"
  | "Tool Registry"
  | "Approval History"
  | "Security Policies"
  | "Approval Center"
  | "Audit Logs"
  | "Session Explorer"
  | "Replay Engine"
  | "Security Evaluation"
  | "Settings";
type Row = Record<string, unknown>;

const navItems = [
  { label: "Overview" as Page, icon: LayoutDashboard },
  { label: "Agent Registry" as Page, icon: Bot },
  { label: "MCP Gateway" as Page, icon: Cable },
  { label: "Upstream Servers" as Page, icon: Server },
  { label: "Tool Registry" as Page, icon: ShieldCheck },
  { label: "Approval History" as Page, icon: History },
  { label: "Security Policies" as Page, icon: ShieldQuestion },
  { label: "Approval Center" as Page, icon: CheckCircle2 },
  { label: "Audit Logs" as Page, icon: FileClock },
  { label: "Session Explorer" as Page, icon: Users },
  { label: "Replay Engine" as Page, icon: Activity },
  { label: "Security Evaluation" as Page, icon: Siren },
  { label: "Settings" as Page, icon: Settings },
];

async function api<T>(token: string, path: string, options: RequestInit = {}): Promise<T> {
  const response = await authenticatedFetch(`/api/v1${path}`, token, options);
  const result = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = result && typeof result.detail === "string" ? result.detail : `Request failed (${response.status})`;
    throw new Error(detail);
  }
  return result as T;
}

function objectRows(value: unknown): Row[] {
  return Array.isArray(value) ? value.filter((row): row is Row => typeof row === "object" && row !== null) : [];
}

function parseAgentCredential(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value : null;
}

const overviewCapabilities = [
  {
    number: "01",
    icon: Fingerprint,
    title: "Agent Identity",
    description: "Register agents, manage credentials and define their permissions.",
  },
  {
    number: "02",
    icon: Cable,
    title: "Controlled Tool Access",
    description: "Govern how agents interact with MCP tools through a centralized gateway.",
  },
  {
    number: "03",
    icon: ShieldCheck,
    title: "Information Flow Protection",
    description: "Track sensitive information across agent sessions and enforce data protection policies.",
  },
  {
    number: "04",
    icon: FileClock,
    title: "Approval & Accountability",
    description: "Review sensitive actions, manage approvals and maintain auditable records.",
  },
];

function Login({ onLogin, message }: { onLogin: (token: string) => void; message?: string }) {
  const [email, setEmail] = useState("admin@example.com");
  const [password, setPassword] = useState("admin123");
  const [error, setError] = useState("");

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError("");
    try {
      const result = await login(email, password);
      onLogin(result.access_token);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    }
  }

  return (
    <main className="login-shell">
      <form className="login-card" onSubmit={submit}>
        <div className="brand-mark"><LockKeyhole size={22} /></div>
        <p className="eyebrow">Bulkhead</p>
        <h1>Security gateway</h1>
        <p className="login-subtitle">Sign in to monitor agent-to-tool activity.</p>
        {message && <p className="session-message" role="status">{message}</p>}
        <label>Email<input type="email" value={email} onChange={(e) => setEmail(e.target.value)} /></label>
        <label>Password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} /></label>
        {error && <p className="error">{error}</p>}
        <button type="submit">Sign in</button>
      </form>
    </main>
  );
}

function Panel({ title, children, action }: { title: string; children: ReactNode; action?: ReactNode }) {
  return (
    <section className="panel page-panel">
      <div className="panel-heading page-panel-heading"><h2>{title}</h2>{action}</div>
      {children}
    </section>
  );
}

function DataTable({ rows, columns, empty }: { rows: Row[]; columns: string[]; empty: string }) {
  if (!rows.length) return <div className="empty-state"><p>{empty}</p></div>;
  return (
    <div className="table-scroll">
      <table>
        <thead><tr>{columns.map((column) => <th key={column}>{column.replace(/_/g, " ")}</th>)}</tr></thead>
        <tbody>
          {rows.map((row, index) => (
            <tr key={String(row.id ?? row.agent_id ?? row.approval_id ?? row.replay_id ?? index)}>
              {columns.map((column) => (
                <td key={column}>
                  {formatValue(row[column])}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function formatValue(value: unknown): string {
  if (Array.isArray(value)) return value.map(String).join(", ");
  if (typeof value === "object" && value !== null) return JSON.stringify(value);
  return String(value ?? "—");
}

function App() {
  const [token, setToken] = useState(() => localStorage.getItem("bulkhead_token"));
  const [page, setPage] = useState<Page>("Overview");
  const [rows, setRows] = useState<Row[]>([]);
  const [upstreamServers, setUpstreamServers] = useState<Row[]>([]);
  const [selected, setSelected] = useState<Row | null>(null);
  const [inspectedManifest, setInspectedManifest] = useState<Row | null>(null);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [refreshKey, setRefreshKey] = useState(0);
  const [agentName, setAgentName] = useState("");
  const [agentDescription, setAgentDescription] = useState("");
  const [agentPermissions, setAgentPermissions] = useState("public_lookup");
  const [agentCredential, setAgentCredential] = useState("");
  const [oneTimeAgentToken, setOneTimeAgentToken] = useState("");
  const [selectedServerId, setSelectedServerId] = useState("");
  const [serverName, setServerName] = useState("");
  const [serverEndpoint, setServerEndpoint] = useState("http://127.0.0.1:8010/mcp");
  const [serverFingerprint, setServerFingerprint] = useState("");
  const [serverAuthRef, setServerAuthRef] = useState("");
  const [allowPrivateDevelopment, setAllowPrivateDevelopment] = useState(false);
  const [gatewayAgent, setGatewayAgent] = useState("");
  const [gatewayTool, setGatewayTool] = useState("");
  const [gatewayArguments, setGatewayArguments] = useState("{}");
  const [gatewayResult, setGatewayResult] = useState<Row | null>(null);
  const [mcpTools, setMcpTools] = useState<Row[]>([]);
  const [sessionId, setSessionId] = useState("");
  const [sessionExpired, setSessionExpired] = useState(false);

  useEffect(() => {
    const handleUnauthorized = () => {
      setToken(null);
      setSessionExpired(true);
      setError("");
    };
    window.addEventListener("bulkhead:unauthorized", handleUnauthorized);
    return () => window.removeEventListener("bulkhead:unauthorized", handleUnauthorized);
  }, []);

  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    setError("");
    setNotice("");
    setSelected(null);
    if (page === "Overview") {
      setLoading(false);
      return;
    }
    setLoading(true);
    const load = async () => {
      try {
        const pathByPage: Partial<Record<Page, string>> = {
          "Agent Registry": "/agents",
          "MCP Gateway": "/agents",
          "Upstream Servers": "/upstream-servers",
          "Approval History": "/manifests/history",
          "Approval Center": "/approvals",
          "Audit Logs": "/audit/records?limit=100",
          "Session Explorer": "/sessions",
          "Replay Engine": "/replay/runs",
          "Security Evaluation": "/evaluations",
        };
        const path = pathByPage[page];
        if (path) {
          const data = await api<unknown>(token, path);
          if (!cancelled) {
            setRows(objectRows(data));
            if (page === "Upstream Servers") setUpstreamServers(objectRows(data));
          }
        } else if (!cancelled) {
          setRows([]);
        }
        if (page === "MCP Gateway" || page === "Tool Registry") {
          const serverData = await api<unknown>(token, "/upstream-servers");
          const servers = objectRows(serverData);
          if (!cancelled) setUpstreamServers(servers);
          const chosenServer = servers.find((server) => server.server_id === selectedServerId && server.status === "approved")
            ?? servers.find((server) => server.status === "approved");
          const chosenServerId = String(chosenServer?.server_id ?? "");
          if (chosenServerId && chosenServerId !== selectedServerId && !cancelled) {
            setSelectedServerId(chosenServerId);
          }
          if (page === "Tool Registry") {
            const manifests = chosenServerId
              ? await api<unknown>(token, `/manifests?server_id=${encodeURIComponent(chosenServerId)}`)
              : [];
            if (!cancelled) setRows(objectRows(manifests));
          } else if (chosenServerId) {
            const discovered = await api<{ tools: unknown[] }>(
              token, `/gateway/tools?server_id=${encodeURIComponent(chosenServerId)}`,
            );
            if (!cancelled) setMcpTools(objectRows(discovered.tools));
          } else if (!cancelled) {
            setMcpTools([]);
          }
        }
      } catch (err) {
        if (!cancelled) setError(err instanceof Error ? err.message : "Unable to load this section");
      } finally {
        if (!cancelled) setLoading(false);
      }
    };
    void load();
    return () => { cancelled = true; };
  }, [page, refreshKey, token, selectedServerId]);

  function handleLogin(nextToken: string) {
    localStorage.setItem("bulkhead_token", nextToken);
    setToken(nextToken);
    setSessionExpired(false);
  }

  function logout() {
    localStorage.removeItem("bulkhead_token");
    setToken(null);
  }

  async function perform(action: () => Promise<unknown>, success: string) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await action();
      setNotice(success);
      setRefreshKey((key) => key + 1);
    } catch (err) {
      setError(err instanceof Error ? err.message : "The action failed");
    } finally {
      setBusy(false);
    }
  }

  if (!token) return <Login onLogin={handleLogin} message={sessionExpired ? "Your session expired. Please sign in again." : undefined} />;
  const authToken = token;

  function renderPage() {
    if (page === "Overview") {
      return (
        <div className="overview-page">
          <section className="overview-hero" aria-labelledby="overview-title">
            <p className="overview-eyebrow"><span />Intelligent agent security infrastructure</p>
            <h1 id="overview-title">
              Give AI Agents the Freedom to Work.
              <span>Keep Their Actions Under Control.</span>
            </h1>
            <p className="overview-introduction">
              Bulkhead is a security and governance layer for AI agents and MCP-based systems. It helps organizations
              manage agent identities, control tool access, enforce security policies, monitor information flows, and
              maintain accountability across agent interactions.
            </p>
            <div className="overview-actions">
              <button className="overview-button overview-button-primary" onClick={() => setPage("Agent Registry")}>
                Explore the Platform <ArrowRight size={16} />
              </button>
              <button className="overview-button overview-button-secondary" onClick={() => setPage("Security Policies")}>
                Understand the Security Model <ArrowUpRight size={15} />
              </button>
            </div>
            <div className="overview-principles" aria-label="Bulkhead principles">
              <span>Identity-aware</span><i />
              <span>Least privilege</span><i />
              <span>Auditable by design</span>
            </div>
          </section>

          <section className="overview-capabilities" id="overview-capabilities" aria-labelledby="capabilities-title">
            <div className="overview-section-heading">
              <p className="overview-kicker">The control plane</p>
              <h2 id="capabilities-title">Security built around every agent interaction.</h2>
              <p>One place to define who can act, what they can reach, and how each decision is reviewed.</p>
            </div>
            <div className="overview-capabilities-list">
              {overviewCapabilities.map(({ number, icon: Icon, title, description }) => (
                <article className="overview-capability" key={number}>
                  <span className="overview-capability-number">{number}</span>
                  <Icon className="overview-capability-icon" size={19} strokeWidth={1.7} aria-hidden="true" />
                  <div>
                    <h3>{title}</h3>
                    <p>{description}</p>
                  </div>
                </article>
              ))}
            </div>
          </section>

          <section className="overview-trust" aria-labelledby="trust-title">
            <div className="overview-trust-copy">
              <p className="overview-kicker">A system of checks, not assumptions</p>
              <h2 id="trust-title">Trust should be verified, not assumed.</h2>
              <p>
                Bulkhead applies identity verification, least-privilege access, manifest integrity checks, policy
                enforcement and auditability at the point where an agent reaches a tool.
              </p>
              <p>
                Requests pass through a clear enforcement path before an approved MCP tool is called. Sensitive
                actions can require human review, while each decision leaves a record for later inspection.
              </p>
            </div>
            <div
              className="overview-diagram"
              role="img"
              aria-label="An AI agent sends a request through the Bulkhead gateway, which checks identity and policy before forwarding to approved MCP tools."
            >
              <div className="overview-diagram-heading">
                <span>ENFORCEMENT PATH</span>
                <span>REQUEST → DECISION → TOOL</span>
              </div>
              <div className="overview-diagram-flow">
                <div className="overview-diagram-node">
                  <div className="overview-diagram-icon"><Bot size={19} /></div>
                  <span className="overview-diagram-label">REQUESTER</span>
                  <strong>AI agent</strong>
                  <small>Scoped identity</small>
                </div>
                <div className="overview-diagram-connector"><ArrowRight size={16} /></div>
                <div className="overview-diagram-node overview-diagram-gateway">
                  <div className="overview-diagram-icon"><ShieldCheck size={19} /></div>
                  <span className="overview-diagram-label">CONTROL PLANE</span>
                  <strong>Bulkhead</strong>
                  <small>Identity · policy · audit</small>
                </div>
                <div className="overview-diagram-connector"><ArrowRight size={16} /></div>
                <div className="overview-diagram-node">
                  <div className="overview-diagram-icon"><Server size={19} /></div>
                  <span className="overview-diagram-label">REGISTERED</span>
                  <strong>MCP tools</strong>
                  <small>Approved manifests</small>
                </div>
              </div>
              <div className="overview-diagram-footer">
                <span><i /> Checks before execution</span>
                <span>Server-bound trust</span>
              </div>
            </div>
          </section>

          <section className="overview-closing" aria-labelledby="closing-title">
            <div>
              <p className="overview-kicker">Control without guesswork</p>
              <h2 id="closing-title">Build with AI agents. Govern with confidence.</h2>
              <p>Bring visibility, control and accountability to the systems your AI agents interact with.</p>
            </div>
            <button className="overview-button overview-button-primary" onClick={() => setPage("Agent Registry")}>
              Explore Agent Registry <ArrowRight size={16} />
            </button>
          </section>
        </div>
      );
    }

    if (page === "Agent Registry") {
      return (
        <>
          <Panel title="Register an agent">
            <form className="inline-form" onSubmit={(event) => {
              event.preventDefault();
              void perform(async () => {
                const created = await api<Row>(authToken, "/agents", { method: "POST", body: JSON.stringify({
                  name: agentName, description: agentDescription,
                  permissions: agentPermissions.split(",").map((permission) => permission.trim()).filter(Boolean),
                }) });
                let credential = parseAgentCredential(created.agent_token);
                if (!credential && typeof created.agent_id === "string") {
                  const rotated = await api<Row>(
                    authToken,
                    `/agents/${encodeURIComponent(created.agent_id)}/credential/rotate`,
                    { method: "POST" },
                  );
                  credential = parseAgentCredential(rotated.agent_token);
                }
                if (!credential) {
                  throw new Error("Agent was registered, but no credential was returned. Rotate its credential from the registry.");
                }
                setOneTimeAgentToken(credential);
                setAgentName(""); setAgentDescription("");
              }, "Agent registered");
            }}>
              <label>Name<input required value={agentName} onChange={(e) => setAgentName(e.target.value)} /></label>
              <label>Description<input value={agentDescription} onChange={(e) => setAgentDescription(e.target.value)} /></label>
              <label>Tool permissions<input value={agentPermissions} onChange={(e) => setAgentPermissions(e.target.value)} placeholder="public_lookup, private_lookup" /></label>
              <button disabled={busy} type="submit">Register agent</button>
            </form>
            {oneTimeAgentToken && <div className="success-banner" role="status">
              <strong>Copy this agent credential now. It is shown only once.</strong>
              <code className="agent-token">{oneTimeAgentToken}</code>
              <button className="secondary-button" onClick={() => setOneTimeAgentToken("")}>Dismiss</button>
            </div>}
          </Panel>
          <Panel title="Registered agents"><div className="table-scroll"><table><thead><tr><th>Agent ID</th><th>Name</th><th>Status</th><th>Permissions</th><th>Last seen</th><th>Credential</th></tr></thead><tbody>
            {rows.map((agent) => <tr key={String(agent.agent_id)}>
              <td>{String(agent.agent_id)}</td><td>{String(agent.name)}</td><td>{String(agent.status)}</td>
              <td>{formatValue(agent.permissions)}</td><td>{String(agent.last_seen_at ?? "—")}</td>
              <td><button className="small-button" disabled={busy} onClick={() => {
                if (!window.confirm(`Rotate the credential for ${String(agent.name)}? The previous credential will stop working.`)) return;
                void perform(async () => {
                  const result = await api<Row>(authToken, `/agents/${encodeURIComponent(String(agent.agent_id))}/credential/rotate`, { method: "POST" });
                  const credential = parseAgentCredential(result.agent_token);
                  if (!credential) throw new Error("The backend did not return the rotated agent credential.");
                  setOneTimeAgentToken(credential);
                }, "Agent credential rotated");
              }}>Rotate credential</button></td>
            </tr>)}
          </tbody></table>{rows.length === 0 && <div className="empty-state"><p>No agents registered yet.</p></div>}</div></Panel>
        </>
      );
    }

    if (page === "Upstream Servers") {
      return (
        <>
          <Panel title="Register a trusted MCP server">
            <form className="inline-form" onSubmit={(event) => {
              event.preventDefault();
              void perform(async () => {
                await api(authToken, "/upstream-servers", {
                  method: "POST",
                  body: JSON.stringify({
                    name: serverName,
                    endpoint: serverEndpoint,
                    transport_type: "streamable-http",
                    identity_fingerprint: serverFingerprint || null,
                    authentication_config_ref: serverAuthRef || null,
                    allow_private_development: allowPrivateDevelopment,
                  }),
                });
                setServerName("");
                setServerFingerprint("");
                setServerAuthRef("");
              }, "Server registered pending explicit approval");
            }}>
              <label>Server name<input required value={serverName} onChange={(e) => setServerName(e.target.value)} /></label>
              <label>Canonical endpoint<input required value={serverEndpoint} onChange={(e) => setServerEndpoint(e.target.value)} placeholder="https://mcp.example.com/mcp" /></label>
              <label>TLS certificate SHA-256 fingerprint<input value={serverFingerprint} onChange={(e) => setServerFingerprint(e.target.value)} placeholder="Required for HTTPS; obtain out-of-band" /></label>
              <label>Authentication configuration reference<input value={serverAuthRef} onChange={(e) => setServerAuthRef(e.target.value)} placeholder="Optional secret-manager reference" /></label>
              <label className="checkbox-label"><input type="checkbox" checked={allowPrivateDevelopment} onChange={(e) => setAllowPrivateDevelopment(e.target.checked)} />Allow private/loopback destination for development</label>
              <button disabled={busy} type="submit">Register server</button>
            </form>
            <p className="muted">Server registration is pending by default. HTTPS fingerprints are SHA-256 hashes of the leaf certificate and must be verified out-of-band. Private addresses require both this checkbox and the backend development setting.</p>
          </Panel>
          <Panel title="Registered upstream servers">
            <div className="table-scroll"><table><thead><tr><th>Name / ID</th><th>Endpoint</th><th>Fingerprint</th><th>Status</th><th>Last verified</th><th>Actions</th></tr></thead><tbody>
              {rows.map((server) => {
                const serverId = String(server.server_id);
                const serverLabel = String(server.name);
                return <tr key={serverId}>
                  <td>{serverLabel}<br /><span className="muted">{serverId}</span></td>
                  <td>{String(server.canonical_endpoint)}</td>
                  <td className="hash-cell">{String(server.identity_fingerprint ?? "—")}</td>
                  <td><span className={`status-pill status-${String(server.status)}`}>{String(server.status).toUpperCase()}</span></td>
                  <td>{String(server.last_verification_timestamp ?? "—")}</td>
                  <td><div className="row-actions">
                    <button className="secondary-button" disabled={busy} onClick={() => {
                      if (!window.confirm(`Verify the identity of ${serverLabel}?`)) return;
                      void perform(
                        () => api(authToken, `/upstream-servers/${encodeURIComponent(serverId)}/verify`, {
                          method: "POST", body: JSON.stringify({ confirm: true }),
                        }),
                        "Upstream identity verified",
                      );
                    }}>Verify</button>
                    {server.status !== "approved" && server.status !== "disabled" && <button disabled={busy} onClick={() => {
                      if (!window.confirm(`Approve this upstream server identity for ${serverLabel}? This does not approve any tools.`)) return;
                      const reason = window.prompt("Optional server approval reason:", "");
                      if (reason === null) return;
                      void perform(
                        () => api(authToken, `/upstream-servers/${encodeURIComponent(serverId)}/approve`, {
                          method: "POST", body: JSON.stringify({ confirm: true, reason }),
                        }),
                        "Server approved; individual tools still require approval",
                      );
                    }}>Approve server</button>}
                    {server.status !== "disabled" && <button className="danger-button" disabled={busy} onClick={() => {
                      if (!window.confirm(`Disable upstream server ${serverLabel}?`)) return;
                      const reason = window.prompt("Optional disable reason:", "");
                      if (reason === null) return;
                      void perform(
                        () => api(authToken, `/upstream-servers/${encodeURIComponent(serverId)}/disable`, {
                          method: "POST", body: JSON.stringify({ confirm: true, reason }),
                        }),
                        "Upstream server disabled",
                      );
                    }}>Disable</button>}
                    <button className="secondary-button" disabled={busy} onClick={() => {
                      const endpoint = window.prompt("New canonical endpoint:", String(server.canonical_endpoint));
                      if (endpoint === null) return;
                      const fingerprint = window.prompt("New out-of-band TLS SHA-256 fingerprint (leave blank for local HTTP development):", "");
                      if (fingerprint === null) return;
                      void perform(
                        () => api(authToken, `/upstream-servers/${encodeURIComponent(serverId)}`, {
                          method: "PATCH",
                          body: JSON.stringify({ endpoint, identity_fingerprint: fingerprint || null }),
                        }),
                        "Server configuration changed; explicit reapproval is required",
                      );
                    }}>Reconfigure</button>
                  </div></td>
                </tr>;
              })}
            </tbody></table>{rows.length === 0 && <div className="empty-state"><p>No upstream servers registered.</p></div>}</div>
          </Panel>
        </>
      );
    }

    if (page === "MCP Gateway") {
      const agents = rows;
      const approvedServers = upstreamServers.filter((server) => server.status === "approved");
      return (
        <>
          <Panel title="Upstream MCP tools" action={<button disabled={busy} onClick={() => void perform(async () => {
            if (!selectedServerId) throw new Error("Register and approve an upstream server first");
            const result = await api<{ tools: unknown[] }>(
              authToken, `/gateway/tools?server_id=${encodeURIComponent(selectedServerId)}`,
            );
            setMcpTools(objectRows(result.tools));
          }, "MCP tools refreshed")}>Refresh tools</button>}>
            <label className="server-select">Approved upstream server
              <select value={selectedServerId} onChange={(e) => setSelectedServerId(e.target.value)}>
                <option value="">Select an approved server</option>
                {approvedServers.map((server) => <option key={String(server.server_id)} value={String(server.server_id)}>
                  {String(server.name)} ({String(server.server_id)})
                </option>)}
              </select>
            </label>
            <DataTable rows={mcpTools} columns={["name", "description", "inputSchema"]} empty="No MCP tools discovered. Check the configured upstream." />
          </Panel>
          <Panel title="Forward a tool call">
            <form className="inline-form" onSubmit={(event) => {
              event.preventDefault();
              void perform(async () => {
                const args = JSON.parse(gatewayArguments) as Record<string, unknown>;
                const result = await api<Row>(authToken, "/gateway/tools/call", {
                  method: "POST",
                  headers: { "X-Agent-Token": agentCredential },
                  body: JSON.stringify({
                    agent_id: gatewayAgent,
                    session_id: sessionId,
                    server_id: selectedServerId,
                    tool_name: gatewayTool,
                    arguments: args,
                  }),
                });
                setGatewayResult(result);
              }, "Gateway request completed");
            }}>
              <label>Agent<select required value={gatewayAgent} onChange={(e) => setGatewayAgent(e.target.value)}>
                <option value="">Select agent</option>{agents.map((agent) => <option key={String(agent.agent_id)} value={String(agent.agent_id)}>{String(agent.name)} ({String(agent.agent_id)})</option>)}
              </select></label>
              <label>Agent credential<input required type="password" value={agentCredential} onChange={(e) => setAgentCredential(e.target.value)} placeholder="One-time credential from Agent Registry" /></label>
              <label>Upstream server<select required value={selectedServerId} onChange={(e) => setSelectedServerId(e.target.value)}>
                <option value="">Select approved server</option>
                {approvedServers.map((server) => <option key={String(server.server_id)} value={String(server.server_id)}>
                  {String(server.name)} ({String(server.server_id)})
                </option>)}
              </select></label>
              <label>Session ID<input required value={sessionId} onChange={(e) => setSessionId(e.target.value)} placeholder="demo-session" /></label>
              <label>Tool name<input required value={gatewayTool} onChange={(e) => setGatewayTool(e.target.value)} placeholder="public_lookup" /></label>
              <label>Arguments (JSON)<textarea rows={3} value={gatewayArguments} onChange={(e) => setGatewayArguments(e.target.value)} /></label>
              <button disabled={busy} type="submit">Send through gateway</button>
            </form>
            {gatewayResult && <pre className="result-box">{JSON.stringify(gatewayResult, null, 2)}</pre>}
          </Panel>
          <Panel title="Connected agents"><DataTable rows={agents} columns={["agent_id", "name", "status", "permissions"]} empty="Register an agent before calling tools." /></Panel>
        </>
      );
    }

    if (page === "Tool Registry") {
      const approvedServers = upstreamServers.filter((server) => server.status === "approved");
      return (
        <Panel title="Pinned tool manifests" action={<button disabled={busy} onClick={() => void perform(async () => {
          if (!selectedServerId) throw new Error("Register and approve an upstream server first");
          await api(authToken, `/gateway/tools?server_id=${encodeURIComponent(selectedServerId)}`);
        }, "Upstream tools discovered; manifest records refreshed")}>Discover upstream tools</button>}>
          <label className="server-select">Upstream server
            <select value={selectedServerId} onChange={(e) => setSelectedServerId(e.target.value)}>
              <option value="">Select an approved server</option>
              {approvedServers.map((server) => <option key={String(server.server_id)} value={String(server.server_id)}>
                {String(server.name)} ({String(server.server_id)})
              </option>)}
            </select>
          </label>
          <div className="table-scroll"><table><thead><tr><th>Tool</th><th>Status</th><th>Manifest hash</th><th>Reason</th><th>Actions</th></tr></thead><tbody>
            {rows.map((row) => {
              const status = row.status === "emergency_disabled"
                ? "EMERGENCY DISABLED"
                : row.last_action === "REVOKE"
                  ? "REVOKED"
                  : String(row.status).toUpperCase();
              const toolName = String(row.tool_name);
              const serverId = String(row.server_id);
              return <tr key={`${serverId}:${toolName}`}>
                <td>{toolName}</td>
                <td><span className={`status-pill status-${String(row.status)}`}>{status}</span></td>
                <td className="hash-cell">{String(row.manifest_hash)}</td>
                <td>{String(row.emergency_disabled_reason ?? row.quarantined_reason ?? "—")}</td>
                <td><div className="row-actions">
                  {row.status === "approved" ? <>
                    <button className="danger-button" disabled={busy} onClick={() => {
                      if (!window.confirm(`Revoke approval for ${toolName}? The gateway will block this tool.`)) return;
                      const reason = window.prompt("Optional revocation reason:", "");
                      if (reason === null) return;
                      void perform(
                        () => api(authToken, `/manifests/${encodeURIComponent(serverId)}/${encodeURIComponent(toolName)}/revoke`, {
                          method: "POST", body: JSON.stringify({ confirm: true, reason }),
                        }),
                        "Tool approval revoked; tool quarantined",
                      );
                    }}>Revoke approval</button>
                    <button className="danger-button" disabled={busy} onClick={() => {
                      if (!window.confirm(`Emergency-disable ${toolName} immediately?`)) return;
                      const reason = window.prompt("Optional emergency-disable reason:", "");
                      if (reason === null) return;
                      void perform(
                        () => api(authToken, `/manifests/${encodeURIComponent(serverId)}/${encodeURIComponent(toolName)}/emergency-disable`, {
                          method: "POST", body: JSON.stringify({ confirm: true, reason }),
                        }),
                        "Tool emergency-disabled",
                      );
                    }}>Emergency disable</button>
                  </> : <>
                    <button className="secondary-button" disabled={busy} onClick={() => setInspectedManifest(row)}>Inspect manifest</button>
                    <button disabled={busy} onClick={() => {
                      if (!window.confirm(`Approve the current manifest for ${toolName}?`)) return;
                      const reason = window.prompt("Optional approval reason:", "");
                      if (reason === null) return;
                      void perform(
                        () => api(authToken, `/manifests/${encodeURIComponent(serverId)}/${encodeURIComponent(toolName)}/approve`, {
                          method: "POST", body: JSON.stringify({ confirm: true, reason }),
                        }),
                        "Current tool manifest approved",
                      );
                    }}>Approve manifest</button>
                  </>}
                </div></td>
              </tr>;
            })}
          </tbody></table>{rows.length === 0 && <div className="empty-state"><p>No tool manifests yet. Discover upstream tools to register them.</p></div>}</div>
          {inspectedManifest && <div className="detail-block">
            <div className="page-panel-heading"><h3>Manifest inspection: {String(inspectedManifest.tool_name)}</h3><button className="secondary-button" onClick={() => setInspectedManifest(null)}>Close</button></div>
            <pre className="result-box">{JSON.stringify({
              tool_name: inspectedManifest.tool_name,
              server_id: inspectedManifest.server_id,
              canonical_endpoint: inspectedManifest.canonical_endpoint,
              server_identity_fingerprint: inspectedManifest.server_identity_fingerprint,
              description: inspectedManifest.description,
              input_schema: inspectedManifest.input_schema,
              manifest_hash: inspectedManifest.manifest_hash,
              status: inspectedManifest.status,
              quarantined_reason: inspectedManifest.quarantined_reason,
            }, null, 2)}</pre>
          </div>}
        </Panel>
      );
    }

    if (page === "Approval History") {
      return <Panel title="Immutable manifest approval history">
        <DataTable rows={rows} columns={[
          "occurred_at", "tool_name", "action", "previous_status", "new_status",
          "administrator_email", "reason", "previous_manifest_hash", "new_manifest_hash",
        ]} empty="No manifest approval transitions recorded." />
      </Panel>;
    }

    if (page === "Security Policies") {
      return (
        <Panel title="Active gateway policy rules">
          <div className="policy-list">
            <article><strong>Agent permissions</strong><p>Tool calls not explicitly permitted for the agent are denied.</p><span>Enforced at gateway</span></article>
            <article><strong>Private data egress</strong><p>External sends from PRIVATE sessions require human approval.</p><span>OPA with local fallback</span></article>
            <article><strong>Combined taint</strong><p>External sends from sessions marked both PRIVATE and UNTRUSTED are denied.</p><span>Fail closed</span></article>
            <article><strong>Manifest integrity</strong><p>Unknown or changed tool schemas are quarantined until administrator reapproval.</p><span>Manifest pinning</span></article>
            <article><strong>Approval binding</strong><p>Approvals are bound to the exact agent, session, tool, and argument hash; they cannot be reused.</p><span>Single use</span></article>
          </div>
        </Panel>
      );
    }

    if (page === "Approval Center") {
      return <Panel title="Pending and recent approvals"><div className="table-scroll"><table><thead><tr><th>Tool</th><th>Agent</th><th>Reason</th><th>Status</th><th>Expires</th><th>Decision</th></tr></thead><tbody>
        {rows.map((row) => <tr key={String(row.approval_id)}><td>{String(row.tool_name)}</td><td>{String(row.agent_id)}</td><td>{String(row.reason)}</td><td>{String(row.status)}</td><td>{String(row.expires_at)}</td><td>{row.status === "pending" ? <div className="row-actions">
          <button disabled={busy} onClick={() => void perform(() => api(authToken, `/approvals/${String(row.approval_id)}/decision`, { method: "POST", body: JSON.stringify({ decision: "approve" }) }), "Operation approved")}>Approve</button>
          <button className="secondary-button" disabled={busy} onClick={() => void perform(() => api(authToken, `/approvals/${String(row.approval_id)}/decision`, { method: "POST", body: JSON.stringify({ decision: "reject" }) }), "Operation rejected")}>Reject</button>
        </div> : "—"}</td></tr>)}
      </tbody></table>{rows.length === 0 && <div className="empty-state"><p>No approvals recorded.</p></div>}</div></Panel>;
    }

    if (page === "Audit Logs") {
      return (
        <Panel title="Flight recorder" action={<button disabled={busy} onClick={() => void perform(() => api(authToken, "/audit/verify"), "Audit chain verified")}>Verify chain</button>}>
          <DataTable rows={rows} columns={["sequence", "created_at", "agent_id", "session_id", "tool_name", "policy_decision", "reason", "record_hash"]} empty="No audit records yet." />
        </Panel>
      );
    }

    if (page === "Session Explorer") {
      return <Panel title="Recorded sessions"><div className="table-scroll"><table><thead><tr><th>Session</th><th>Agent</th><th>Security level</th><th>Labels</th><th>Inspect</th></tr></thead><tbody>
        {rows.map((row) => <tr key={String(row.session_id)}><td>{String(row.session_id)}</td><td>{String(row.agent_id)}</td><td>{String(row.security_level)}</td><td>{Array.isArray(row.labels) ? row.labels.join(", ") : "—"}</td><td><button className="small-button" onClick={async () => {
          try { setSelected(await api<Row>(authToken, `/sessions/${String(row.session_id)}`)); setError(""); }
          catch (err) { setError(err instanceof Error ? err.message : "Could not load session"); }
        }}>View calls</button></td></tr>)}
      </tbody></table>{rows.length === 0 && <div className="empty-state"><p>No sessions recorded.</p></div>}</div>
        {selected && <div className="detail-block"><h3>Session {String(selected.session_id ?? (selected.session as Row | undefined)?.session_id ?? "")}</h3><DataTable rows={objectRows(selected.tool_calls)} columns={["request_id", "tool_name", "policy_decision", "policy_reason", "policy_version", "arguments_hash"]} empty="This session has no tool calls." /></div>}
      </Panel>;
    }

    if (page === "Replay Engine") {
      return (
        <>
          <Panel title="Replay a recorded session">
            <form className="inline-form replay-form" onSubmit={(event) => {
              event.preventDefault();
              void perform(() => api(authToken, `/replay/sessions/${encodeURIComponent(sessionId)}`, { method: "POST" }), "Simulated replay completed");
            }}>
              <label>Session ID<input required value={sessionId} onChange={(e) => setSessionId(e.target.value)} /></label>
              <button disabled={busy} type="submit">Run simulated replay</button>
            </form>
            <p className="muted">Replay uses recorded metadata only. It never invokes upstream tools.</p>
          </Panel>
          <Panel title="Replay runs"><DataTable rows={rows} columns={["replay_id", "source_session_id", "mode", "status", "summary", "created_at"]} empty="No replay runs yet." /></Panel>
        </>
      );
    }

    if (page === "Security Evaluation") {
      return (
        <Panel title="Controlled security scenarios" action={<button disabled={busy} onClick={() => void perform(() => api(authToken, "/evaluations/run", { method: "POST" }), "Evaluation finished; measured results saved")}>Run evaluation</button>}>
          <p className="muted">Runs local scenarios and policy checks. Results are not external benchmarks.</p>
          <DataTable rows={rows} columns={["evaluation_id", "name", "status", "metrics", "gateway_latency_ms", "created_at"]} empty="No evaluation runs yet." />
        </Panel>
      );
    }

    return (
      <Panel title="Workspace settings">
        <div className="settings-card"><div><strong>Authenticated operator</strong><p>Signed in using the current browser session.</p></div><button className="secondary-button" onClick={logout}>Sign out</button></div>
        <div className="settings-card"><div><strong>Gateway API</strong><p>Requests use the local API proxy.</p></div><span className="status-pill">Connected</span></div>
      </Panel>
    );
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand"><div className="brand-mark"><LockKeyhole size={18} /></div><span>Bulkhead</span></div>
        <nav aria-label="Main navigation">{navItems.map(({ label, icon: Icon }) => (
          <button aria-current={page === label ? "page" : undefined} className={page === label ? "active" : ""} key={label} onClick={() => setPage(label)}>
            <Icon size={18} /><span>{label}</span>
          </button>
        ))}</nav>
        <button className="logout" onClick={logout}>Sign out</button>
      </aside>
      <main className="content">
        {page !== "Overview" && <header className="topbar">
          <div><p className="eyebrow">Bulkhead security platform</p><h1>{page}</h1></div>
          <div className="gateway-status"><span></span>Gateway operational</div>
        </header>}
        {error && <div className="error-banner" role="alert">{error}</div>}
        {notice && <div className="success-banner" role="status">{notice}</div>}
        {loading ? <div className="panel loading-panel">Loading {page.toLowerCase()}…</div> : renderPage()}
      </main>
    </div>
  );
}

export default App;
