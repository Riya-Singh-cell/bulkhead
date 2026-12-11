# Threat Model

## Protected assets

- Human and agent credentials, sessions, and permissions
- Upstream server identity and authentication references
- Approved tool descriptions, input schemas, and manifest hashes
- Information-flow labels, human call approvals, and tool results
- Approval history and tamper-evident audit records

## Threat: upstream identity substitution

An attacker who can influence a gateway URL, DNS result, redirect, server configuration, or upstream service could route a call to a different MCP server. A malicious server can publish a tool with the same name and schema as an approved tool, so a tool-only manifest hash is insufficient. The result could be credential disclosure, unauthorized execution, or data exfiltration.

### Mitigations

- Agents cannot choose upstream URLs. The gateway accepts a registered `server_id` and resolves it to administrator-managed database configuration. Legacy `upstream_url` query overrides are rejected.
- Server registry writes and server approval require an authenticated administrator. New servers remain pending; tool approval is a separate, explicit action.
- Manifest hashes bind deterministic tool content to the server ID, canonical endpoint, and server identity fingerprint. Endpoint or identity changes quarantine existing tool approvals; identical tools on another server do not inherit approval.
- Production endpoints require HTTPS and an administrator-provided out-of-band SHA-256 leaf-certificate fingerprint. The transport verifies the certificate and refuses to follow redirects.
- Before every connection, DNS answers are validated and the connection is made to the validated IP, while TLS verifies the registered hostname and fingerprint. Endpoint escaping and unsupported transports are rejected.
- Gateway calls require an agent credential and a server-bound manifest approval, then independently check the agent permission, call approval, and information-flow policy. Server, manifest, and execution decisions are recorded in the hash-chained audit log.
- Production private, loopback, link-local, reserved, and metadata destinations are rejected. A private development exception requires app-wide and per-server opt-in.

## Other threats and controls

- **Credential theft:** passwords and agent tokens are not stored in plaintext; agent tokens are displayed once and may be rotated. Upstream credentials are referenced, not stored, in server rows.
- **Unauthorized approval/revocation:** server and manifest state-changing APIs require administrator role, explicit confirmation, and transactional persisted changes.
- **Stale approval replay:** call approvals bind the agent, session, server, tool, exact arguments, manifest hash, and expiry.
- **Permission confusion:** agent permissions are enforced independently of manifest approval; an approved tool is not automatically permitted for every agent.
- **Audit tampering:** audit records use a hash chain and expose a chain-verification endpoint. No audit scheme prevents a privileged database operator from rewriting the entire database and recomputing the chain without an external anchor.
- **Manifest changes:** changed tool content is quarantined and requires explicit administrator approval; no changed tool is automatically approved.

## Residual risks and deployment requirements

- Application-level URL/DNS checks cannot replace network egress controls. Restrict outbound access from the API container to approved MCP destinations, isolate metadata services, and avoid broad internal network routes.
- TLS leaf-certificate pinning requires secure out-of-band enrollment/rotation and can cause outages during certificate renewal.
- Development HTTP fingerprints are deterministic and do not authenticate a remote server. Never enable private-network development flags in production.
- The environment-backed secret reference resolver is not a full secret manager. Production should use a managed secret store, least-privilege access, and rotation.
- DNS, certificate authority, host operating system, database, administrator workstation, and deployment pipeline remain trusted dependencies.
- Existing legacy manifests and unbound upstreams must be explicitly re-registered and approved; they are not silently trusted during migration.
