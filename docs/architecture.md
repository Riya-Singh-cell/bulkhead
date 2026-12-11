# Bulkhead Architecture

## Components and trust boundaries

- **React dashboard:** administrator/operator surface. Human JWTs protect the API; MCP agent credentials are provided separately for gateway calls and are not stored by the dashboard.
- **FastAPI API:** authenticates dashboard users and agent credentials, enforces administrator-only registry and manifest transitions, and coordinates gateway policy decisions.
- **SQLAlchemy database:** stores agents, sessions, registered upstream servers, identity-bound tool manifests, approvals, and append-only/hash-chained audit records.
- **MCP upstream registry:** maps an administrator-issued `server_id` to a canonical endpoint, Streamable HTTP transport, secret reference, and identity fingerprint. New or changed servers are not trusted automatically.
- **Secure MCP transport:** disables redirects and environment proxy inheritance, validates each DNS resolution, connects to the validated IP address, preserves the registered hostname for TLS, verifies the pinned leaf-certificate SHA-256 fingerprint, and rejects connection attempts outside the registered endpoint.
- **Policy and taint services:** apply tool permission, approval, and information-flow rules independently of server and manifest checks.

## Gateway request flow

For each tool invocation, the gateway:

1. Authenticates the dashboard request and the agent credential.
2. Verifies that the session belongs to that agent.
3. Loads and locks the registered upstream server; requires its status to be `approved`.
4. Resolves the endpoint only from the registered server record. `upstream_url` overrides are rejected.
5. Verifies the upstream identity at the transport boundary and discovers the current tool manifest.
6. Recomputes the deterministic manifest hash over server ID, canonical endpoint, server fingerprint, tool name, description, and input schema. Mismatches quarantine the manifest.
7. Checks the agent's tool permission, call-bound human approval where applicable, and information-flow policy.
8. Forwards only an allowed call, retaining server/manifest locks through execution and recording the security decision in the audit chain.

Agent authorization and manifest verification are separate decisions: a valid approved manifest does not grant an agent permission to use that tool.

## Server and manifest lifecycle

Server registration is administrator-only and creates a pending record. The administrator verifies the configured endpoint identity and explicitly approves the server. Server approval does not approve any tool. Each discovered tool is independently pending/quarantined until an administrator explicitly approves its current server-bound manifest.

Changing an identity-affecting server setting returns it to pending and quarantines its manifests. Revocation and emergency disable are persisted, audited transitions checked by the gateway. A manifest hash from another server, endpoint, or identity cannot be reused.

## Network deployment

Application checks are defense in depth, not a replacement for network controls. Production deployments must use HTTPS and should restrict API-container egress at the network layer to explicitly approved MCP destinations. Do not expose a general-purpose proxy or metadata service to the application network. DNS validation and address pinning prevent application-level rebinding between resolution and connection; network egress policy limits impact if application or resolver assumptions fail.

The HTTP/private-address development exception requires both `APP_ENV=development`, the global `ALLOW_PRIVATE_MCP_DEVELOPMENT=true`, and an individual server's `allow_private_development=true`. HTTP fingerprints in this mode are deterministic identifiers, not cryptographic proof of a server. Never enable this exception in production.

## Remaining limitations

- TLS identity is pinned to a SHA-256 digest of the leaf certificate; operators need a secure out-of-band process to obtain and rotate that value.
- Environment-backed authentication references are a minimal secret-resolution mechanism. Production deployments should integrate a managed secret store and restrict environment/secret access.
- Egress restrictions, database availability/backup, operator identity lifecycle, and deployment hardening remain responsibilities of the deployment environment.
