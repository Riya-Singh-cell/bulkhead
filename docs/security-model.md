# Security Model

## Trust objects

### Registered upstream servers

An upstream server record contains its generated ID, display name, canonical endpoint, supported transport, optional authentication configuration reference, identity fingerprint, approval status, registration/verification timestamps, and administrator attribution. It never contains an upstream password or access token.

The only supported transport is Streamable HTTP. A secret reference resolves from the deployment environment as `BULKHEAD_MCP_AUTH_<REFERENCE>`; an unset reference fails closed. Production uses HTTPS and a SHA-256 fingerprint of the upstream leaf TLS certificate. For development HTTP, the fingerprint is deterministically derived from the server ID and endpoint and therefore is not proof of remote identity.

### Tool manifests

The deterministic manifest hash is SHA-256 over canonical JSON containing:

- Registered upstream server ID
- Canonical endpoint
- Server identity fingerprint
- Tool name and description
- Input schema

Manifest records are scoped to `(server_id, tool_name)`. A manifest from another server cannot satisfy verification. Any content or bound-identity change sets the manifest to quarantined and requires a separate administrator approval event.

## State and authorization rules

- Server registration creates `pending`; a server must be explicitly verified/approved by an administrator before discovery and gateway use.
- Server approval only trusts that server identity. Tool manifests discovered from that server remain independently pending/quarantined.
- Manifest approval, revocation, and emergency disable require an authenticated administrator, confirmation, and a database transaction. Every transition adds immutable approval history and a hash-chained audit event.
- A revoked manifest is persisted as `quarantined` with `last_action=REVOKE`; the UI may display `REVOKED`. It can execute only after explicit reapproval of its current manifest.
- Emergency-disabled manifests and disabled servers fail closed. Re-enabling a disabled server requires explicit administrator reconfiguration and approval.
- Each gateway call authenticates the agent token, checks session ownership, server state/identity, current manifest, agent tool permission, call-bound human approval, and information-flow policy before forwarding.
- The server/manifest database locks remain held through tool execution so a concurrent state transition cannot authorize a stale in-flight gateway read. Calls after a revocation commit are denied.

## Destination verification

Endpoints are canonicalized and restricted to HTTP/HTTPS; production requires HTTPS. Userinfo, query strings, fragments, unsupported transports, metadata hostnames, malformed paths, and unsafe DNS results are rejected.

For each connection, the custom transport resolves the configured host, validates every returned IP address, and connects to one of those vetted IPs directly rather than resolving again at connect time. TLS still uses the configured hostname for certificate validation and checks the pinned leaf-certificate digest. Redirects and connections to a different host, port, scheme, or path are rejected. Environment proxy settings are ignored.

These controls reduce application-level SSRF and DNS-rebinding risk. Production must additionally enforce network egress allowlists/firewall policy; the application cannot guarantee network topology or prevent all abuse of an already trusted MCP server.

## Audit and sensitive data

Gateway decisions include agent/session/server IDs, endpoint, fingerprint, tool, manifest hash, decision, rejection reason, and timestamp. Tool arguments are represented by a digest; credentials and raw payloads are not written to the audit record. Approval events preserve administrator, reason, previous/new status, and previous/new manifest hashes.

The audit chain detects modification relative to its retained records, but a database administrator able to rewrite all rows can also recompute an unanchored chain. Production deployments should periodically export/sign audit checkpoints to a separately controlled immutable store.

## Required production configuration

- Set a strong, unique JWT signing secret and do not use the development administrator credentials.
- Keep `APP_ENV` outside `development`; never set `ALLOW_PRIVATE_MCP_DEVELOPMENT=true`.
- Register only HTTPS MCP servers, verify certificate fingerprints out of band, and use managed secret references for upstream authentication.
- Apply API-container egress allowlists, metadata-service protections, TLS configuration, and least-privilege database credentials.
- Protect administrator accounts, rotate credentials, back up the database, and externally anchor audit checkpoints.
- Re-register and explicitly approve legacy upstreams/manifests; migrations intentionally do not silently approve unbound records.
