import asyncio
import hashlib
import ipaddress
import os
import re
import socket
import ssl
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit, urlunsplit

from app.core.config import settings


class UpstreamSecurityError(ValueError):
    pass


class UpstreamIdentityError(UpstreamSecurityError):
    pass


class UpstreamConfigurationError(UpstreamSecurityError):
    pass


@dataclass(frozen=True)
class MCPServerTarget:
    server_id: str
    canonical_endpoint: str
    transport_type: str
    identity_fingerprint: str | None
    allow_private_development: bool
    authentication_config_ref: str | None
    status: str


def target_from_server(server) -> MCPServerTarget:
    return MCPServerTarget(
        server_id=server.server_id,
        canonical_endpoint=server.canonical_endpoint,
        transport_type=server.transport_type,
        identity_fingerprint=server.identity_fingerprint,
        allow_private_development=server.allow_private_development,
        authentication_config_ref=server.authentication_config_ref,
        status=server.status,
    )


_METADATA_HOSTS = {
    "metadata",
    "metadata.google.internal",
    "instance-data.ec2.internal",
}
_AUTH_REF = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")


def canonicalize_endpoint(endpoint: str) -> str:
    try:
        parsed = urlsplit(endpoint.strip())
        port = parsed.port
    except (AttributeError, ValueError) as exc:
        raise UpstreamSecurityError("Upstream endpoint is not a valid URL") from exc
    scheme = parsed.scheme.lower()
    if scheme not in {"https", "http"}:
        raise UpstreamSecurityError("Only HTTP or HTTPS Streamable MCP is supported")
    if parsed.username is not None or parsed.password is not None:
        raise UpstreamSecurityError("Credentials must not be embedded in the endpoint URL")
    if not parsed.hostname or parsed.query or parsed.fragment:
        raise UpstreamSecurityError("Endpoint must include a host and must not include query or fragment data")
    if "%" in parsed.hostname or "\\" in parsed.path or any(ord(char) < 32 for char in endpoint):
        raise UpstreamSecurityError("Endpoint contains an unsupported host or path encoding")

    raw_host = parsed.hostname.rstrip(".")
    is_ipv6 = False
    try:
        host_ip = ipaddress.ip_address(raw_host)
        host = host_ip.compressed
        is_ipv6 = isinstance(host_ip, ipaddress.IPv6Address)
    except ValueError:
        try:
            host = raw_host.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise UpstreamSecurityError("Endpoint host is not valid IDNA") from exc

    if host in _METADATA_HOSTS or host.endswith(".metadata.google.internal"):
        raise UpstreamSecurityError("Cloud metadata endpoints are not allowed")

    path = parsed.path or "/mcp"
    if (
        not path.startswith("/")
        or path.startswith("//")
        or any(unquote(part) in {".", ".."} for part in path.split("/"))
    ):
        raise UpstreamSecurityError("Endpoint path is not canonical")
    if len(path) > 1024:
        raise UpstreamSecurityError("Endpoint path is too long")

    default_port = 443 if scheme == "https" else 80
    if is_ipv6:
        authority_host = f"[{host}]"
    else:
        authority_host = host
    authority = authority_host if port is None or port == default_port else f"{authority_host}:{port}"
    return urlunsplit((scheme, authority, path, "", ""))


def normalize_fingerprint(value: str) -> str:
    fingerprint = value.strip().lower()
    if fingerprint.startswith("sha256:"):
        fingerprint = fingerprint[7:]
    if not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
        raise UpstreamSecurityError("Server identity fingerprint must be a SHA-256 hex digest")
    return fingerprint


def development_fingerprint(server_id: str, canonical_endpoint: str) -> str:
    value = f"bulkhead-development-mcp:{server_id}:{canonical_endpoint}"
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def private_network_allowed(
    app_env: str,
    global_development_override: bool,
    server_development_override: bool,
) -> bool:
    return (
        app_env.lower() == "development"
        and global_development_override
        and server_development_override
    )


def validate_resolved_addresses(
    host: str,
    addresses: list[str],
    *,
    allow_private_development: bool,
) -> list[str]:
    if not addresses:
        raise UpstreamSecurityError("Upstream hostname did not resolve")
    normalized = []
    for raw_address in addresses:
        try:
            address = ipaddress.ip_address(raw_address.split("%", 1)[0])
        except ValueError as exc:
            raise UpstreamSecurityError("DNS returned an invalid address") from exc
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        if address.is_unspecified or address.is_multicast or address.is_reserved or address.is_link_local:
            raise UpstreamSecurityError("Upstream resolves to a reserved or link-local address")
        if not address.is_global:
            if not allow_private_development or not (address.is_private or address.is_loopback):
                raise UpstreamSecurityError("Private, loopback, and reserved upstream addresses are blocked")
        normalized.append(address.compressed)
    if host.lower() in {"localhost", "localhost.localdomain"} or host.lower().endswith(".localhost"):
        if not allow_private_development:
            raise UpstreamSecurityError("Localhost upstreams are allowed only with explicit development configuration")
    return list(dict.fromkeys(normalized))


async def resolve_and_validate_endpoint(
    canonical_endpoint: str,
    *,
    allow_private_development: bool,
) -> list[str]:
    parsed = urlsplit(canonical_endpoint)
    host = parsed.hostname or ""
    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        literal_ip = None
    if literal_ip is not None:
        addresses = [literal_ip.compressed]
    else:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        loop = asyncio.get_running_loop()
        try:
            results = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise UpstreamSecurityError("Unable to resolve upstream hostname") from exc
        addresses = [result[4][0] for result in results]
    return validate_resolved_addresses(
        host, addresses, allow_private_development=allow_private_development
    )


def validate_endpoint_policy(
    canonical_endpoint: str,
    *,
    app_env: str,
    allow_private_development: bool,
) -> None:
    parsed = urlsplit(canonical_endpoint)
    if app_env.lower() != "development" and parsed.scheme != "https":
        raise UpstreamSecurityError("Production upstreams must use HTTPS")
    if parsed.scheme == "http" and not allow_private_development:
        raise UpstreamSecurityError("HTTP upstreams require explicit development configuration")


def resolve_auth_headers(auth_config_ref: str | None) -> dict[str, str]:
    if auth_config_ref is None:
        return {}
    validate_auth_config_ref(auth_config_ref)
    env_name = f"BULKHEAD_MCP_AUTH_{auth_config_ref.upper()}"
    token = os.environ.get(env_name)
    if not token:
        raise UpstreamConfigurationError(
            f"Authentication secret for reference {auth_config_ref} is not configured"
        )
    return {"Authorization": f"Bearer {token}"}


def validate_auth_config_ref(auth_config_ref: str | None) -> None:
    if auth_config_ref is not None and not _AUTH_REF.fullmatch(auth_config_ref):
        raise UpstreamSecurityError("Authentication configuration reference is invalid")


def default_ssl_context() -> ssl.SSLContext:
    return ssl.create_default_context()
