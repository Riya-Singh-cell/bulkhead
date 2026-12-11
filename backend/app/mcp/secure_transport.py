import asyncio
import hashlib
import hmac
import ipaddress
import socket
from contextlib import asynccontextmanager
from typing import AsyncIterator
from urllib.parse import urlsplit

import httpcore
import httpx
from httpcore._backends.auto import AutoBackend

from app.core.config import settings
from app.services.upstream_security import (
    MCPServerTarget,
    UpstreamConfigurationError,
    UpstreamIdentityError,
    UpstreamSecurityError,
    default_ssl_context,
    development_fingerprint,
    private_network_allowed,
    resolve_auth_headers,
    validate_endpoint_policy,
    validate_resolved_addresses,
)


class _PinnedNetworkStream:
    def __init__(self, stream, expected_fingerprint: str | None, security_error_callback):
        self._stream = stream
        self._expected_fingerprint = expected_fingerprint
        self._security_error_callback = security_error_callback

    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        return await self._stream.read(max_bytes, timeout)

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        await self._stream.write(buffer, timeout)

    async def aclose(self) -> None:
        await self._stream.aclose()

    def get_extra_info(self, info: str):
        return self._stream.get_extra_info(info)

    async def start_tls(self, ssl_context, server_hostname=None, timeout=None):
        tls_stream = await self._stream.start_tls(ssl_context, server_hostname, timeout)
        ssl_object = tls_stream.get_extra_info("ssl_object")
        certificate = ssl_object.getpeercert(binary_form=True) if ssl_object is not None else None
        if not certificate:
            await tls_stream.aclose()
            error = UpstreamIdentityError("TLS peer certificate was not available")
            self._security_error_callback(error)
            raise error
        actual = hashlib.sha256(certificate).hexdigest()
        if self._expected_fingerprint is not None and not hmac.compare_digest(
            actual, self._expected_fingerprint
        ):
            await tls_stream.aclose()
            error = UpstreamIdentityError("Upstream TLS identity fingerprint does not match approval")
            self._security_error_callback(error)
            raise error
        return _PinnedNetworkStream(
            tls_stream, self._expected_fingerprint, self._security_error_callback
        )


class _ValidatedNetworkBackend:
    def __init__(
        self,
        target: MCPServerTarget,
        allow_private: bool,
        security_error_callback,
        *,
        resolver=None,
        connector=None,
    ):
        parsed = urlsplit(target.canonical_endpoint)
        self._host = parsed.hostname or ""
        self._port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self._allow_private = allow_private
        self._expected_fingerprint = target.identity_fingerprint
        self._security_error_callback = security_error_callback
        self._backend = AutoBackend()
        self._resolver = resolver or self._resolve
        self._connector = connector or self._backend.connect_tcp

    async def _resolve(self, host: str, port: int) -> list[str]:
        loop = asyncio.get_running_loop()
        results = await loop.getaddrinfo(
            host, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM
        )
        return [result[4][0] for result in results]

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options=None,
    ):
        if host.lower() != self._host.lower() or port != self._port:
            error = UpstreamIdentityError("MCP client attempted to connect to an unregistered destination")
            self._security_error_callback(error)
            raise error
        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            try:
                addresses = await self._resolver(host, port)
            except OSError as exc:
                error = UpstreamSecurityError("Unable to resolve upstream hostname")
                self._security_error_callback(error)
                raise error from exc
        else:
            addresses = [literal.compressed]

        try:
            approved_addresses = validate_resolved_addresses(
                host, addresses, allow_private_development=self._allow_private
            )
        except UpstreamSecurityError as exc:
            self._security_error_callback(exc)
            raise
        last_error = None
        for address in approved_addresses:
            try:
                stream = await self._connector(
                    address,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
                return _PinnedNetworkStream(
                    stream, self._expected_fingerprint, self._security_error_callback
                )
            except OSError as exc:
                last_error = exc
        if last_error is not None:
            raise last_error
        raise UpstreamSecurityError("No approved upstream address was available")

    async def connect_unix_socket(self, path: str, timeout: float | None = None, socket_options=None):
        raise UpstreamSecurityError("Unix-socket MCP transports are not supported")

    async def sleep(self, seconds: float) -> None:
        await self._backend.sleep(seconds)


class _CoreResponseStream(httpx.AsyncByteStream):
    def __init__(self, response: httpcore.Response):
        self._response = response

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for part in self._response.stream:
            yield part

    async def aclose(self) -> None:
        await self._response.aclose()


class SecureHTTPTransport(httpx.AsyncBaseTransport):
    def __init__(self, target: MCPServerTarget, allow_private: bool):
        self._target = target
        self._url = urlsplit(target.canonical_endpoint)
        self.security_error: UpstreamSecurityError | None = None
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=default_ssl_context(),
            network_backend=_ValidatedNetworkBackend(
                target, allow_private, self._remember_security_error
            ),
            max_connections=4,
            max_keepalive_connections=0,
            retries=0,
        )

    def _remember_security_error(self, error: UpstreamSecurityError) -> None:
        self.security_error = error

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        request_url = request.url
        expected_port = self._url.port or (443 if self._url.scheme == "https" else 80)
        actual_port = request_url.port or (443 if request_url.scheme == "https" else 80)
        if (
            request_url.scheme != self._url.scheme
            or request_url.host.lower() != (self._url.hostname or "").lower()
            or actual_port != expected_port
            or request_url.path != (self._url.path or "/mcp")
        ):
            error = UpstreamIdentityError("MCP request escaped the registered endpoint")
            self._remember_security_error(error)
            raise error

        core_request = httpcore.Request(
            method=request.method,
            url=str(request_url),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        try:
            response = await self._pool.handle_async_request(core_request)
        except Exception:
            if self.security_error is not None:
                raise self.security_error
            raise
        if 300 <= response.status < 400:
            await response.aclose()
            error = UpstreamIdentityError("Upstream redirects are disabled")
            self._remember_security_error(error)
            raise error
        return httpx.Response(
            status_code=response.status,
            headers=response.headers,
            stream=_CoreResponseStream(response),
            extensions=response.extensions,
            request=request,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


@asynccontextmanager
async def secure_mcp_http_client(
    target: MCPServerTarget,
    *,
    allow_pending: bool = False,
):
    if target.transport_type != "streamable-http":
        raise UpstreamConfigurationError("Unsupported MCP transport type")
    if not allow_pending and getattr(target, "status", "approved") != "approved":
        raise UpstreamIdentityError("Upstream server is not approved")

    allow_private = private_network_allowed(
        settings.app_env,
        settings.allow_private_mcp_development,
        target.allow_private_development,
    )
    canonical = target.canonical_endpoint
    validate_endpoint_policy(
        canonical,
        app_env=settings.app_env,
        allow_private_development=allow_private,
    )
    parsed = urlsplit(canonical)
    if parsed.scheme == "http":
        expected = development_fingerprint(target.server_id, canonical)
        if not target.identity_fingerprint or not hmac.compare_digest(
            expected, target.identity_fingerprint
        ):
            raise UpstreamIdentityError("Development endpoint fingerprint does not match registration")
    elif not target.identity_fingerprint:
        raise UpstreamIdentityError("HTTPS server requires a registered TLS identity fingerprint")

    headers = resolve_auth_headers(target.authentication_config_ref)
    transport = SecureHTTPTransport(target, allow_private)
    async with httpx.AsyncClient(
        transport=transport,
        headers=headers,
        timeout=10.0,
        follow_redirects=False,
        trust_env=False,
    ) as client:
        yield client
