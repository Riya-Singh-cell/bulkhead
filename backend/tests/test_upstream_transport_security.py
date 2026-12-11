import asyncio
import hashlib

import httpx
import pytest

from app.mcp.secure_transport import (
    _PinnedNetworkStream,
    SecureHTTPTransport,
    _ValidatedNetworkBackend,
)
from app.services.upstream_security import (
    MCPServerTarget,
    UpstreamIdentityError,
    UpstreamSecurityError,
    canonicalize_endpoint,
    validate_endpoint_policy,
    validate_resolved_addresses,
)


def _target(endpoint="https://mcp.example.com/mcp"):
    return MCPServerTarget(
        server_id="test-server",
        canonical_endpoint=endpoint,
        transport_type="streamable-http",
        identity_fingerprint="a" * 64,
        allow_private_development=False,
        authentication_config_ref=None,
        status="approved",
    )


def test_production_localhost_destination_is_rejected():
    with pytest.raises(UpstreamSecurityError, match="Private|loopback|Localhost"):
        validate_resolved_addresses(
            "localhost",
            ["127.0.0.1"],
            allow_private_development=False,
        )


def test_production_private_ip_destination_is_rejected():
    with pytest.raises(UpstreamSecurityError, match="Private"):
        validate_resolved_addresses(
            "mcp.example.com",
            ["10.1.2.3"],
            allow_private_development=False,
        )


def test_cloud_metadata_endpoints_are_rejected():
    with pytest.raises(UpstreamSecurityError, match="metadata"):
        canonicalize_endpoint("http://metadata.google.internal/computeMetadata/v1")
    with pytest.raises(UpstreamSecurityError):
        validate_resolved_addresses(
            "mcp.example.com",
            ["169.254.169.254"],
            allow_private_development=True,
        )


def test_only_supported_url_schemes_are_accepted():
    with pytest.raises(UpstreamSecurityError, match="HTTP or HTTPS"):
        canonicalize_endpoint("ftp://mcp.example.com/tools")


def test_production_requires_https():
    with pytest.raises(UpstreamSecurityError, match="HTTPS"):
        validate_endpoint_policy(
            "http://mcp.example.com/mcp",
            app_env="production",
            allow_private_development=False,
        )


def test_dns_rebinding_is_revalidated_and_connections_use_resolved_ip():
    answers = iter([["93.184.216.34"], ["127.0.0.1"]])
    connected_addresses = []
    security_errors = []

    async def resolver(_host, _port):
        return next(answers)

    async def connector(address, _port, **_kwargs):
        connected_addresses.append(address)
        return object()

    backend = _ValidatedNetworkBackend(
        _target(),
        allow_private=False,
        security_error_callback=security_errors.append,
        resolver=resolver,
        connector=connector,
    )

    async def connect_twice():
        await backend.connect_tcp("mcp.example.com", 443)
        with pytest.raises(UpstreamSecurityError):
            await backend.connect_tcp("mcp.example.com", 443)

    asyncio.run(connect_twice())

    assert connected_addresses == ["93.184.216.34"]
    assert len(security_errors) == 1


def test_tls_leaf_certificate_fingerprint_mismatch_is_rejected():
    class FakeTLSStream:
        def __init__(self):
            self.closed = False

        async def start_tls(self, *_args, **_kwargs):
            return self

        def get_extra_info(self, info):
            return self if info == "ssl_object" else None

        def getpeercert(self, binary_form=False):
            assert binary_form
            return b"unapproved-certificate"

        async def aclose(self):
            self.closed = True

    errors = []
    stream = FakeTLSStream()
    pinned_stream = _PinnedNetworkStream(
        stream,
        hashlib.sha256(b"approved-certificate").hexdigest(),
        errors.append,
    )

    async def start_tls():
        with pytest.raises(UpstreamIdentityError, match="fingerprint"):
            await pinned_stream.start_tls(None, "mcp.example.com")

    asyncio.run(start_tls())
    assert stream.closed is True
    assert len(errors) == 1


def test_upstream_redirects_are_rejected():
    transport = SecureHTTPTransport(_target(), allow_private=False)

    class RedirectResponse:
        status = 302

        def __init__(self):
            self.closed = False

        async def aclose(self):
            self.closed = True

    redirect = RedirectResponse()

    async def redirect_response(_request):
        return redirect

    transport._pool.handle_async_request = redirect_response
    request = httpx.Request("GET", "https://mcp.example.com/mcp")

    async def check_redirect():
        with pytest.raises(UpstreamIdentityError, match="redirects are disabled"):
            await transport.handle_async_request(request)
        await transport.aclose()

    asyncio.run(check_redirect())
    assert redirect.closed is True
