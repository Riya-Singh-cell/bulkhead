import time
import uuid
from datetime import UTC, datetime
from typing import Any

import jsonschema
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from app.mcp.secure_transport import secure_mcp_http_client
from app.services.upstream_security import MCPServerTarget, UpstreamSecurityError


class UpstreamUnavailableError(RuntimeError):
    pass


async def list_upstream_tools(
    target: MCPServerTarget,
    *,
    allow_pending: bool = False,
) -> list[dict[str, Any]]:
    try:
        async with secure_mcp_http_client(target, allow_pending=allow_pending) as http_client:
            async with streamable_http_client(
                target.canonical_endpoint, http_client=http_client
            ) as (read_stream, write_stream, _):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    result = await session.list_tools()
                    return [
                        {
                            "name": tool.name,
                            "description": tool.description,
                            "inputSchema": tool.inputSchema,
                        }
                        for tool in result.tools
                    ]
    except UpstreamSecurityError:
        raise
    except Exception as exc:
        raise UpstreamUnavailableError(f"Unable to reach MCP upstream: {exc}") from exc


async def call_upstream_tool(
    target: MCPServerTarget,
    tool_name: str,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    started = time.perf_counter()
    request_id = str(uuid.uuid4())
    try:
        async with secure_mcp_http_client(target) as http_client:
            async with streamable_http_client(
                target.canonical_endpoint, http_client=http_client
            ) as (read_stream, write_stream, _):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    tools = await session.list_tools()
                    manifest = next((tool for tool in tools.tools if tool.name == tool_name), None)
                    if manifest is None:
                        return {
                            "request_id": request_id,
                            "decision": "DENY",
                            "reason": "Tool is not registered upstream",
                            "latency_ms": round((time.perf_counter() - started) * 1000, 3),
                        }

                    try:
                        jsonschema.validate(arguments, manifest.inputSchema)
                    except jsonschema.ValidationError as exc:
                        return {
                            "request_id": request_id,
                            "decision": "DENY",
                            "reason": f"Argument validation failed: {exc.message}",
                            "latency_ms": round((time.perf_counter() - started) * 1000, 3),
                        }

                    result = await session.call_tool(tool_name, arguments)
                    content = [item.model_dump(mode="json", exclude_none=True) for item in result.content]
                    return {
                        "request_id": request_id,
                        "decision": "ALLOW",
                        "reason": "Upstream tool call permitted",
                        "latency_ms": round((time.perf_counter() - started) * 1000, 3),
                        "response_metadata": {
                            "is_error": result.isError,
                            "content_types": [item.get("type") for item in content],
                            "timestamp": datetime.now(UTC).isoformat(),
                            "confidential_payload_redacted": True,
                        },
                        "content": content,
                    }
    except UpstreamSecurityError:
        raise
    except Exception as exc:
        raise UpstreamUnavailableError(f"Unable to execute MCP tool: {exc}") from exc
