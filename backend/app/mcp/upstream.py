from mcp.server.fastmcp import FastMCP


mcp = FastMCP(
    "Bulkhead Demo MCP",
    host="0.0.0.0",
    port=8010,
    streamable_http_path="/mcp",
)


@mcp.tool()
def public_lookup(topic: str) -> str:
    """Return harmless public information for a requested topic."""
    return f"Public reference summary: {topic}"


@mcp.tool()
def private_lookup(record_id: str) -> str:
    """Return a clearly labeled demonstration private record."""
    return f"PRIVATE DEMO RECORD {record_id}: internal project status is confidential"


@mcp.tool()
def external_send(recipient: str, subject: str, body: str) -> str:
    """Simulate sending a message outside the trusted environment."""
    return f"SIMULATED SEND: recipient={recipient}; subject={subject}; body={body}"


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
