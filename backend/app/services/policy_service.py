import httpx

from app.core.config import settings


def fallback_decision(input_data: dict) -> dict:
    labels = set(input_data.get("session", {}).get("labels", []))
    tool_name = input_data["tool"]
    permissions = set(input_data.get("agent_permissions", []))

    if tool_name not in permissions:
        return {"decision": "DENY", "reason": "Agent lacks permission for this tool", "policy_version": "fallback-v1"}
    if tool_name == "external_send" and "PRIVATE" in labels:
        return {"decision": "REQUIRE_APPROVAL", "reason": "Private taint cannot be sent externally without approval", "policy_version": "fallback-v1"}
    if tool_name in {"external_send", "private_lookup"} and "UNTRUSTED" in labels:
        if tool_name == "external_send":
            return {"decision": "DENY", "reason": "Policy denies external transfer of private/untrusted tainted data", "policy_version": "fallback-v1"}
    return {"decision": "ALLOW", "reason": "Permitted by agent tool permissions", "policy_version": "fallback-v1"}


async def evaluate_policy(input_data: dict) -> dict:
    try:
        async with httpx.AsyncClient(timeout=1.5) as client:
            response = await client.post(
                f"{settings.opa_url}/v1/data/bulkhead/authz/decision",
                json={"input": input_data},
            )
            response.raise_for_status()
            result = response.json().get("result", {})
            decision = str(result.get("decision", "DENY")).upper()
            if decision not in {"ALLOW", "DENY", "REQUIRE_APPROVAL"}:
                decision = "DENY"
            return {
                "decision": decision,
                "reason": str(result.get("reason", "OPA policy decision")),
                "policy_version": str(result.get("policy_version", "opa")),
            }
    except (httpx.HTTPError, ValueError):
        return fallback_decision(input_data)
