package bulkhead.authz

default decision := {"decision": "DENY", "reason": "No matching policy", "policy_version": "bulkhead-opa-v1"}

decision := result if {
  tool := input.tool
  permissions := input.agent_permissions
  tool in permissions
  labels := input.session.labels
  tool != "external_send"
  result := {"decision": "ALLOW", "reason": "Permitted by agent tool permissions", "policy_version": "bulkhead-opa-v1"}
}

decision := {"decision": "REQUIRE_APPROVAL", "reason": "Private taint requires approval for external transfer", "policy_version": "bulkhead-opa-v1"} if {
  input.tool == "external_send"
  input.tool in input.agent_permissions
  "PRIVATE" in input.session.labels
  not "UNTRUSTED" in input.session.labels
}

decision := {"decision": "DENY", "reason": "External transfer from combined private/untrusted taint is denied", "policy_version": "bulkhead-opa-v1"} if {
  input.tool == "external_send"
  "PRIVATE" in input.session.labels
  "UNTRUSTED" in input.session.labels
}

decision := {"decision": "DENY", "reason": "Agent lacks permission for this tool", "policy_version": "bulkhead-opa-v1"} if {
  not input.tool in input.agent_permissions
}
