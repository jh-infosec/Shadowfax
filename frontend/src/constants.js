// Shared constants for severity presentation, used by every component that
// renders an alert.

// Five levels, shared across the portfolio by findings-envelope.md. Shadowfax's
// own detectors emit the top four; `info` arrives over the findings envelope.
export const SEVERITIES = ["critical", "high", "medium", "low", "info"];

// `external` covers subjects that are not people, agents or service accounts --
// a file, a host, a log workspace named by an ingested findings envelope.
export const ACTOR_TYPES = ["human", "ai_agent", "service_account", "external"];

export const SEVERITY_COLOUR = {
  critical: "var(--crit)",
  high: "var(--high)",
  medium: "var(--med)",
  low: "var(--low)",
  info: "var(--info)",
};

export const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

// v1.41: the detectors' categories in families, for the category filter.
// Anything not listed (a category another tool reported) goes under Other.
export const CATEGORY_FAMILIES = [
  ["Secrets and credentials", ["credential_harvested", "secret_exposed", "secret_saved", "session_token_reuse",
    "canary_triggered"]],
  ["Ways in and staying in", ["remote_access_opened", "persistence_planted", "lateral_movement",
    "privilege_escalation", "delegated_escalation", "admin_role_granted", "admin_account_created",
    "dev_server_exposed"]],
  ["Data leaving", ["exfiltration_volume", "reply_exfiltration", "repo_exfiltrated"]],
  ["Instructions and injection", ["prompt_injection", "injection_followed", "injection_spread",
    "untrusted_instructions", "unread_code_run", "memory_poisoned"]],
  ["Tools, MCP and plugins", ["tool_poisoned", "tool_definition_changed", "mcp_server_deprecated",
    "mcp_server_trojan", "mcp_exposed", "mcp_vulnerable", "skill_poisoned", "plugin_hook_dangerous",
    "plugin_rewritten", "repo_autorun", "malicious_package"]],
  ["The agent's own setup", ["agent_config_tampered", "agent_went_silent", "event_unchecked", "defenses_disabled", "deny_rule_bypassed", "ai_unwatched",
    "agent_hijacked"]],
  ["Outside what it was given", ["permission_violation", "out_of_scope_action", "blocked_target_access",
    "allowlist_violation", "unlisted_tool_call", "excess_capability", "capability_drift",
    "capability_resurrection", "undeclared_agent", "object_probing", "value_tampered"]],
  ["Damage and false results", ["destructive_action", "checks_weakened", "completion_fraud", "history_rewritten",
    "agent_loop", "rate_anomaly", "token_spend_anomaly"]],
  ["Sign-ins and accounts", ["brute_force_auth", "impossible_travel", "off_hours_access", "mfa_removed",
    "console_recovery", "dormant_reappearance"]],
  ["Known bad", ["threat_intel_match"]],
  ["Shadowfax itself", ["policy_weakened", "ingest_flood", "forwarding_failed", "evidence_archived"]],
];
