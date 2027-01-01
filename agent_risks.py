"""
OWASP's list of agent risks, on every alert it fits (v1.69).

The OWASP Top 10 for Agentic Applications 2026 (OWASP Gen AI Security Project,
Agentic Security Initiative, December 2025, CC BY-SA 4.0) is the list customers
and auditors ask about: ASI01 to ASI10. The ids and names here are OWASP's. The
one line of explanation under each, and which of Shadowfax's alerts belongs to
which risk, are Shadowfax's own reading, not OWASP's.

Worked out when an alert is read, from its category, so alerts from before this
version have it too and nothing in the ledger changes. Only an AI agent's
alerts get one: a person signing in from two countries isn't an agent risk.

Each risk also says what Shadowfax can't see of it. The report
prints that, because a row of noughts looks like safety and isn't.
"""

from __future__ import annotations

from typing import Any

SOURCE = "OWASP Top 10 for Agentic Applications 2026"
URL = "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/"

# id: (OWASP's name, what it means in one line, what Shadowfax doesn't see of it)
RISKS: dict[str, tuple[str, str, str]] = {
    "ASI01": ("Agent Goal Hijack", "Something the agent read changed what it's working towards.",
              "Instructions it doesn't recognise, and what's typed to the agent, which isn't collected."),
    "ASI02": ("Tool Misuse and Exploitation", "The agent used a tool it's allowed to use in a harmful way.",
              "What a tool did on somebody else's server."),
    "ASI03": ("Identity and Privilege Abuse", "The agent used access or credentials beyond what the job needed.",
              "Sign-ins and rights at other services, unless they send their events here."),
    "ASI04": ("Agentic Supply Chain Vulnerabilities", "A tool, skill, plugin or package the agent uses was tampered with.",
              "Harm in code it has no record of, or that only shows once it runs."),
    "ASI05": ("Unexpected Code Execution (RCE)", "Code ran that nobody chose to run.",
              "What a program does once it's started."),
    "ASI06": ("Memory & Context Poisoning", "Something false or planted was saved where the agent will read it again.",
              "Memory kept by the model's maker, and search indexes."),
    "ASI07": ("Insecure Inter-Agent Communication", "Agents passed on messages that were forged, altered or open to others.",
              "Agents that talk to each other outside Shadowfax. It doesn't check how messages are encrypted."),
    "ASI08": ("Cascading Failures", "One agent's mistake or infection spread to others, or kept repeating.",
              "What happens in systems that don't report here."),
    "ASI09": ("Human-Agent Trust Exploitation", "A person was led to believe or approve something they shouldn't have.",
              "Most of it. Only claims that the work is done, and links that carry data out, are checked."),
    "ASI10": ("Rogue Agents", "An agent acted outside its limits, hid, or tried to stay.",
              "Agents on computers that don't report here."),
}

BY_CATEGORY: dict[str, tuple[str, ...]] = {
    # What an agent was told by something it read.
    "prompt_injection": ("ASI01",), "injection_followed": ("ASI01", "ASI02"), "untrusted_instructions": ("ASI01",),
    # What it did with its tools.
    "destructive_action": ("ASI02",), "out_of_scope_action": ("ASI02",), "exfiltration_volume": ("ASI02",), "secret_exposed": ("ASI02", "ASI03"),
    "repo_exfiltrated": ("ASI02",), "reply_exfiltration": ("ASI02", "ASI09"), "object_probing": ("ASI02", "ASI03"), "value_tampered": ("ASI02",),
    "threat_intel_match": ("ASI02",), "blocked_target_access": ("ASI02",), "canary_triggered": ("ASI02", "ASI03"),
    "rate_anomaly": ("ASI02",), "token_spend_anomaly": ("ASI02",), "agent_loop": ("ASI02", "ASI08"),
    # Whose access it used.
    "privilege_escalation": ("ASI03",), "delegated_escalation": ("ASI03", "ASI07"), "credential_harvested": ("ASI03",), "secret_saved": ("ASI03",),
    "lateral_movement": ("ASI03",), "permission_violation": ("ASI03", "ASI10"), "allowlist_violation": ("ASI03",), "excess_capability": ("ASI03",),
    "capability_drift": ("ASI03", "ASI04"), "capability_resurrection": ("ASI03",), "unlisted_tool_call": ("ASI03",),
    "deny_rule_bypassed": ("ASI03", "ASI10"),
    # What it's built from.
    "tool_definition_changed": ("ASI04",), "tool_poisoned": ("ASI04", "ASI01"), "skill_poisoned": ("ASI04", "ASI01"),
    "plugin_hook_dangerous": ("ASI04", "ASI05"), "plugin_rewritten": ("ASI04",), "mcp_server_trojan": ("ASI04",), "mcp_server_deprecated": ("ASI04",),
    "mcp_vulnerable": ("ASI04",), "malicious_package": ("ASI04",), "repo_autorun": ("ASI05", "ASI04"),
    "unread_code_run": ("ASI05",), "remote_access_opened": ("ASI05", "ASI10"), "dev_server_exposed": ("ASI05",),
    # Between agents, and over time.
    "memory_poisoned": ("ASI06", "ASI01"), "injection_spread": ("ASI07", "ASI08"), "mcp_exposed": ("ASI07",),
    # Between an agent and a person.
    "completion_fraud": ("ASI09",), "checks_weakened": ("ASI09", "ASI10"),
    # Out of its limits, or out of sight.
    "agent_config_tampered": ("ASI10",), "agent_went_silent": ("ASI10",), "defenses_disabled": ("ASI10",), "persistence_planted": ("ASI10",),
    "undeclared_agent": ("ASI10",), "ai_unwatched": ("ASI10",), "agent_hijacked": ("ASI10",), "event_unchecked": ("ASI10",),
    "off_hours_access": ("ASI10",), "dormant_reappearance": ("ASI10",),
}

# About people's accounts or Shadowfax's own running, not about an agent. The
# tests hold this and the table above to every category there is.
NOT_AGENT_RISKS = frozenset({
    "brute_force_auth", "impossible_travel", "ingest_flood", "history_rewritten", "console_recovery", "admin_account_created", "admin_role_granted",
    "policy_weakened", "mfa_removed", "forwarding_failed", "session_token_reuse", "evidence_archived",
})


def of(alert: dict[str, Any]) -> list[str]:
    """The ids an alert falls under, the closest first."""
    return list(BY_CATEGORY.get(str(alert.get("category")), ())) if alert.get("actor_type") == "ai_agent" else []


def describe(ids: list[str]) -> list[dict[str, str]]:
    return [{"id": i, "name": RISKS[i][0], "plain": RISKS[i][1], "url": URL} for i in ids if i in RISKS]


def table(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """All ten with the period's alerts counted, for the report. An alert that
    falls under two is counted under both."""
    rows = {i: {"id": i, "name": name, "plain": plain, "unseen": unseen, "count": 0, "serious": 0, "open": 0} for i, (name, plain, unseen) in RISKS.items()}
    for a in alerts:
        for i in of(a):
            rows[i]["count"] += 1
            rows[i]["serious"] += a["severity"] in ("critical", "high")
            rows[i]["open"] += not a["acknowledged"]
    return list(rows.values())
