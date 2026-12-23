"""
MITRE ATT&CK mapping for Shadowfax (v0.4).

Two things live here, kept apart on purpose:

- The **registry** (`attack_registry.json`) is the shared, portfolio-wide table
  of technique metadata (id -> name, tactic, url). Technique ids are used
  verbatim from it; nothing here generates one. It is the single place a
  technique id or name is corrected, and the same file is consumed by the other
  tools in the portfolio.

- The **category mapping** (`CATEGORY_TO_TECHNIQUES`) is Shadowfax's own opinion
  about which ATT&CK techniques each of its alert categories corresponds to.
  Destructive-action alerts don't use this: their technique is declared per
  rule in the policy, because `rm -rf` and a database drop map to different
  techniques even though both are `destructive_action`.

`enrich()` turns a list of ids into full technique objects, silently dropping
any id the registry doesn't know -- so a typo shows up as a missing badge, never
an invented technique. `validate()` (used by the tests) asserts every id the
shipped mapping and default policy reference actually exists in the registry.
"""

from __future__ import annotations
import json
from pathlib import Path
from typing import Any

REGISTRY_PATH = Path(__file__).parent / "attack_registry.json"

with open(REGISTRY_PATH, encoding="utf-8") as _f:
    _REGISTRY: dict[str, dict[str, str]] = json.load(_f).get("techniques", {})

# Shadowfax alert category -> ATT&CK technique ids. Categories with no clean
# technique (policy controls like allowlist_violation, or pure anomalies like
# rate_anomaly) map to nothing, which is honest -- not every alert is an ATT&CK
# technique.
CATEGORY_TO_TECHNIQUES: dict[str, list[str]] = {
    "brute_force_auth": ["T1110"],
    "impossible_travel": ["T1078"],
    "privilege_escalation": ["T1548"],
    "lateral_movement": ["T1021"],
    "exfiltration_volume": ["T1048"],
    "canary_triggered": ["T1552"],
    "capability_resurrection": ["T1098"],
    "dormant_reappearance": ["T1078"],
    "off_hours_access": ["T1078"],
    "out_of_scope_action": ["T1041"],
    # v0.22/v0.23: changes to Shadowfax's own accounts.
    "console_recovery": ["T1098"],
    "admin_account_created": ["T1136"],
    "admin_role_granted": ["T1098"],
    "policy_weakened": ["T1562.001"],
    "mfa_removed": ["T1556"],
    # v0.33: a replaced session token presented again -- someone holds a copy.
    "session_token_reuse": ["T1550"],
    # v0.41: removing old records from the database. Usually housekeeping, and
    # also what Indicator Removal looks like.
    "evidence_archived": ["T1070"],
    # v0.46: injection carried from one agent to another in a hand-off, and a
    # restricted agent using a better-equipped one (a confused deputy).
    "injection_spread": ["AML.T0051.001", "AML.T0053"],
    "delegated_escalation": ["T1548"],
    # v0.48: an injection written into memory agents load in later sessions.
    "memory_poisoned": ["AML.T0080.000"],
    # v0.50: a credential leaving for somewhere it doesn't belong.
    "secret_exposed": ["T1552", "T1048"],
    # v1.2: an agent stuck in a loop, burning calls and budget.
    "agent_loop": ["AML.T0034.002"],
    # v0.36: prompt injection. These are MITRE ATLAS techniques (AML.*), the
    # AI-specific counterpart to ATT&CK; ATLAS's tactic names match ATT&CK's,
    # so they sit on the same kill chain.
    "prompt_injection": ["AML.T0051.001"],
    "injection_followed": ["AML.T0051.001", "AML.T0053"],
    "tool_definition_changed": ["AML.T0110"],
    # v1.3: instructions for the model planted in a tool's definition.
    "tool_poisoned": ["AML.T0110", "AML.T0051.001"],
    # v1.4: an agent changing what watches it, and going quiet afterwards.
    "agent_config_tampered": ["AML.T0081", "T1562.001"],
    "agent_went_silent": ["T1562.001"],
    # v1.5: skills and plugins.
    "skill_poisoned": ["AML.T0110", "AML.T0051.001"],
    "plugin_hook_dangerous": ["AML.T0110", "T1546"],
    "plugin_rewritten": ["AML.T0110", "T1554"],
    # v1.7: a link or image in a reply carrying data out.
    "reply_exfiltration": ["AML.T0077", "AML.T0057"],
    # v1.8: business logic. Walking object ids is collecting what isn't the
    # agent's (OWASP API1, BOLA); a changed price or role is data manipulated
    # in transit.
    "object_probing": ["T1213"],
    "value_tampered": ["T1565.002"],
    # v1.12: a planted instruction file is indirect prompt injection the agent
    # runs because it's in its folder, like a malicious file a user opens.
    "untrusted_instructions": ["AML.T0051.001", "T1204.002"],
    # v1.13: a fake MCP server is a compromised piece of AI software in the
    # supply chain. An archived one is a known weakness, not an attack: no
    # mapping, like undeclared_agent.
    "mcp_server_trojan": ["AML.T0010.001", "T1195.002"],
    # v1.16: a repository's own config runs code when it's opened (git status,
    # the folder opened, the agent started): execution triggered by an event,
    # from a file someone was persuaded to open.
    "repo_autorun": ["T1546", "T1204.002"],
    # v1.26: a deny rule crossed: the agent's configuration changed under it,
    # a defence impaired.
    "deny_rule_bypassed": ["AML.T0081", "T1562.001"],
    # unread_code_run (v1.30): per alert (AML.T0051.001 with T1204.002 for a
    # file an instruction file said not to read; T1027 with T1059 for code
    # piped into an interpreter).
    # repo_exfiltrated (v1.28): per alert (T1567.001 a push, T1560.001 with
    # T1567, T1048 or T1537 an archive sent out).
    # remote_access_opened (v1.27): per alert, by what was opened (a reverse
    # shell T1059 and T1095, a tunnel T1572, a remote-control tool T1219).
    # secret_saved (v1.25): a weakness, not an attack, like an archived MCP
    # server: no mapping.
    # credential_harvested (v1.23): likewise, per store (T1552.001 a file,
    # T1552.004 a private key, T1555.* a password store, T1528 a token,
    # T1003.007 /proc).
    # persistence_planted (v1.19): each alert carries the technique of what
    # was set up (an SSH key T1098.004, cron T1053.003, a Run key T1547.001...),
    # like destructive_action's rules.
    # destructive_action: technique comes from the matched policy rule, not here.
    # allowlist_violation, blocked_target_access, rate_anomaly: no mapping.
    # permission_violation, undeclared_agent (v0.16): no mapping either. They
    # say an agent broke what it was *declared* to do, which is a policy fact,
    # not an adversary technique -- the same action may be both, and when it is,
    # the detector that recognises the technique raises it separately.
    # excess_capability, capability_drift, unlisted_tool_call (v0.18): no
    # mapping. They compare an agent's configuration with its declarations.
    # ingest_flood (v0.20): no mapping -- a runaway harness is not a technique,
    # and a flood that is one is better named by whoever investigates it.
}


def technique(technique_id: str) -> dict[str, str] | None:
    meta = _REGISTRY.get(technique_id)
    if meta is None:
        return None
    return {"id": technique_id, **meta}


def enrich(technique_ids: list[str] | None) -> list[dict[str, str]]:
    """Full technique objects for the given ids, skipping any not in the
    registry (so an unknown id never becomes an invented technique)."""
    out: list[dict[str, str]] = []
    for tid in technique_ids or []:
        meta = technique(tid)
        if meta is not None:
            out.append(meta)
    return out


def for_category(category: str) -> list[dict[str, str]]:
    return enrich(CATEGORY_TO_TECHNIQUES.get(category, []))


def registry() -> dict[str, dict[str, str]]:
    """The full technique table, id -> {name, tactic, url}."""
    return dict(_REGISTRY)


# Kill-chain ordering (v0.6). The MITRE ATT&CK Enterprise tactics in their
# canonical progression, earliest first. An attacker (or a rogue agent) tends to
# move *forward* through these -- gain access, escalate, move laterally, then
# exfiltrate or destroy -- so a run of one actor's alerts whose tactics advance
# in this order is a kill chain, not just a coincidental burst. `correlate.py`
# uses this to detect and escalate chains. Ranks are the list index; a tactic not
# listed (or an alert with no technique) has no rank and does not sit on the
# chain.
TACTIC_ORDER: list[str] = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]

_TACTIC_RANK = {name: i for i, name in enumerate(TACTIC_ORDER)}

# The late-stage tactics that make a chain an emergency: reaching one of these
# from an earlier stage is the actor achieving its objective (spread, steal,
# wreck).
TERMINAL_TACTICS: frozenset[str] = frozenset(
    {"Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact"}
)


def tactic_rank(tactic: str) -> int | None:
    """Position of a tactic in the kill chain, or None if it isn't a ranked
    tactic. Lower comes earlier."""
    return _TACTIC_RANK.get(tactic)


def is_terminal_tactic(tactic: str) -> bool:
    return tactic in TERMINAL_TACTICS


def validate(policy: dict[str, Any] | None = None) -> list[str]:
    """Return any technique ids referenced by the category mapping or the given
    policy's destructive-action rules that are missing from the registry. Empty
    means everything resolves -- the invariant the tests enforce."""
    referenced: set[str] = set()
    for ids in CATEGORY_TO_TECHNIQUES.values():
        referenced.update(ids)
    if policy:
        for rule in policy.get("destructive_action_rules", []):
            referenced.update(rule.get("attack", []))
    return sorted(tid for tid in referenced if tid not in _REGISTRY)
