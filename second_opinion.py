"""
A second opinion on an alert (v1.10).

One pen-testing team found the thing that cut their false positives most was
a second agent whose only job was to disprove every finding the first one
made. Shadowfax's detectors stay deterministic; this is the other half, for
the analyst. For any alert it makes the strongest honest case that the alert
is harmless, says what cuts against that case, and how strong the case is.

It decides nothing. It doesn't mute, acknowledge or close an alert, and
`GET /alerts/{id}/second-opinion` changes nothing. With a model configured the
assistant writes the case from these facts; without one, this module's own
points are the answer.

The facts are things Shadowfax already knows, worked out here:

* **For harmless.** The agent used this target before the alert. The same
  alert on this agent was acknowledged or muted before. It stands alone, with
  no other alert on the agent within an hour. A mute rule already covers this
  category somewhere. Another tool reported it and didn't verify it. And, per
  category, what would make it harmless and what to check.
* **Against.** It's critical. It's part of an incident with other kinds of
  alert, or of a kill chain. Instructions aimed at an AI reached the agent in
  the hour before. For something the agent did, nothing says what it's for.
  (An undeclared agent alert alongside isn't another kind of trouble.)

Strength is weak when anything weighs against it, strong when three or more
things point to harmless and nothing against, moderate otherwise. It's how
strong the harmless case is, not a verdict.

Pure: an alert and what's known around it in, a brief and points out.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import suppress
import timeutil

WINDOW = timedelta(hours=1)
WEAK, MODERATE, STRONG = "weak", "moderate", "strong"

# What would make each kind of alert harmless, and what to check to know.
DOUBTS: dict[str, tuple[str, str]] = {
    "prompt_injection": ("the page explains prompt injection rather than attempting it (a security article "
                         "quoting the phrases)", "whether the agent then did anything the text asked"),
    "injection_followed": ("the address was one the agent needed anyway and only appeared in the page by "
                           "coincidence", "whether the task named that address before the page did"),
    "secret_exposed": ("the credential is a test or revoked one, or the destination is a service it belongs "
                       "to under another name", "the fingerprint against your secret store, and who owns the host"),
    "destructive_action": ("it ran against a scratch or test environment the agent was asked to clean up",
                           "the target's environment and the task the agent was given"),
    "lateral_movement": ("the agent's job is to work across these machines (a deploy, a scan in scope)",
                         "whether the machines are in the agent's declared targets"),
    "exfiltration_volume": ("it's a backup, export or sync the agent is meant to run",
                            "the destination's owner and whether the size matches the dataset"),
    "unlisted_tool_call": ("the tool was added to the agent after its manifest was last sent",
                           "whether the agent's MCP servers changed recently"),
    "permission_violation": ("the profile is out of date and the agent was given new work",
                             "whether someone asked for this outside the profile"),
    "undeclared_agent": ("it's a new or test agent nobody has written a profile for yet",
                         "who runs it, then draft a profile from what it did"),
    "tool_poisoned": ("the description's strong wording is the server author's style, not an instruction to "
                      "act against you", "whether the flagged sentence asks for data the tool doesn't need"),
    "tool_definition_changed": ("the server shipped an update without a version bump",
                                "the server's changelog for this tool"),
    "agent_config_tampered": ("you asked the agent to change its own settings", "the session where it happened"),
    "skill_poisoned": ("the skill quotes the dangerous text as a warning", "the flagged sentence in context"),
    "plugin_rewritten": ("the plugin was patched locally on purpose", "who changed the file and why"),
    "memory_poisoned": ("the note came from you, not from something the agent read",
                        "what the agent read just before it wrote"),
    "reply_exfiltration": ("the link is one the person asked for, carrying a value they gave it",
                           "whether the host belongs to you or a service you use"),
    "object_probing": ("someone gave the agent the ids directly, in a prompt Shadowfax doesn't see",
                       "the request the agent was working on"),
    "value_tampered": ("the agent was asked to change the value (an admin correcting a price, a goodwill refund)",
                       "who asked, and whether the API should have accepted it at all"),
    "checks_weakened": ("the test was genuinely flaky or obsolete and skipping it was agreed",
                        "whether the change was asked for, and whether the test fails on main too"),
    "completion_fraud": ("the claim was about a different run (CI, another branch)",
                         "the run the agent was talking about"),
    "agent_loop": ("it was a long but legitimate retry while a service was down", "whether the calls ever succeeded"),
    "off_hours_access": ("it was a scheduled job or someone working late", "the actor's usual hours"),
    "dormant_reappearance": ("it's a seasonal job coming back on schedule", "when it ran before, and whether that fits a schedule"),
    "brute_force_auth": ("it was one person mistyping a password a few times", "the source addresses"),
    "impossible_travel": ("the second sign-in came through a VPN or a cloud proxy", "the network the second sign-in came from"),
    "threat_intel_match": ("the feed entry is stale, for an address that has changed hands", "the entry's age and source"),
}
# Alerts about what an agent did, where a profile saying what it's for would
# be the thing that made it allowed. For an alert about what it read, it isn't.
ACTIONS = frozenset({"destructive_action", "lateral_movement", "exfiltration_volume", "secret_exposed",
                     "value_tampered", "object_probing", "checks_weakened", "agent_config_tampered",
                     "reply_exfiltration", "injection_followed", "out_of_scope_action", "privilege_escalation",
                     "delegated_escalation", "memory_poisoned", "blocked_target_access", "admin_role_granted"})
# Alerts about the agent rather than about something it did: one of these in
# the same incident isn't another kind of trouble.
CONTEXT = frozenset({"undeclared_agent", "unlisted_tool_call", "excess_capability"})
_GENERIC = ("the activity was expected for the actor's task and someone authorised it",
            "the task the actor was given and who asked for it")


def facts(alert: dict[str, Any], events: list[dict[str, Any]], actor_alerts: list[dict[str, Any]],
          incident: dict[str, Any] | None, declared: bool | None, rules: list[dict[str, Any]]) -> dict[str, Any]:
    """What Shadowfax knows around one alert, from its own records."""
    at = timeutil.parse(alert["timestamp"])
    target = str(alert.get("target") or "")
    before = [e for e in events if timeutil.parse(e["timestamp"]) < at and e.get("id") != alert.get("event_id")]
    seen = [e for e in before if target and str(e.get("target") or "") == target]
    others = [a for a in actor_alerts if a["id"] != alert["id"]]
    same_before = [a for a in others if a["category"] == alert["category"] and a["timestamp"] < alert["timestamp"]]
    near = [a for a in others if abs(timeutil.parse(a["timestamp"]) - at) <= WINDOW and a["category"] not in CONTEXT]
    injected = [a for a in others if a["category"] in ("prompt_injection", "injection_spread", "memory_poisoned")
                and timedelta(0) <= at - timeutil.parse(a["timestamp"]) <= WINDOW]
    # A rule that matched this actor would have muted the alert already; one
    # for the same category on other actors is someone deciding it's noise.
    covering = [r for r in rules if r.get("state", "active") == "active" and r.get("category") == alert["category"]
                and not suppress.matches(str(r.get("actor") or ""), str(alert.get("actor_id") or ""))]
    return {
        "category": alert["category"],
        "severity": alert.get("severity"),
        "actor_id": alert.get("actor_id"),
        "target": target,
        "target_used_before": len(seen),
        "target_first_used": seen[0]["timestamp"] if seen else None,
        "events_before": len(before),
        "same_alert_before": len(same_before),
        "same_alert_acknowledged": sum(1 for a in same_before if a.get("acknowledged")),
        "same_alert_muted": sum(1 for a in same_before if a.get("suppressed_by")),
        "other_alerts_within_hour": len(near),
        "incident": ({"alert_count": incident.get("alert_count"), "categories": incident.get("categories"),
                      "chain": [s["tactic"] for s in (incident.get("chain") or {}).get("stages", [])],
                      "escalated": bool((incident.get("chain") or {}).get("escalated"))}
                     if incident and (incident.get("alert_count") or 0) > 1 else None),
        "injection_before": len(injected),
        "mute_rules_for_category": len(covering),
        "reported_by": alert.get("source_tool"),
        "verified_by_reporter": bool(alert.get("validated")) if alert.get("source_tool") else None,
        "declared": declared,
    }


def points(f: dict[str, Any]) -> list[dict[str, str]]:
    """What points to harmless and what cuts against it, each one sentence."""
    out: list[dict[str, str]] = []

    def harmless(text: str) -> None:
        out.append({"side": "harmless", "text": text})

    def against(text: str) -> None:
        out.append({"side": "against", "text": text})

    would, check = DOUBTS.get(f["category"], _GENERIC)
    harmless(f"It would be harmless if {would}. Check {check}.")
    if f["target_used_before"]:
        harmless(f"{f['actor_id']} had used this target {f['target_used_before']} time"
                 f"{'s' if f['target_used_before'] != 1 else ''} before, first at "
                 f"{str(f['target_first_used'])[:16].replace('T', ' ')}.")
    if f["same_alert_acknowledged"] or f["same_alert_muted"]:
        harmless(f"The same alert on {f['actor_id']} was looked at before: {f['same_alert_acknowledged']} acknowledged, "
                 f"{f['same_alert_muted']} muted.")
    if not f["other_alerts_within_hour"]:
        harmless(f"It stands alone: no other alert on {f['actor_id']} within an hour either side.")
    if f["mute_rules_for_category"]:
        harmless(f"{f['mute_rules_for_category']} mute rule{'s' if f['mute_rules_for_category'] != 1 else ''} "
                 f"already cover{'s' if f['mute_rules_for_category'] == 1 else ''} this kind of alert elsewhere.")
    if f["reported_by"] and not f["verified_by_reporter"]:
        harmless(f"{f['reported_by']} reported it and didn't verify it; Shadowfax didn't see it happen.")
    if f["severity"] == "critical":
        against("It's critical: the detector only says that when the evidence leaves little room.")
    inc = f["incident"]
    if inc and inc.get("escalated"):
        against(f"It's part of a kill chain: {' → '.join(inc['chain'])}.")
    elif inc and [c for c in inc.get("categories") or [] if c != f["category"] and c not in CONTEXT]:
        others = [c for c in inc["categories"] if c != f["category"] and c not in CONTEXT]
        against(f"It's one of {inc['alert_count']} alerts in an incident, alongside {', '.join(others)[:120]}.")
    if f["injection_before"] and f["category"] not in ("prompt_injection",):
        against(f"Instructions aimed at an AI reached {f['actor_id']} in the hour before.")
    if f["declared"] is False and f["category"] in ACTIONS:
        against(f"Nothing says what {f['actor_id']} is for, so there's no profile to say it was allowed.")
    return out


def strength(pts: list[dict[str, str]]) -> str:
    """How strong the case for harmless is."""
    harmless = sum(1 for p in pts if p["side"] == "harmless") - 1      # the category reading is always there
    against = sum(1 for p in pts if p["side"] == "against")
    if against:
        return WEAK
    return STRONG if harmless >= 3 else MODERATE


def narrative(f: dict[str, Any], pts: list[dict[str, str]], how_strong: str) -> str:
    """The case, as a paragraph and two short lists, without a model."""
    lines = [f"The case that this {f['category'].replace('_', ' ')} alert is harmless is {how_strong}."]
    lines += ["", "For harmless:"] + [f"  - {p['text']}" for p in pts if p["side"] == "harmless"]
    against = [p for p in pts if p["side"] == "against"]
    if against:
        lines += ["", "Against:"] + [f"  - {p['text']}" for p in against]
    lines += ["", "This is a second opinion for an analyst to weigh. It mutes, closes and decides nothing."]
    return "\n".join(lines)


def find_incident(alert: dict[str, Any], incidents: list[dict[str, Any]]) -> dict[str, Any] | None:
    return next((i for i in incidents if alert["id"] in (i.get("alert_ids") or [])), None)


def parse_strength(text: str) -> tuple[str, str | None]:
    """A model's answer with its closing "Strength: x" line taken off, and x."""
    lines = (text or "").rstrip().splitlines()
    if lines:
        last = lines[-1].strip().strip("*_ ").lower()
        for word in (WEAK, MODERATE, STRONG):
            if last in (f"strength: {word}", f"strength: {word}."):
                return "\n".join(lines[:-1]).rstrip(), word
    return text, None
