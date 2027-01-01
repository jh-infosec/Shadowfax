"""
The activity report (v1.65).

What a customer, an auditor or a manager asks about AI agents is short: which
ones did you run, what did they do, what went wrong, who dealt with it, and how
do I know you didn't edit this? The dashboard answers all of that for somebody
sitting in front of it. This puts it on paper for a period.

It's only worth something if it can be believed, so:

* **It's counted, not written.** Every figure is worked out from the ledger and
  the alerts. No model writes any of it.
* **It says what it can't know**: AI tools seen on a computer that weren't
  watched, days before Shadowfax was there, events moved to an archive, alerts
  somebody muted, agents the person making it left out. The sample data
  Shadowfax starts with is never counted.
* **A saved report is in the ledger**, with its number and its main figures. A
  copy with other figures in it can be told from the real one.
* It isn't a certificate, and says so.

Pure: `build` takes rows and gives back a document. `app.py` fetches the rows
and `ReportDrawer.jsx` lays it out.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from datetime import date, datetime, timedelta
from statistics import median
from typing import Any

import agent_risks
import cases
import correlate
import detectors
import seed_data
import suppress

EVENT_TYPE = "report_made"
MAX_DAYS = 366
MAX_LISTED = 60             # critical and high alerts named one by one
MAX_TEXT = 120              # who it's for, who made it
SERIOUS = ("critical", "high")
ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
# Context for other alerts, not a finding: it's said under the agents instead.
_CONTEXT = {"undeclared_agent"}
_KINDS = [
    ("commands", re.compile(r"^(?:bash|powershell|shell|exec|exec_command|terminal|sh)$", re.I)),
    ("files changed", re.compile(r"^(?:write|edit|multiedit|notebookedit|delete|apply_patch)$", re.I)),
    ("files read", re.compile(r"^(?:read|grep|glob|ls|notebookread|view)$", re.I)),
    ("web pages", re.compile(r"^(?:webfetch|websearch|web_fetch|fetch|web_search)$", re.I)),
    ("connected tools", re.compile(r"^mcp__", re.I)),
]
# The rest of correlate's phrases read well as they are; these don't on paper,
# or have none.
_TITLES = {
    "prompt_injection": "hidden instructions in something an agent read", "injection_followed": "an agent doing what a planted instruction said",
    "tool_definition_changed": "a tool rewritten under the same name", "threat_intel_match": "contact with an address on a threat list",
    "completion_fraud": "work claimed that wasn't done", "token_spend_anomaly": "unusual AI spending",
    "session_token_reuse": "an old sign-in used again", "credential_harvested": "passwords or keys read or sent",
    "destructive_action": "something deleted or overwritten",
}
_WHAT = {
    "policy_changed": "changed what Shadowfax looks for", "user_created": "added an account", "user_role_changed": "changed an account's role",
    "user_disabled": "disabled an account", "user_enabled": "enabled an account", "api_key_created": "made an API key",
    "api_key_revoked": "revoked an API key", "password_reset": "reset a password", "console_password_reset": "reset a password from the server",
    "totp_disabled": "turned two-factor off", "totp_reset": "removed an account's two-factor", "events_archived": "moved old events to an archive",
    "intel_feed_change": "changed a threat list", suppress.CHANGE_EVENT: "changed what is muted",
}
CHANGE_TYPES = tuple(_WHAT)


class Refused(ValueError):
    """The period or the text can't be used, in words for the person asking."""


def period(start: str, end: str, today: date) -> tuple[date, date]:
    """Both days are included. UTC, as the ledger is."""
    try:
        a, b = date.fromisoformat(str(start)[:10]), date.fromisoformat(str(end)[:10])
    except ValueError:
        raise Refused("the dates have to look like 2026-12-01") from None
    if b < a:
        raise Refused("the last day is before the first")
    if a > today:
        raise Refused("that period hasn't started")
    if (b - a).days >= MAX_DAYS:
        raise Refused(f"a report covers at most {MAX_DAYS} days")
    return a, b


def clean(text: Any) -> str:
    """One line of what somebody typed."""
    line = "".join(c if c.isprintable() else " " for c in str(text or ""))
    return re.sub(r"\s+", " ", line).strip()[:MAX_TEXT]


def title_of(category: str) -> str:
    said = _TITLES.get(category) or correlate._CATEGORY_PHRASE.get(category) or category.replace("_", " ")
    return said[:1].upper() + said[1:]


def _short(message: str, most: int = 220) -> str:
    """The first sentence of an alert: what happened, without the advice."""
    text = re.sub(r"\s+", " ", str(message or "")).strip()
    text = re.split(r"(?<=[a-z0-9)'\"])\. (?=[A-Z])", text)[0].rstrip(".")
    text = re.sub(r" \(tool call matched '[^']*'\)", "", text)
    text = text[:1].upper() + text[1:]
    return text if len(text) <= most else text[:most - 1].rstrip() + "\u2026"


def _when(ts: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "")[:26])
    except ValueError:
        return None


def kind_of(tool: Any) -> str:
    return next((name for name, rx in _KINDS if rx.search(str(tool or ""))), "other actions")


def is_sample(event: dict[str, Any]) -> bool:
    return (event["actor_id"], str(event["timestamp"])[:19], event["event_type"], event["target"]) in _SAMPLE


_SAMPLE = {(e["actor_id"], str(e["timestamp"])[:19], e["event_type"], e["target"]) for e in seed_data.SAMPLE_EVENTS}


def _dealt_with(updates: list[dict[str, Any]]) -> dict[str, tuple[str, str]]:
    """{alert id: (who last marked it dealt with, when)} from the ledger."""
    out: dict[str, tuple[str, str]] = {}
    for e in updates:
        meta = e.get("metadata") or {}
        if e.get("event_type") != cases.UPDATE or meta.get("subject_kind") != "alert":
            continue
        changes, alert = meta.get("changes") or [], str(meta.get("subject_id"))
        if "acknowledged" in changes:
            out[alert] = (str(meta.get("author") or "?"), str(e["timestamp"]))
        elif any(str(c).startswith("reopened") for c in changes):
            out.pop(alert, None)
    return out


def _went_ahead(held: dict[str, Any], calls: list[dict[str, Any]]) -> bool:
    """Whether the same call was reported as run soon after it waited."""
    at = _when(held["timestamp"])
    for c in calls:
        then = _when(c["timestamp"])
        if c["target"] == held["target"] and at and then and timedelta(minutes=-1) <= then - at <= timedelta(minutes=60):
            return True
    return False


def _took(alert: dict[str, Any], at: str) -> float | None:
    a, b = _when(alert["timestamp"]), _when(at)
    return max(0.0, (b - a).total_seconds() / 60) if a and b else None


def span(minutes: float | None) -> str | None:
    if minutes is None:
        return None
    if minutes < 1:
        return "under a minute"
    if minutes < 90:
        n, unit = round(minutes), "minute"
    elif minutes < 48 * 60:
        n, unit = round(minutes / 60), "hour"
    else:
        n, unit = round(minutes / 1440), "day"
    return f"{n} {unit}{'' if n == 1 else 's'}"


def _change(event: dict[str, Any]) -> dict[str, Any]:
    m = event.get("metadata") or {}
    kind = event["event_type"]
    who = m.get("by") or m.get("created_by") or m.get("changed_by") or m.get("reset_by") or m.get("archived_by") or m.get("os_user") or m.get("attempted_username") or "?"
    more = ""
    if kind == "policy_changed":
        more = ", ".join(str(c).replace("_", " ") for c in (m.get("changed") or [])[:5])
        if m.get("switched_off"):
            more += f" (switched off: {', '.join(str(c).replace('_', ' ') for c in m['switched_off'][:5])})"
    elif kind == suppress.CHANGE_EVENT:
        more = f"{m.get('action', 'changed')}: {m.get('rule', '')}. Reason: {m.get('reason') or 'none given'}"
    elif kind in ("user_created", "user_role_changed", "user_disabled", "user_enabled", "password_reset", "console_password_reset", "totp_reset"):
        more = str(m.get("attempted_username") or "") + (f" ({m['role']})" if m.get("role") else "") + (f", now {m['new_role']}" if m.get("new_role") else "")
    elif kind.startswith("api_key"):
        more = str(m.get("key_label") or m.get("label") or "")
    elif kind == "intel_feed_change":
        more = f"{event.get('target') or ''}, {m.get('action') or 'changed'}"
    return {"at": event["timestamp"], "who": str(who)[:80], "what": _WHAT[kind], "more": clean(more)}


def build(*, start: date, end: date, now: datetime, version: str, calls: list[dict[str, Any]], seen: list[dict[str, Any]],
          alerts: list[dict[str, Any]], held: list[dict[str, Any]], updates: list[dict[str, Any]], changes: list[dict[str, Any]],
          ledger: dict[str, Any], archives: list[dict[str, Any]], inventory: list[dict[str, Any]], first_event: str | None,
          profiles: set[str] | None = None, leave_out: list[str] | None = None, prepared_for: str = "", prepared_by: str = "",
          short: bool = False) -> dict[str, Any]:
    """The report as data.

    `calls` are the period's tool calls, `seen` one row per actor and event type
    ({actor_id, actor_type, n, first, last}), both without sample events;
    `alerts` the period's, muted ones included. `short` leaves out what an
    outsider has no business reading: paths, commands and people's names."""
    out_ids = set(leave_out or [])
    mine: dict[str, dict[str, Any]] = {}
    for r in seen:
        if r["actor_type"] != "ai_agent" or r["actor_id"] in detectors.PLATFORM_ACTORS:
            continue
        a = mine.setdefault(r["actor_id"], {"id": r["actor_id"], "events": 0, "first": r["first"], "last": r["last"]})
        a["events"] += int(r["n"])
        a["first"], a["last"] = min(a["first"], r["first"]), max(a["last"], r["last"])
    # A subagent is its session's work: `laptop:Explore` is counted under `laptop`.
    parent = {i: i.split(":", 1)[0] if ":" in i and i.split(":", 1)[0] in mine else i for i in mine}
    everyone = sorted(set(parent.values()))
    left_out = sorted(out_ids & set(everyone))
    keep = {i for i in mine if parent[i] not in out_ids}

    agents: dict[str, dict[str, Any]] = {}
    for i in keep:
        a = agents.setdefault(parent[i], {"id": parent[i], "first": mine[i]["first"], "last": mine[i]["last"], "actions": 0, "kinds": Counter(),
                                          "subagents": 0, "serious": 0, "other": 0, "open": 0})
        a["first"], a["last"] = min(a["first"], mine[i]["first"]), max(a["last"], mine[i]["last"])
        a["subagents"] += parent[i] != i
    by_agent: dict[str, list[dict[str, Any]]] = {}
    for c in calls:
        if c["actor_id"] in keep:
            a = agents[parent[c["actor_id"]]]
            a["actions"] += 1
            a["kinds"][kind_of(c["tool"])] += 1
            by_agent.setdefault(c["actor_id"], []).append(c)

    waited = [h for h in held if h["actor_id"] in keep]
    waited_ids = {h["id"] for h in waited}
    dealt = _dealt_with(updates)
    ours = [a for a in alerts if a["actor_id"] in keep and a["event_id"] not in waited_ids]
    muted = [a for a in ours if a.get("suppressed_by")]
    no_profile = sorted({parent[a["actor_id"]] for a in ours if a["category"] in _CONTEXT})
    found = [a for a in ours if not a.get("suppressed_by") and a["category"] not in _CONTEXT]
    for a in found:
        row = agents[parent[a["actor_id"]]]
        row["serious" if a["severity"] in SERIOUS else "other"] += 1
        row["open"] += a["severity"] in SERIOUS and not a["acknowledged"]

    groups: dict[str, dict[str, Any]] = {}
    for a in found:
        g = groups.setdefault(a["category"], {"category": a["category"], "title": title_of(a["category"]), "severity": a["severity"], "count": 0, "open": 0,
                                              "agents": set()})
        g["count"] += 1
        g["open"] += not a["acknowledged"]
        g["agents"].add(parent[a["actor_id"]])
        if ORDER.get(a["severity"], 9) < ORDER.get(g["severity"], 9):
            g["severity"] = a["severity"]
    serious = sorted((a for a in found if a["severity"] in SERIOUS), key=lambda a: (ORDER[a["severity"]], a["acknowledged"], a["timestamp"], a["id"]))
    listed = []
    for a in serious[:MAX_LISTED]:
        who, at = dealt.get(a["id"], (a.get("acknowledged_by"), None)) if a["acknowledged"] else (None, None)
        listed.append({"at": a["timestamp"], "severity": a["severity"], "agent": a["actor_id"], "title": title_of(a["category"]), "what": _short(a["message"]),
                       "open": not a["acknowledged"], "by": who, "took": span(_took(a, at)) if at else None})
    times = [t for a in serious if a["acknowledged"] and a["id"] in dealt for t in [_took(a, dealt[a["id"]][1])] if t is not None]

    counts = {s: sum(a["severity"] == s for a in found) for s in ("critical", "high", "medium", "low")}
    figures = {"agents": len(agents), "actions": sum(a["actions"] for a in agents.values()), "alerts": sum(counts.values()), **counts,
               "serious_open": sum(not a["acknowledged"] for a in serious), "waited": len(waited)}

    first_day = datetime(start.year, start.month, start.day)
    limits: list[str] = []
    began = _when(first_event)
    if began and began.date() > start:
        limits.append(f"Shadowfax's first record is from {began:%d %B %Y}. Nothing before that is known.")
    if not began:
        limits.append("Shadowfax has no records of its own yet.")
    if end >= now.date():
        limits.append(f"The period wasn't over when this was made. It covers what happened up to {now:%d %B %Y, %H:%M} UTC.")
    gone = [x for x in archives if (_when(x["cutoff"]) or first_day) > first_day]
    if gone:
        limits.append(f"{sum(int(x['events']) for x in gone):,} older events had been moved to an archive file and aren't counted here. The archive can be "
                      "checked against the ledger.")
    unwatched = sorted({(str(m.get("host") or "?"), str(ai.get("name") or ai.get("id") or "an AI tool")) for m in inventory for ai in m.get("ais") or []
                        if ai.get("can_act") and ai.get("watched") in ("not watched", "partly")})
    if unwatched:
        limits.append("AI tools found on a computer but not fully watched: " + (", ".join(sorted({n for _h, n in unwatched})) if short else
                                                                                        ", ".join(f"{n} on {h}" for h, n in unwatched[:12])
                                                                                        + (f" and {len(unwatched) - 12} more" if len(unwatched) > 12 else "")) + ". What they did isn't in this report.")
    elif not inventory:
        limits.append("No computer has sent Shadowfax a list of the AI tools on it, so others may be in use that this report doesn't know about.")
    if muted:
        limits.append(f"{len(muted)} alert{'s were' if len(muted) != 1 else ' was'} muted by a rule somebody set, and {'are' if len(muted) != 1 else 'is'} "
                      "left out of the figures.")
    if left_out:
        limits.append(f"Left out by whoever made this report: {', '.join(left_out)}.")
    if short:
        limits.append("This is the short version: single alerts, the commands that waited and who changed what are counted here and listed in the full one.")
    elif len(serious) > MAX_LISTED:
        limits.append(f"Only the first {MAX_LISTED} of {len(serious)} critical and high alerts are listed one by one. All are counted.")
    limits.append("Somebody with full control of the database could rebuild the whole record so that it fits again. A copy of the fingerprint kept somewhere "
                  "else would show that.")
    limits.append("Agents that run somewhere else, such as an AI chat in a web browser or a cloud session, can't be seen by Shadowfax.")
    limits.append("Shadowfax reports what it recognises. No alert means nothing it knows to look for was seen, which is not proof that nothing happened.")

    doc = {
        "period": {"start": start.isoformat(), "end": end.isoformat()}, "made_at": now.isoformat(timespec="seconds"), "version": version,
        "prepared_for": clean(prepared_for), "prepared_by": clean(prepared_by), "figures": figures,
        "agents": sorted(({**a, "kinds": [{"kind": k, "n": n} for k, n in sorted(a["kinds"].items(), key=lambda x: (-x[1], x[0]))],
                           "profile": not (a["id"] in no_profile if profiles is None else a["id"] not in profiles)}
                          for a in agents.values()), key=lambda a: (-a["actions"], a["id"])),
        "all_agents": everyone, "groups": sorted(({**g, "agents": sorted(g["agents"])} for g in groups.values()),
                                                 key=lambda g: (ORDER.get(g["severity"], 9), -g["count"], g["category"])),
        "owasp": {"source": agent_risks.SOURCE, "risks": agent_risks.table(found)}, "serious": listed, "serious_total": len(serious), "usual_time": span(median(times)) if times else None, "timed": len(times),
        "waited": [{"at": h["timestamp"], "agent": h["actor_id"], "what": _short((h.get("metadata") or {}).get("why") or ""),
                    "ran": _went_ahead(h, by_agent.get(h["actor_id"], []))} for h in sorted(waited, key=lambda h: h["timestamp"])][:MAX_LISTED],
        "changes": [_change(e) for e in changes][-MAX_LISTED:], "changes_total": len(changes),
        "ledger": {k: ledger.get(k) for k in ("ok", "entries", "archived", "head", "summary")}, "limits": limits,
    }
    doc["short"] = bool(short)
    if short:
        doc.update(serious=[], waited=[], changes=[])
    doc["number"] = None
    return doc


def number(doc: dict[str, Any]) -> str:
    """The report's own number: any figure changed gives another."""
    body = json.dumps({k: v for k, v in doc.items() if k != "number"}, sort_keys=True, ensure_ascii=False)
    d = hashlib.sha256(body.encode()).hexdigest()[:12].upper()
    return f"{doc['period']['end'][:7]}-{d[:4]}-{d[4:8]}-{d[8:]}"
