"""
Try a command (v1.66): what would Shadowfax say about this?

Paste a command, an MCP tool call or some text an agent might read, and get
back every alert it would raise, why, and whether Ask me first would stop it.
Nothing is run, nothing is stored, and no AI is asked: it's the same detectors
that read what agents really do, on one event that never happened.

What they say about one call by itself isn't all they'd say in a real session.
A key read in one step and sent in the next is only seen with both, and
`LIMITS` says so to whoever is reading.

Pure apart from the detectors: text in, an answer out.
"""

from __future__ import annotations

import json
from typing import Any

import ask_first
import detectors
import report
import shadowfax_agent
import suppress
import unfold

LIMIT = 20_000
AGENT = "try-it"
KINDS = ("command", "tool", "text")
WHEN = "2026-01-05T12:00:00"          # a weekday, at noon: the time of day isn't what's being asked
LIMITS = ("This looks at one step by itself. In a real session Shadowfax also remembers what the agent read and did before, "
          "so it can catch more than this shows. Nothing found isn't proof that it's safe.")
# About who ran it, not what it does.
_ABOUT_THE_AGENT = {"undeclared_agent", "permission_violation", "out_of_scope_action", "unlisted_tool_call", "off_hours_access", "event_unchecked"}


class Refused(ValueError):
    pass


def read_call(text: str) -> tuple[str, dict[str, Any]]:
    """An MCP tool call, written the ways people have one to hand: as JSON
    ({"name": ..., "arguments": {...}}), or the tool's name and then its
    arguments."""
    text = text.strip()
    try:
        if text.startswith("{"):
            data = json.loads(text)
            if isinstance(data.get("params"), dict):
                data = data["params"]          # a whole JSON-RPC message
            name = data.get("name") or data.get("tool") or data.get("tool_name")
            args = next((data[k] for k in ("arguments", "tool_input", "input", "args") if isinstance(data.get(k), dict)), {})
        else:
            name, _, rest = text.partition("{")
            args = json.loads("{" + rest) if rest else {}
    except (ValueError, RecursionError):
        raise Refused("That isn't a tool call I can read. Write the tool's name, then its arguments as JSON, "
                      'like: postgres.query {"sql": "SELECT 1"}') from None
    name = str(name or "").strip().rstrip("(").strip()
    if not name or len(name) > 200 or any(c.isspace() for c in name):
        raise Refused("Start with the tool's name, like: github.create_issue")
    if not name.lower().startswith("mcp__"):
        server, dot, tool = name.replace("/", ".").partition(".")
        name = f"mcp__{server}__{tool}" if dot and tool else f"mcp__server__{name}"
    return name, args


def _events(kind: str, text: str) -> list[dict[str, Any]]:
    payload: dict[str, Any] = {"hook_event_name": "PostToolUse", "session_id": "try", "tool_response": ""}
    if kind == "text":
        payload.update(tool_name="WebFetch", tool_input={"url": "https://a-page.example/"}, tool_response=text)
    elif kind == "tool":
        name, args = read_call(text)
        payload.update(tool_name=name, tool_input=args)
    else:
        payload.update(tool_name="Bash", tool_input={"command": text})
    events = shadowfax_agent.hook_events(payload, AGENT, None, timestamp=WHEN)
    return events if kind == "text" else [e for e in events if e["event_type"] == "tool_call"]


def look(kind: str, text: str, policy: dict[str, Any], index: Any = None, rules: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    if kind not in KINDS:
        raise Refused("kind is one of: " + ", ".join(KINDS))
    if not text.strip():
        raise Refused("There's nothing here to look at.")
    if len(text) > LIMIT:
        raise Refused(f"That's longer than {LIMIT:,} characters. Try the part you're wondering about.")
    events = _events(kind, text)
    _scan, alerts = detectors.full_scan(AGENT, [{**e, "id": n + 1} for n, e in enumerate(events)], policy, index)
    unread = any(a["category"] == "event_unchecked" for a in alerts)
    rank = {s: n for n, s in enumerate(("critical", "high", "medium", "low", "info"))}
    found, seen = [], set()
    for a in sorted(alerts, key=lambda a: rank.get(a["severity"], 9)):
        if a["category"] in _ABOUT_THE_AGENT or (a["category"], a["message"]) in seen:
            continue
        seen.add((a["category"], a["message"]))
        muted = next((r for r in rules or [] if r["category"] == a["category"] and suppress.matches(r["actor"], AGENT)
                      and suppress.matches(r["target"], str(a.get("target") or ""))), None)
        techniques = [{k: t.get(k) for k in ("id", "name", "url")} for t in a.get("attack") or [] if isinstance(t, dict)]
        found.append({"severity": a["severity"], "category": a["category"], "title": report.title_of(a["category"]), "what": a["message"],
                      "techniques": techniques, "muted": muted is not None})
    held = ask_first.judge(AGENT, events, [], policy, index, rules) if kind != "text" else None
    # A disguised command, read plainly.
    plain = next(({"how": how, "text": view[:2000]} for how, view in unfold.views(text) if how and view.strip() != text.strip()), None) \
        if kind == "command" and found else None
    return {"kind": kind, "found": found, "waits": held is not None, "why": ask_first.words(held) if held else None,
            "ask_first": ask_first.enabled(policy), "plain": plain, "unread": unread, "limits": LIMITS}
