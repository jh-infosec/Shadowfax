"""
Sessions, step by step (v1.68).

One session of an agent, from the first thing it did to the last: every
command, file, page and hand-off in order, what came back, the alerts where they
were raised, and what it used. An alert says something happened; this is for
seeing how it got there.

* `sessions(rows, alerts, policy)`: the list. An agent connected by a hook says
  which session each event is from, and its subagents share it. Events from one
  that doesn't are split where it was quiet for half an hour.
* `steps(events, alerts, policy)`: one session. A call and what it returned are
  one step.

Built from the events already kept: nothing more is recorded for it but the
tokens (`token_usage`), which come from the agent's own log.

Pure: events in, plain data out.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any

import prices
import timeutil

USAGE = "token_usage"
QUIET_MINUTES = 30
OUTPUT = 6000                    # characters of what came back, in a step
MOST_STEPS = 3000
AGENT = "ai_agent"
_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
# Not something the agent did: the connector's own looking around.
_BEHIND = {USAGE, "config_snapshot", "ai_inventory", "mcp_server_listed", "extension_listed", "capability_manifest"}
_WRITES = {"edit", "write", "multiedit", "notebookedit", "delete"}


def base(actor_id: str, meta: dict[str, Any] | None = None) -> str:
    """The agent a subagent works for: `laptop:reviewer` is laptop's."""
    parent = (meta or {}).get("parent_agent")
    return str(parent) if isinstance(parent, str) and parent and actor_id.startswith(parent + ":") else actor_id


def _when(ts: Any) -> datetime | None:
    try:
        return timeutil.parse(str(ts))
    except (ValueError, TypeError):
        return None


def _num(value: Any) -> int:
    return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) and 0 < value < 1e12 else 0


class _Used:
    """Tokens and dollars, added up."""

    def __init__(self, policy: dict[str, Any] | None):
        self.policy, self.tokens, self.dollars, self.requests = policy, dict.fromkeys(prices.KINDS, 0), 0.0, 0
        self.models: dict[str, dict[str, Any]] = {}
        self.priced = False
        self.unpriced: set[str] = set()

    def add(self, meta: dict[str, Any]) -> None:
        used = {k: _num(meta.get(k)) for k in prices.KINDS}
        model = str(meta.get("model") or "unknown")[:120]
        cost = prices.cost(model, used, self.policy, _num(meta.get("over")), meta.get("fast") is True)
        row = self.models.setdefault(model, {"model": model, "tokens": 0, "requests": 0, "cost": None})
        for k, n in used.items():
            self.tokens[k] += n
        row["tokens"] += sum(used.values())
        row["requests"] += _num(meta.get("requests"))
        self.requests += _num(meta.get("requests"))
        if cost is None:
            self.unpriced.add(model)
        else:
            self.priced = True
            self.dollars += cost
            row["cost"] = (row["cost"] or 0) + cost

    def said(self) -> dict[str, Any] | None:
        if not self.models:
            return None
        return {"tokens": {**self.tokens, "total": sum(self.tokens.values())}, "requests": self.requests, "cost": round(self.dollars, 6) if self.priced else None,
                "unpriced": sorted(self.unpriced), "models": sorted(self.models.values(), key=lambda m: -m["tokens"]), "prices_as_of": prices.AS_OF}


def groups(rows: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Events, oldest first, split into sessions."""
    named: dict[tuple[str, str], list[dict[str, Any]]] = {}
    open_: dict[str, tuple[datetime, list[dict[str, Any]]]] = {}
    out: list[list[dict[str, Any]]] = []
    for e in rows:
        meta = e.get("metadata") if isinstance(e.get("metadata"), dict) else {}
        who = base(e["actor_id"], meta)
        session = meta.get("session_id")
        if isinstance(session, (str, int)) and str(session).strip():
            key = (who, str(session))
            if key not in named:
                named[key] = []
                out.append(named[key])
            named[key].append(e)
            continue
        ts = _when(e["timestamp"])
        last = open_.get(who)
        if last is None or ts is None or (ts - last[0]).total_seconds() > QUIET_MINUTES * 60:
            last = (ts or datetime.min, [])
            out.append(last[1])
        last[1].append(e)
        open_[who] = (ts or last[0], last[1])
    return out


def _counted(alerts: list[dict[str, Any]]) -> dict[str, int]:
    n: dict[str, int] = {}
    for a in alerts:
        n[a["severity"]] = n.get(a["severity"], 0) + 1
    return n


def _about(events: list[dict[str, Any]], alerts_by_event: dict[int, list[dict[str, Any]]], policy: dict[str, Any] | None) -> dict[str, Any]:
    used = _Used(policy)
    calls, failed, changed, commands, project = 0, 0, set(), 0, None
    found: list[dict[str, Any]] = []
    for e in events:
        meta = e.get("metadata") if isinstance(e.get("metadata"), dict) else {}
        found += alerts_by_event.get(e["id"], [])
        if e["event_type"] == USAGE:
            used.add(meta)
            project = meta.get("project") or project
        elif e["event_type"] == "tool_call":
            calls += 1
            failed += meta.get("exit_status") in ("error", "interrupted")
            tool = str(meta.get("tool") or "").lower()
            if tool in _WRITES:
                changed.add(str(meta.get("path") or e["target"]))
            commands += tool in ("bash", "powershell")
    did = [e for e in events if e["event_type"] not in _BEHIND] or events
    first, last = _when(did[0]["timestamp"]), _when(did[-1]["timestamp"])
    count = _counted(found)
    return {"id": f"e{events[0]['id']}", "agent": base(did[0]["actor_id"], did[0].get("metadata")), "start": did[0]["timestamp"], "end": did[-1]["timestamp"],
            "seconds": max(0, int((last - first).total_seconds())) if first and last else 0, "project": str(project)[:120] if project else None,
            "via": next((str(m["via"]) for e in events if isinstance(m := e.get("metadata"), dict) and m.get("via")), None),
            "calls": calls, "failed": failed, "files": len(changed), "commands": commands, "alerts": count,
            "worst": min(count, key=lambda s: _RANK.get(s, 9)) if count else None, "used": used.said()}


def sessions(rows: list[dict[str, Any]], alerts: list[dict[str, Any]], policy: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Newest first. One with nothing in it but the connector's own checks is left out."""
    by_event: dict[int, list[dict[str, Any]]] = {}
    for a in alerts:
        by_event.setdefault(a.get("event_id"), []).append(a)
    out = [_about(g, by_event, policy) for g in groups(rows) if any(e["event_type"] not in _BEHIND | {"session_ended"} for e in g)]
    return sorted(out, key=lambda s: (s["end"], s["id"]), reverse=True)


def _one_line(text: Any, limit: int = 220) -> str:
    text = re.sub(r"\s+", " ", str(text or "")).strip()
    return text if len(text) <= limit else text[:limit - 1] + "\u2026"


_KIND = {"bash": "command", "powershell": "command", "read": "read", "grep": "search", "glob": "search", "websearch": "web", "webfetch": "web",
         **dict.fromkeys(_WRITES, "write")}


def _step(e: dict[str, Any]) -> dict[str, Any]:
    meta = e.get("metadata") if isinstance(e.get("metadata"), dict) else {}
    kind, title, detail = "other", e["event_type"].replace("_", " ").capitalize(), _one_line(e["target"])
    type_ = e["event_type"]
    given = meta.get("arguments") if isinstance(meta.get("arguments"), dict) else {}
    body = ""
    if type_ in ("tool_call", "tool_call_attempt", "tool_call_held"):
        tool = str(meta.get("tool") or "tool")
        kind = _KIND.get(tool.lower(), "tool")
        title = {"command": "Ran a command", "read": "Read", "search": "Searched", "web": "Opened a page" if tool.lower() == "webfetch" else "Searched the web",
                 "write": "Deleted" if tool.lower() == "delete" else "Edited" if tool.lower() != "write" else "Wrote"}.get(kind, tool.removeprefix("mcp__").replace("__", ": "))
        body = str(meta.get("command") or "") if kind == "command" else ""
        if not body and given:
            parts = [str(given[k]) for k in ("old_string", "new_string", "content") if isinstance(given.get(k), str) and given[k]]
            body = "\n\n".join(parts) if kind == "write" and parts else json.dumps({k: v for k, v in given.items() if k not in ("file_path", "description")}, indent=1, ensure_ascii=False)
            body = "" if body == "{}" else body
        if type_ == "tool_call_held":
            kind, title = "held", "Stopped, to ask you first"
        elif type_ == "tool_call_attempt":
            title = f"About to: {title.lower()}"
    elif type_ == "tool_result":
        kind, title = "result", "Got back"
    elif type_ == "agent_handoff":
        kind, title, body = "handoff", "Handed work to" if meta.get("direction") != "result" else "Gave its answer to", str(meta.get("message") or "")
    elif type_ == "memory_loaded":
        kind, title, body = "read", "Loaded its instructions", str(meta.get("content") or "")
    elif type_ == "session_ended":
        kind, title, detail = "end", "Session ended", _one_line(meta.get("reason") or "")
    elif type_ == "config_changed":
        kind, title = "write", "Settings changed"
    elif type_ == "completion_claim":
        kind, title, detail = "said", "Said it was done", _one_line(meta.get("metric") or "").replace("_", " ")
    else:
        body = _one_line(meta.get("message") or meta.get("detail") or "", 600)
    status = meta.get("exit_status")
    return {"id": e["id"], "at": e["timestamp"], "agent": e["actor_id"], "kind": kind, "title": title, "what": detail, "tool": str(meta.get("tool") or "") or None,
            "body": body[:OUTPUT], "output": "", "failed": status in ("error", "interrupted"), "error": _one_line(meta.get("error") or "", 600), "alerts": [],
            "call": str(meta.get("tool_use_id") or "") or None}


def steps(events: list[dict[str, Any]], alerts: list[dict[str, Any]], policy: dict[str, Any] | None = None) -> dict[str, Any]:
    by_event: dict[int, list[dict[str, Any]]] = {}
    for a in alerts:
        by_event.setdefault(a.get("event_id"), []).append(a)
    ran = {str((e.get("metadata") or {}).get("tool_use_id")) for e in events if e["event_type"] == "tool_call"}
    out: list[dict[str, Any]] = []
    calls: dict[str, dict[str, Any]] = {}
    used = _Used(policy)
    for e in events:
        meta = e.get("metadata") if isinstance(e.get("metadata"), dict) else {}
        found = [{k: a.get(k) for k in ("id", "severity", "category", "message", "suppressed_by")} for a in by_event.get(e["id"], [])]
        ident = str(meta.get("tool_use_id") or "")
        if e["event_type"] == USAGE:
            used.add(meta)
            if out:
                out[-1]["spent"] = {"tokens": sum(used.tokens.values()), "cost": round(used.dollars, 6) if used.priced else None}
            continue
        if e["event_type"] == "tool_result":
            step = calls.get(ident) if ident else (out[-1] if out and out[-1]["what"] == _one_line(e["target"]) and not out[-1]["output"] and out[-1]["tool"] == meta.get("tool") else None)
            text = next((str(meta[k]) for k in ("output", "content", "response", "result") if isinstance(meta.get(k), str)), "")
            if step is not None:
                step["output"], step["more"] = text[:OUTPUT], len(text) > OUTPUT
                step["alerts"] += found
                continue
            step = _step(e)
            step["output"], step["more"] = text[:OUTPUT], len(text) > OUTPUT
        elif (e["event_type"] in _BEHIND or (e["event_type"] == "tool_call_attempt" and ident in ran)) and not found:
            continue
        else:
            step = _step(e)
            if e["event_type"] == "tool_call" and ident:
                calls[ident] = step
        step["alerts"] += found
        out.append(step)
    about = _about(events, by_event, policy)
    start = _when(out[0]["at"]) if out else None
    for s in out:
        s["alerts"].sort(key=lambda a: _RANK.get(a["severity"], 9))
        at = _when(s["at"])
        s["after"] = max(0, int((at - start).total_seconds())) if at and start else 0
    return {**about, "steps": out[:MOST_STEPS], "left_out": max(0, len(out) - MOST_STEPS)}
