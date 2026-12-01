"""
The agent map (v1.1): which agents handed work to which, and where it went
wrong.

Built from the hand-offs Shadowfax already records (v0.46): every
`agent_handoff` an agent reported, and the `handoff_received` Shadowfax wrote
into the receiver's timeline, which carries the taint when the work passed on
something an injection planted. Alerts are laid over it:

* **an edge is tainted** when any hand-off along it carried an injection's
  plant. The taint records every agent the injection passed through, so the
  whole path is marked, not only the last step;
* **an edge carried a secret** when the sender was alerted (`secret_exposed`)
  for handing a credential to that receiver;
* **an edge is an escalation** when the receiver was alerted
  (`delegated_escalation`) for doing what that sender isn't allowed to;
* **a node** carries its actor type, its open alerts by severity and its
  risk score, and is marked when it acted on a spread injection
  (`injection_spread`).

Claude Code's subagents (`<session>:<type>`, v0.47) are nodes like any other,
with `parent` naming their session so the dashboard can show them beside it.

Pure: events and alerts in, a JSON-ready dict out. The server reads them; the
dashboard lays the map out and draws it.
"""

from __future__ import annotations

from typing import Any

import handoff

SEVERITIES = ("critical", "high", "medium", "low", "info")
MESSAGE_PREVIEW = 300


def _worst(counts: dict[str, int]) -> str | None:
    return next((s for s in SEVERITIES if counts.get(s)), None)


def build(events: list[dict[str, Any]], alerts: list[dict[str, Any]],
          risks: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    """The map: {"nodes": [...], "edges": [...]}, both sorted so the same
    data always gives the same answer."""
    risks = risks or {}
    edges: dict[tuple[str, str], dict[str, Any]] = {}
    types: dict[str, str] = {}

    def edge(a: str, b: str) -> dict[str, Any]:
        return edges.setdefault((a, b), {
            "from": a, "to": b, "count": 0, "first": None, "last": None, "last_message": "",
            "tainted": False, "taint": None, "secrets": 0, "escalation": False})

    for e in events:
        meta = e.get("metadata") or {}
        if e["event_type"] == handoff.HANDOFF:
            sender, receiver = e["actor_id"], str(e.get("target") or "")
            if not receiver:
                continue
            types.setdefault(sender, e.get("actor_type") or "ai_agent")
            ed = edge(sender, receiver)
            ed["count"] += 1
            ed["first"] = ed["first"] or e["timestamp"]
            ed["last"] = e["timestamp"]
            ed["last_message"] = handoff.message_of(e)[:MESSAGE_PREVIEW]
        elif e["event_type"] == handoff.RECEIVED:
            receiver, sender = e["actor_id"], str(meta.get("from") or e.get("target") or "")
            types.setdefault(receiver, e.get("actor_type") or "ai_agent")
            taint = meta.get("taint")
            if not sender or not isinstance(taint, dict):
                continue
            # The path the injection took: every agent it passed through,
            # then this receiver.
            path = [str(a) for a in taint.get("via") or []] or [sender]
            if path[-1] != sender:
                path.append(sender)
            path.append(receiver)
            for a, b in zip(path, path[1:]):
                ed = edge(a, b)
                ed["tainted"] = True
                ed["taint"] = {"source": taint.get("source"), "read_at": taint.get("read_at"),
                               "markers": taint.get("markers"), "path": path}

    for a in alerts:
        actor, category = a.get("actor_id"), a.get("category")
        if category == "secret_exposed" and (actor, a.get("target")) in edges:
            edges[(actor, a.get("target"))]["secrets"] += 1
        elif category == "delegated_escalation":
            message = a.get("message") or ""
            for (s, r), ed in edges.items():
                if r == actor and f"'{s}'" in message:
                    ed["escalation"] = True

    names = sorted({n for pair in edges for n in pair})
    acted_on: set[str] = {a["actor_id"] for a in alerts if a.get("category") == "injection_spread"}
    nodes = []
    for name in names:
        risk = risks.get(name) or {}
        counts = {s: int(risk.get(s) or 0) for s in SEVERITIES}
        parent = name.rsplit(":", 1)[0] if ":" in name and name.rsplit(":", 1)[0] in names else None
        nodes.append({
            "id": name, "actor_type": types.get(name, "ai_agent"),
            "risk_score": risk.get("score", 0), "alerts": counts, "worst": _worst(counts),
            "acted_on_spread_injection": name in acted_on, "parent": parent,
            "sends": sum(ed["count"] for (s, _r), ed in edges.items() if s == name),
            "receives": sum(ed["count"] for (_s, r), ed in edges.items() if r == name),
        })
    return {"nodes": nodes, "edges": [edges[k] for k in sorted(edges)]}
