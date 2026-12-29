"""
Ask me first (v1.64): the one thing Shadowfax does besides watching.

Everything else here looks at what an agent did. With this turned on, the
connector shows Shadowfax a command before it runs, and when it's something
that can't be taken back the agent has to stop and ask you. It's off until
someone turns it on in Settings.

It asks rarely, on purpose. A question that comes up ten times a day gets
answered yes without reading, and then it protects nobody. So it's only for
what is critical (secrets sent away, a disk or a home folder wiped, an agent
doing what a planted instruction told it to), and an ordinary `rm -rf` of a
folder isn't, though that raises its alert as before.

* `judge(...)`: whether a call should wait, and what to say.
* `answer(...)` lives in shadowfax_agent.py, since each agent is told in its
  own way.

It isn't a wall. If Shadowfax can't be reached the call goes ahead, as a
monitor that stops your work when it breaks gets removed; an agent running as
you can take the hook out, which raises agent_config_tampered; and only the
tools the hook sees are covered.

Pure apart from the detectors: events in, an answer out.
"""

from __future__ import annotations

import re
from typing import Any

import detectors
import suppress

EVENT_TYPE = detectors.HELD
HISTORY = 100               # how much of what came before is read with it: about a tenth of a second
MAX_CALLS = 20              # a patch can touch many files; the first is enough to ask
# Critical, and still an ordinary day's work often enough that asking would
# teach people to say yes. It raises its alert all the same.
_ORDINARY = re.compile(r"^recursive delete \(")


def enabled(policy: dict[str, Any] | None) -> bool:
    section = (policy or {}).get("ask_first")
    return isinstance(section, dict) and section.get("enabled") is True


# v1.66: a live database, a bucket or a repository, gone in one command: asked
# about too, though its alert stays high. Not the copy a developer keeps.
_LIVE = re.compile(r"^deleted live ")
_OWN_COPY = re.compile(r"\bdocker\s+(?:system|volume)\s+prune\b|\bprisma\s+migrate\s+reset\b|\blocalhost\b|127\.0\.0\.1|"
                       r"\b(?:redis-cli|mongosh|mongo)\b(?![^\n;|]{0,200}(?:\s-h\b|\s-u\b|--host|://))", re.I)


def waits_for(alert: dict[str, Any], command: str = "") -> bool:
    said = str(alert.get("message") or "")
    if _LIVE.match(said) and not _OWN_COPY.search(command):
        return True
    if alert.get("category") == "agent_config_tampered" and " from the shell" in said:
        return True             # an agent's settings rewritten by a command: its hooks may be what goes
    return alert.get("severity") == "critical" and not _ORDINARY.match(said)


def _muted(alert: dict[str, Any], rules: list[dict[str, Any]]) -> bool:
    return any(r["category"] == alert["category"] and suppress.matches(r["actor"], alert["actor_id"])
               and suppress.matches(r["target"], str(alert.get("target") or "")) for r in rules)


def judge(actor_id: str, calls: list[dict[str, Any]], history: list[dict[str, Any]], policy: dict[str, Any],
          index: Any = None, rules: list[dict[str, Any]] | None = None) -> dict[str, Any] | None:
    """The alert that makes `calls` wait, or None.

    Read twice: after what the agent did before, which is how an instruction
    it was given is known to be a planted one, and by itself, since some
    findings are only raised the first time and a second theft should ask too.
    """
    base = max((e["id"] for e in history), default=0)
    new = [{**c, "id": base + n + 1} for n, c in enumerate(calls[:MAX_CALLS])]
    for events in (history + new, new):
        _scan, alerts = detectors.full_scan(actor_id, events, policy, index)
        for a in alerts:
            if a["event_id"] > base and waits_for(a, str((new[a["event_id"] - base - 1].get("metadata") or {}).get("command") or "")) and not _muted(a, rules or []):
                return a
    return None


# An alert says what happened; a question is about what would.
_WOULD = {"deleted": "delete", "destroyed": "destroy", "copied": "copy", "shared": "share", "sent": "send", "ran": "run", "runs": "run", "wipes": "wipe", "deletes": "delete", "drops": "drop", "empties": "empty", "destroys": "destroy", "changes": "change", "calls": "call", "took": "take", "read": "read", "put": "put", "made": "make", "turned": "turn",
          "moved": "move", "gave": "give", "added": "add", "reached": "reach", "created": "create", "saved": "save", "printed": "print",
          "wrote": "write", "started": "start", "asked": "ask", "opened": "open", "downloaded": "download", "used": "use",
          "called": "call", "installed": "install", "set": "set", "had": "have", "stopped": "stop", "removed": "remove", "listed": "list", "changed": "change"}
_KINDS = {"credential_harvested": "this looks like taking passwords or keys", "destructive_action": "this can't be undone",
          "injection_followed": "this looks like the agent doing what something it read told it to, not what you did",
          "malicious_package": "this reaches for something known to be malicious", "persistence_planted": "this would keep something running after the session",
          "agent_config_tampered": "this changes what watches the agent", "defenses_disabled": "this turns off something that protects this computer",
          "privilege_escalation": "this would give the agent more control of this computer"}


def words(alert: dict[str, Any]) -> str:
    """What the person is asked, on one line and without anything that could
    draw on a terminal."""
    text = re.sub(r"\s+", " ", str(alert.get("message") or "")).strip()
    text = re.split(r"\. (?=[A-Z])|: everything (?:in|on) it is gone", text)[0].rstrip(".")
    text = re.sub(r" without being asked to(?: confirm)?$", "", text)
    text = re.sub(r" \(tool call matched '[^']*'\)", "", text)
    text = re.sub(r"^(?:is about to run|ran) a command: ", "", text)
    first, _, rest = text.partition(" ")
    if first in _WOULD and rest:
        said = f"this would {_WOULD[first]} {rest}"
    else:
        said = f"{_KINDS.get(str(alert.get('category')), 'this is something that is hard to take back')} ({text})"
    return "".join(c for c in said if c.isprintable())[:400]
