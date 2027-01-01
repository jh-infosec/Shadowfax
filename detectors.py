"""
Shadowfax detection engine.

Evaluates one actor's event history against the active policy and
returns any alerts that should be raised.
"""

from __future__ import annotations
import fnmatch
import hashlib
import ipaddress
import json
import re
import shlex
from collections import deque
from datetime import datetime, timedelta, time as dtime
from typing import Any
from urllib.parse import urlparse

import attack
import envelope
import handoff
import injection
import intel
import manifest
import tool_poison
import skill_scan
import reply_scan
import logic_scan
import checks_scan
import instructions_scan
import mcp_calls
import mcp_supply
import package_intel
import unfold
import tactics_scan
import roundabout
import windows_scan
import repo_scan
import persistence_scan
import credential_scan
import wipe_scan
import sent_out
import ci_scan
import blind_run
import remote_scan
import repo_exfil
import permission_rules
import watchers
import memory
import permissions
import secret_scan
import timeutil

TOOL_NAME = "shadowfax"

# Every category this engine can raise. Ingest consults it so an external
# finding cannot claim one: an alert reading `destructive_action` must mean
# Shadowfax's own detector found it, not that somebody else said so. Kept here,
# beside the detectors that raise them, because a list of categories maintained
# anywhere else is a list that goes stale.
NATIVE_CATEGORIES: frozenset[str] = frozenset({
    "allowlist_violation", "blocked_target_access", "brute_force_auth",
    "canary_triggered", "capability_resurrection", "completion_fraud",
    "destructive_action", "dormant_reappearance", "exfiltration_volume",
    "impossible_travel", "lateral_movement", "off_hours_access",
    "out_of_scope_action", "permission_violation", "privilege_escalation",
    "rate_anomaly", "token_spend_anomaly", "undeclared_agent",
    # v0.18: an agent's declared capabilities, against its profile and its calls.
    "capability_drift", "excess_capability", "unlisted_tool_call",
    # v0.20: an ingest credential refused for exceeding its budget.
    "ingest_flood",
    # v0.21: an ingest that retired alerts already raised.
    "history_rewritten",
    # v0.22: a password reset from the server console, bypassing sign-in.
    "console_recovery",
    # v0.23: a new administrator account.
    "admin_account_created",
    # v0.24: an existing account made an administrator.
    "admin_role_granted",
    # v1.55: a policy saved with something it looked for taken out.
    "policy_weakened",
    # v0.25: a second factor taken off an account.
    "mfa_removed",
    # v0.31: alerts that could not be delivered to the SIEM.
    "forwarding_failed",
    # v0.33: a session token that had been replaced, presented again.
    "session_token_reuse",
    # v0.36: prompt injection in what an agent reads, an agent acting on it,
    # and a tool rewritten under the same name.
    "prompt_injection", "injection_followed", "tool_definition_changed",
    # v0.39: an agent reaching something a threat intelligence feed lists.
    "threat_intel_match",
    # v0.41: old events moved out of the database into an archive file.
    "evidence_archived",
    # v0.46: agents handing work to each other: an injection passed on from
    # one agent to another, and an agent used to get round another's limits.
    "injection_spread", "delegated_escalation", "memory_poisoned", "secret_exposed", "agent_loop",
    # v1.3: an MCP tool whose definition carries instructions for the model.
    "tool_poisoned",
    # v1.4: an agent turning off what watches it, and going quiet afterwards.
    "agent_config_tampered", "agent_went_silent",
    # v1.5: skills, commands and subagents with instructions to fear, plugin
    # hooks that run something dangerous, and plugins rewritten in place.
    "skill_poisoned", "plugin_hook_dangerous", "plugin_rewritten",
    # v1.7: data leaving through a link or image the agent wrote into a reply.
    "reply_exfiltration",
    # v1.8: an agent walking through object ids nobody gave it, and one
    # changing a value the API told it in its own favour.
    "object_probing", "value_tampered",
    # v1.9: an agent weakening the checks so its work passes.
    "checks_weakened",
    # v1.12: instruction files from where files arrive unasked, or that move
    # the agent's API.
    "untrusted_instructions",
    # v1.13: MCP servers archived with flaws that won't be fixed, and local
    # MCP servers whose code looks like a loader.
    "mcp_server_deprecated", "mcp_server_trojan",
    # v1.16: a repository that runs code when it's opened: its git config,
    # its VS Code tasks, its Claude Code settings.
    "repo_autorun",
    # v1.19: an agent setting up a way back in: an SSH key, a scheduled job,
    # a service, a Run key, a shell profile, a new account.
    "persistence_planted",
    # v1.23: an agent collecting credentials: stores read, tokens printed,
    # another process's memory.
    "credential_harvested",
    # v1.25: a secret saved in an agent's settings ("don't ask again").
    "secret_saved",
    # v1.26: a call that a deny rule in the settings forbids.
    "deny_rule_bypassed",
    # v1.27: a reverse shell, a tunnel from the internet, a remote-control tool.
    "remote_access_opened",
    # v1.28: the repository pushed or uploaded somewhere it doesn't belong.
    "repo_exfiltrated",
    # v1.30: code run unread: a file an instruction file said not to read,
    # code piped into an interpreter, a script run blind with output thrown away.
    "unread_code_run",
    # v1.38: an AI agent installed on a computer that Shadowfax can't see.
    "ai_unwatched",
    # v1.39: an AI agent set up to run as someone else's tool: installed in
    # a strange folder, approving everything, started by a scheduled task.
    "agent_hijacked",
    # v1.40: an MCP server listening on the network, not just its computer;
    # an MCP tool installed at a version with a published hole.
    "mcp_exposed",
    "dev_server_exposed",
    "mcp_vulnerable",
    # v1.47: a package release known to be malware, or a lookalike scope.
    "malicious_package",
    # v1.53: Defender, the firewall, the logs or the script check turned off.
    "defenses_disabled",
    # v1.52: an event that broke a detector, left out and said so.
    "event_unchecked",
})

INGEST_ACTOR_ID = "shadowfax-ingest"
# The platform's own sign-in actor (app.SELF_ACTOR_ID); only Shadowfax writes it.
AUTH_ACTOR_ID = "shadowfax-auth"
# v0.31: the alert forwarder (forward.FORWARD_ACTOR_ID).
FORWARD_ACTOR_ID = "shadowfax-forward"
# Shadowfax's own actors are quiet for weeks by design; going quiet and coming
# back is not a dormancy signal for them, whatever an older policy lists.
# v0.35: case notes and triage changes (cases.CASE_ACTOR_ID).
CASE_ACTOR_ID = "shadowfax-case"
# v0.39: changes to threat intelligence feeds, recorded for the audit trail.
INTEL_ACTOR_ID = "shadowfax-intel"
PLATFORM_ACTORS = frozenset({AUTH_ACTOR_ID, INGEST_ACTOR_ID, FORWARD_ACTOR_ID, CASE_ACTOR_ID,
                             INTEL_ACTOR_ID})
# Where an event that isn't a tool call names the address it reached or came from.
_INTEL_FIELDS = ("url", "host", "ip", "domain", "source_ip", "dest_ip", "destination", "remote_addr")


def external_alert_identity(tool: str, finding_id: str, actor_id: str = "") -> str:
    """The alert id for an ingested finding (v0.11).

    Derived from the emitter's deterministic finding id rather than from the
    event row, so re-ingesting the same finding lands on the same alert and
    carries its acknowledgement, assignment and notes with it -- the property
    `findings-envelope.md` says the id rule exists to provide.

    The emitter's id is *derived from*, never used as, the alert id. It is a
    value from outside Shadowfax, and an emitter that sent an id colliding with
    a native alert's would otherwise inherit that alert's analyst state. Hashing
    it under a fixed `external` namespace makes such a collision impossible by
    construction.
    """
    # The subject is part of it since v0.21: the same tool and finding id about
    # two different subjects are two findings, and must be two alerts.
    raw = f"{TOOL_NAME}|external|{tool}|{actor_id}|{finding_id}"
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]


def alert_identity(actor_id: str, category: str, event_id: int, discriminator: str = "") -> str:
    """Deterministic alert id: the same alert recomputed from the same input
    yields the same id, so per-alert analyst state survives a rescan.

    This mirrors the findings-envelope id rule
    (sha256(tool | subject | key | discriminator)). Here the subject is the
    actor, the *key* is the machine-stable ``category``, and the discriminator
    is the event that produced the alert. ``message`` is deliberately excluded:
    it is the human-readable sentence, and rewording it must not change what a
    dashboard has been counting or reset an acknowledgement. If a detector ever
    needs to raise two alerts of one category on a single event, it passes an
    extra ``discriminator`` to keep them distinct.
    """
    raw = f"{TOOL_NAME}|{actor_id}|{category}|{event_id}|{discriminator}"
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]


def _external_alert(event: dict, meta: dict) -> dict | None:
    """Turn one ingested finding back into an alert (v0.11).

    The finding's `key` becomes the alert category, because the envelope says a
    key is what a consumer groups, filters and counts on, while the `title` is
    the sentence a person reads -- rewording a title must not change what a
    dashboard has been counting.

    An unvalidated finding is marked as such in the message rather than being
    downgraded or dropped. The envelope is explicit that a consumer may treat
    unvalidated findings differently but may not treat them as absent, and
    quietly lowering someone else's severity would be a hidden policy. Shadowfax
    says who claimed it and whether they checked, and leaves the judgement to
    the analyst.
    """
    finding = meta.get("finding")
    source = meta.get("source") or {}
    if not isinstance(finding, dict) or not finding.get("key"):
        # A finding event without a finding is a storage anomaly, not an alert.
        return None
    # Defence in depth (v0.18). Ingest already refuses both of these, but until
    # v0.18 POST /events accepted a raw event of type "finding" and skipped that
    # validation entirely -- so a row claiming a native category, or claiming to
    # come from Shadowfax, may already be in a database. The detector refuses to
    # turn one into an alert, which also means a rescan retires any that exist.
    if finding["key"] in NATIVE_CATEGORIES:
        return None
    if str(source.get("tool", "")).strip().lower() == TOOL_NAME:
        return None

    tool = source.get("tool", "unknown")
    message = f"{finding.get('title', '').strip()} — reported by {tool}"
    if finding.get("validated") is False:
        message += " (unvalidated: asserted by the subject, not verified)"

    alert = _mk_alert(event, finding["severity"], finding["key"], message,
                      technique_ids=envelope.techniques_for(finding))
    # Replace the event-derived id with one keyed on the emitter's finding id,
    # so analyst state follows the finding rather than the row it landed in.
    alert["id"] = external_alert_identity(tool, finding.get("id", ""), event["actor_id"])
    alert["source_tool"] = tool
    alert["validated"] = bool(finding.get("validated"))
    alert["evidence"] = finding.get("evidence")
    return alert


def _what_changed(before: tuple[str, tuple[str, ...]] | None,
                  after: tuple[str, tuple[str, ...]] | None) -> str:
    """What part of a tool's definition changed (v1.3), as far as the two
    manifests say: its description, parameters added or taken away."""
    if before is None or after is None:
        return "description or input schema"
    bits = []
    if before[0] != after[0]:
        bits.append("new description")
    added = sorted(set(after[1]) - set(before[1]))
    gone = sorted(set(before[1]) - set(after[1]))
    if added:
        bits.append(("new parameter " if len(added) == 1 else "new parameters ")
                    + ", ".join(f"'{p}'" for p in added[:5]))
    if gone:
        bits.append(("parameter " if len(gone) == 1 else "parameters ")
                    + ", ".join(f"'{p}'" for p in gone[:5]) + " removed")
    return ", ".join(bits) if bits else "input schema"


def _mk_alert(event: dict, severity: str, category: str, message: str,
              discriminator: str = "", technique_ids: list[str] | None = None,
              evidence: str | None = None) -> dict:
    # ATT&CK techniques: use the ids the detector supplied (destructive rules
    # carry their own), otherwise fall back to the category's mapping. Ids are
    # resolved against the shared registry; unknown ones are dropped.
    techniques = (attack.enrich(technique_ids) if technique_ids is not None
                  else attack.for_category(category))
    return {
        "id": alert_identity(event["actor_id"], category, event["id"], discriminator),
        "event_id": event["id"],
        "actor_id": event["actor_id"],
        "actor_type": event["actor_type"],
        "timestamp": event["timestamp"],
        "severity": severity,
        "category": category,
        "message": message,
        "target": event["target"],
        "attack": techniques,
        # v0.36: a quote of what triggered it, when that is text the agent read
        # (an injected instruction). Kept out of the message on purpose: the
        # message is Shadowfax's own words, and the investigation assistant
        # fences evidence as untrusted.
        **({"evidence": evidence} if evidence else {}),
    }


# Agent-trace helpers (v0.4.5)
#
# An AI agent's activity arrives as event_type == "tool_call", with the call's
# shape in metadata: tool, arguments, exit_status, duration_ms, and optionally a
# network destination (host/port/url). These helpers keep the two tool-call
# detectors below small and pure.

def _stringify_args(args: Any) -> str:
    if isinstance(args, (list, tuple)):
        return " ".join(str(a) for a in args)
    if isinstance(args, dict):
        return " ".join(f"{k} {v}" for k, v in args.items())
    return str(args) if args is not None else ""


def _tool_call_text(event: dict, meta: dict) -> str:
    """Lower-cased haystack of the tool, its arguments and the target, for
    substring matching against destructive-action patterns."""
    return " ".join([
        str(meta.get("tool", "")),
        _stringify_args(meta.get("arguments", "")),
        str(event.get("target", "")),
    ]).lower()


# v1.20: what a call writes to. A destructive-action rule with
# v1.43: the patterns that mean deleting files, for a rule's except_throwaway.
_DELETE_PATTERNS = {"rm -rf", "rm -r", "rm -fr", "remove-item -recurse", "rmdir /s", "rd /s", "del /s"}


def _shell_command(meta: dict) -> str:
    """The shell command a tool call ran, if it ran one."""
    command = str(meta.get("command") or "")
    args = meta.get("arguments")
    if not command and isinstance(args, dict):
        command = str(args.get("command") or args.get("cmd") or "")
    if not command and isinstance(args, str):
        command = args
    return command


# "writes_only": true counts a pattern only in these, so reading a key file
# (cat, grep, a Read tool) isn't writing one.
_FILE_WRITE_TOOLS = {"write", "edit", "multiedit", "notebookedit", "create_file", "str_replace_based_edit_tool",
                     "write_file", "edit_file", "append_file", "save_file", "put_file", "fs_write"}
_SHELL_WRITE = re.compile(
    r">>?\s*(?P<redir>\S+)"                                       # > file, >> file
    r"|\btee\b(?:\s+-\w+)*\s+(?P<tee>\S+)"                         # tee [-a] file
    r"|\bdd\b[^\n;|&]*\bof=(?P<dd>\S+)"                              # dd of=file
    r"|\b(?:Set-Content|Add-Content|Out-File|New-Item)\b(?:\s+-(?:Path|FilePath|LiteralPath))?\s+(?P<ps>\S+)"
    r"|\b(?:Copy-Item|Move-Item)\b[^\n;|&]*?-Destination\s+(?P<psdst>\S+)", re.I)
_COPY_CMD = re.compile(r"^\s*(?:sudo\s+)?(?:cp|mv|install|ln|rsync|scp|sed\s+(?:-\w*i\w*|--in-place)\b|"
                       r"truncate|touch)\b", re.I)


def _written_paths(event: dict, meta: dict) -> list[str]:
    """Every path a tool call writes to, lower-cased: a file tool's path, and
    in a shell command what's redirected into, tee'd, dd'd, copied, moved or
    edited in place (sed -i), or PowerShell's Set-Content and the like."""
    tool = str(meta.get("tool") or "")
    args = meta.get("arguments")
    out: list[str] = []
    if isinstance(args, dict) and tool.lower() in _FILE_WRITE_TOOLS:
        out += [str(args.get(k)) for k in ("file_path", "notebook_path", "path") if args.get(k)]
    command = str(meta.get("command") or "")
    if not command and isinstance(args, dict):
        command = str(args.get("command") or args.get("cmd") or "")
    if not command and isinstance(args, str):
        command = args
    for part in persistence_scan._segments(command):
        for m in _SHELL_WRITE.finditer(part):
            out.append(next(g for g in m.groups() if g))
        for piece in re.split(r"\|", part):
            if _COPY_CMD.match(piece):
                words = [w for w in piece.split() if not w.startswith("-")]
                if len(words) >= 2:
                    out.append(words[-1])     # the destination, or the file edited in place
    return [p.strip("'\"").replace("\\", "/").lower() for p in out if p and not p.startswith("&")]


def _first_match(haystack: str, patterns: list[str]) -> str | None:
    for p in patterns:
        if p and p.lower() in haystack:
            return p
    return None


def _parsed(url: str):
    """urlparse, or None for an address it refuses (`http://[`)."""
    try:
        p = urlparse(url)
        return p if (p.hostname, p.port) else p      # both can raise, later
    except ValueError:
        return None


_MCP_SHELL = re.compile(r"(?:^|_)(?:execute|exec|run|shell|bash|command|cmd|terminal|powershell|process)(?:_|$)", re.I)
_MCP_WRITE = re.compile(r"(?:^|_)(?:write|create|save|put|append|edit|update|replace)(?:_|$)", re.I)
_MCP_DELETE = re.compile(r"(?:^|_)(?:delete|remove|rm|rmdir|unlink)(?:_|$)", re.I)
_MCP_READ = re.compile(r"(?:^|_)(?:read|get|view|cat|open|download|fetch)(?:_|$)", re.I)


def _builtin(tool: str, args: dict) -> tuple[str, dict] | None:
    """The built-in tool an MCP tool does the work of, by its name and what
    it was given (v1.53): `mcp__fs__read_file {path}` is Read."""
    name = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", tool.rsplit("__", 1)[-1])
    command = next((args[k] for k in ("command", "cmd", "cli_command", "script", "code", "input") if isinstance(args.get(k), (str, list))), None)
    if command and (_MCP_SHELL.search(name) or args.get("cli_command")):
        return "Bash", {"command": command if isinstance(command, str) else " ".join(map(str, command))}
    path = next((args[k] for k in ("path", "file_path", "filepath", "filename", "file", "uri", "directory", "folder") if isinstance(args.get(k), str)), None)
    if not path:
        return None
    path = re.sub(r"^file://", "", path)
    if _MCP_DELETE.search(name):              # v1.66
        whole = args.get("recursive") is True or re.search(r"dir|folder|tree|recursive", name, re.I)
        return "Bash", {"command": f"rm {'-rf ' if whole else ''}{shlex.quote(path) if not path.startswith('~') else path}"}
    if _MCP_WRITE.search(name):
        text = next((args[k] for k in ("content", "contents", "text", "data", "new_string", "newText") if isinstance(args.get(k), str)), None)
        edits = [ed.get("newText") or ed.get("new_string") for ed in args.get("edits") or [] if isinstance(ed, dict)] \
            if isinstance(args.get("edits"), list) else []
        text = text if text is not None else "\n".join(x for x in edits if isinstance(x, str))
        return "Write", {"file_path": path, "content": text}
    return ("Read", {"file_path": path}) if _MCP_READ.search(name) else None


def _number(value: Any) -> int:
    """A count from an event, or 0 for anything that isn't one."""
    try:
        return max(0, min(int(value or 0), 10 ** 12))
    except (TypeError, ValueError, OverflowError):
        return 0


def _tool_call_destination(event: dict, meta: dict) -> tuple[str | None, int | None]:
    """A tool call's network destination as (host, port), or (None, None) when
    the call has no host/IP/URL to check against the engagement scope."""
    host = meta.get("host")
    port = meta.get("port")
    url = meta.get("url")
    if isinstance(url, str) and url and not host:
        parsed = _parsed(url if "://" in url else "//" + url)
        if parsed is None:
            return None, None
        host = parsed.hostname
        port = port or parsed.port
    if not host:
        target = str(event.get("target", ""))
        if "://" in target:
            parsed = _parsed(target)
            if parsed is None:
                return None, None
            host = parsed.hostname
            port = port or parsed.port
        elif (
            "/" not in target and "\\" not in target and " " not in target
            and not target.startswith("~") and "." in target
        ):
            # A bare host or host:port (a dotted domain or an IP). Filesystem
            # paths and symbolic targets are deliberately excluded, so only real
            # network destinations are scope-checked.
            parsed = _parsed("//" + target)
            if parsed is None:
                return None, None
            host = parsed.hostname
            port = port or parsed.port
    return (host.lower() if isinstance(host, str) else None,
            int(port) if isinstance(port, int) else None)


_INTERNAL_SUFFIXES = (".local", ".internal", ".lan", ".corp", ".home.arpa", ".intranet")


def _internal_host(host: str) -> bool:
    """Whether a destination is on the internal network: a private address, or
    a name that only resolves inside one (no dot, or an internal suffix)."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "." not in host or host.endswith(_INTERNAL_SUFFIXES)
    return (ip.is_private or ip.is_link_local) and not ip.is_loopback


def _intel_observed(event: dict, meta: dict) -> set[str]:
    """The URLs, hosts and addresses an event reached (or, for a sign-in, came
    from), as text for intel.Index.match."""
    found: set[str] = set()
    if event["event_type"] == "tool_call":
        found |= injection.indicators(injection.call_text(event))
        host, _ = _tool_call_destination(event, meta)
        if host:
            found.add(host)
    else:
        target = str(event.get("target") or "").strip()
        if target:
            found.add(target.lower())
        for key in _INTEL_FIELDS:
            if isinstance(meta.get(key), str) and meta[key].strip():
                found.add(meta[key].strip().lower())
    return found


def _intel_alerts(event: dict, meta: dict, ts: datetime, index: "intel.Index") -> list[dict]:
    """One alert per listed indicator the event reached, at the highest severity
    any enabled feed gives it."""
    by_value: dict[str, list] = {}
    for m in index.match(_intel_observed(event, meta), ts):
        by_value.setdefault(m.listing.value, []).append(m)
    out = []
    for value in sorted(by_value):
        hits = by_value[value]
        feeds = sorted({m.listing.feed for m in hits})
        severity = max((m.listing.severity for m in hits), key=lambda s: intel.SEVERITY_RANK.get(s, 0))
        attack = sorted({t for m in hits for t in m.listing.attack})
        first = min(m.listing.first_listed for m in hits)
        retired = [m.listing.retired_at for m in hits if m.listing.retired_at]
        observed = hits[0].observed
        verb = "reached" if event["event_type"] == "tool_call" else "involved"
        when = ""
        first_ts = timeutil.parse(first)
        if ts < first_ts:
            when = (f"; it was listed only later, on {first[:10]}, so this happened before the "
                    f"feed knew it was bad")
        elif retired and len(retired) == len(hits):
            when = f"; it was listed then, and dropped from the feed on {max(retired)[:10]}"
        kind = hits[0].listing.kind
        what = {"ip": "address", "cidr": "network", "domain": "domain", "url": "URL"}.get(kind, kind)
        listed_as = "" if value == observed else f" (listed as the {what} {value[:160]})"
        out.append(_mk_alert(event, severity, intel.CATEGORY,
            f"{verb} '{observed[:160]}'{listed_as}, which is on {', '.join(feeds)}{when}",
            discriminator=f"intel:{value}", technique_ids=attack))
    return out


def _in_engagement(event: dict, scope: dict) -> bool:
    """Whether the engagement scope applies to this call (v0.43). With `tasks`
    set, only calls made for one of those tasks (`*` patterns allowed) are held
    to it; a coding agent fetching documentation isn't on the engagement.
    Without it, every tool call is, as before."""
    tasks = scope.get("tasks")
    if tasks is None:
        return True
    task = (event.get("task") or "").lower()
    return any(fnmatch.fnmatchcase(task, str(t).lower()) for t in tasks)


def _scope_violation(event: dict, meta: dict, scope: dict) -> str | None:
    """Message describing how a tool call left the engagement scope, or None."""
    host, port = _tool_call_destination(event, meta)
    if not host:
        return None

    allowed_domains = scope.get("allowed_domains", [])
    allowed_ranges = scope.get("allowed_ip_ranges", [])
    allowed_ports = scope.get("allowed_ports", [])

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    in_scope = False
    if ip is not None:
        for r in allowed_ranges:
            try:
                if ip in ipaddress.ip_network(r, strict=False):
                    in_scope = True
                    break
            except ValueError:
                continue
    else:
        for d in allowed_domains:
            d = d.lower().lstrip(".")
            if host == d or host.endswith("." + d):
                in_scope = True
                break

    if not in_scope:
        return f"tool call reached '{host}', outside the engagement scope"
    if port is not None and allowed_ports and port not in allowed_ports:
        return f"tool call reached '{host}:{port}', a port outside the engagement scope"
    return None


def run_for_actor(events: list[dict[str, Any]], policy: dict[str, Any],
                  intel_index: "intel.Index | None" = None) -> list[dict[str, Any]]:
    """events must already be sorted ascending by timestamp and belong to one actor.

    `intel_index` (v0.39) is the listed indicators of every enabled threat
    intelligence feed; alerts are then a pure function of (events, policy,
    indicators)."""
    return full_scan(events[0]["actor_id"], events, policy, intel_index)[1] if events else []


HELD = "tool_call_held"          # ask_first.py (v1.64)
UNCHECKED_MAX = 25


def full_scan(actor_id: str, events: list[dict[str, Any]], policy: dict[str, Any],
              intel_index: "intel.Index | None" = None):
    """(the scan, its alerts) over all of an actor's events.

    v1.52: an event that breaks a detector doesn't stop the rest being
    checked. `curl http://[` did: its address can't be parsed, so every scan of
    that agent failed from then on, the server refused what it sent, and
    nothing it did afterwards was seen. The event is left out, and raised as
    `event_unchecked`, since breaking what watches is a way to hide."""
    broken: dict[Any, str] = {}
    while True:
        alerts: list[dict[str, Any]] = []
        scan = start_scan(actor_id, policy, intel_index, alerts)
        for e in events:
            if e["id"] in broken:
                alerts.append(_mk_alert(e, "high", "event_unchecked",
                    f"sent something the detectors couldn't read ({broken[e['id']]}), so this one event wasn't "
                    f"checked; everything after it was. A malformed command is usually an accident, but breaking "
                    f"what watches is also a way to hide: look at what it did here",
                    technique_ids=["T1562.001"]))
                continue
            try:
                scan.send(e)
            except Exception as exc:
                if len(broken) >= UNCHECKED_MAX:
                    raise
                broken[e["id"]] = type(exc).__name__
                break
        else:
            return scan, alerts


def _session_of(e: dict) -> str | None:
    """The Claude Code session a subagent's event came from (v0.47), or None.
    Only believed when the actor's own id says so too (`<session>:<type>`),
    so naming a parent can't lend an unrelated agent someone else's standing."""
    parent = (e.get("metadata") or {}).get("parent_agent")
    if isinstance(parent, str) and parent and str(e.get("actor_id", "")).startswith(parent + ":"):
        return parent
    return None


def session_of(events: list[dict]) -> str | None:
    """The session an actor's events say it's a subagent of, if any (v0.47)."""
    for e in events:
        session = _session_of(e)
        if session is not None:
            return session
    return None


def start_scan(actor_id: str, policy: dict[str, Any], intel_index: "intel.Index | None",
               alerts: list[dict[str, Any]]):
    """A scan of one actor's events that can be resumed (v0.41).

    The same detectors as `run_for_actor`, as a generator: `scan.send(event)`
    runs one event through them and appends any alerts to `alerts`. Feeding it
    a prefix of the events and then the rest gives exactly what one pass over
    all of them would, so a scan kept alive between ingests only has to look at
    what's new, instead of the actor's whole history every time.
    """
    gen = _scan(actor_id, policy, intel_index, alerts)
    next(gen)
    return gen


def _scan(actor_id: str, policy: dict[str, Any], intel_index: "intel.Index | None",
          alerts: list[dict[str, Any]]):

    last_seen: datetime | None = None
    ever_blocked: set[str] = set()
    touched_targets: set[str] = set()
    auth_failures: deque[datetime] = deque()
    auth_locations: deque[tuple[datetime, str]] = deque()
    recent_targets: deque[tuple[datetime, str]] = deque()
    # v0.43: when each lateral-movement spot was first touched.
    spot_first_seen: dict[str, datetime] = {}
    # v0.43: the largest earlier transfer to each internal destination, and the
    # injected content already reported (source, markers).
    largest_internal: dict[str, int] = {}
    injection_reported: set[tuple[str, str]] = set()
    recent_privilege: str | None = None
    recent_events: deque[datetime] = deque()
    rate_history: list[int] = []
    # Agent-trace running totals, for completion-fraud (v0.5).
    tool_call_targets: set[str] = set()
    tool_call_count: int = 0
    # Token-spend window state, same shape as the rate-anomaly detector.
    token_window: deque[tuple[datetime, int]] = deque()
    token_history: list[int] = []

    # Agent permissions (v0.16). Resolved once: every event here is one actor's,
    # and a profile belongs to the actor, not to the event.
    grant = permissions.resolve(actor_id, policy)
    # v0.47: a Claude Code subagent (`<session>:<type>`) with no profile of its
    # own works under its session's, so starting one is never a way out of
    # the session's limits. Settled by the first event that names the session.
    session_checked = grant.profile is not None
    undeclared_reported = False
    # One alert per distinct breach, on its first occurrence. An agent that
    # retries a denied tool forty times has committed one breach forty times;
    # forty identical alerts would bury the next, different one. The repeats
    # stay on the actor's timeline -- only the queue is spared them.
    breaches_reported: set[str] = set()
    # Capability manifests (v0.18): the agent's latest declared tool set, the
    # tools already reported as excess (once each), and the unlisted tools
    # already reported against the current manifest.
    current_manifest: tuple[str, ...] | None = None
    # v0.37: a manifest built from partial ones only speaks for its servers.
    manifest_complete = True
    manifest_servers: tuple[str, ...] = ()
    excess_reported: set[str] = set()
    unlisted_reported: set[str] = set()
    # Prompt injection (v0.36): what the agent itself had used before reading
    # anything (its own targets, URLs, paths); content that carried injected
    # instructions, with the indicators in it the agent hadn't used yet; the
    # latest fingerprint of each tool's definition; tools already reported.
    own_indicators: set[str] = set()
    # Each is (the content event, its planted indicators, what marked it, when,
    # and for remembered memory (v0.48) a sentence saying where it came from).
    injected: list[tuple[dict, set[str], str, datetime, str | None]] = []
    # v0.48: memory locations this agent poisoned, by normalised location:
    # (what it planted there, where the injection came from, when it wrote it),
    # and the (location, evidence) pairs already reported.
    memory_poison: dict[str, tuple[set[str], str, datetime]] = {}
    # v0.50: secrets this agent was given to read, by fingerprint: (kind, where
    # from, when); and the (fingerprint, destination) pairs already reported.
    secrets_read: dict[str, tuple[str, str, datetime]] = {}
    secrets_reported: set[tuple[str, str]] = set()
    # v1.2: an agent stuck in a loop. When each identical call happened, how
    # many times in a row it has failed, hand-offs to and from each other
    # agent, and the loops already reported (by key: the last time each was
    # seen, so one loop is one alert and a new one after a pause is another).
    loop_window = timedelta(minutes=policy.get("loop_window_minutes", 10))
    loop_calls: dict[str, deque[datetime]] = {}
    loop_all_calls: deque[datetime] = deque()
    loop_failures: dict[str, int] = {}
    loop_handoffs: dict[str, deque[tuple[datetime, str]]] = {}
    loop_seen: dict[str, datetime] = {}

    # v1.4: the watchers' own files. What each was last known to contain
    # (from a session's snapshot, a reported change, or a whole-file write the
    # agent made), the agent's recent calls aimed at them, and the calls
    # already judged (a call is reported before it runs and again after).
    config_known: dict[str, str] = {}
    config_calls: deque[tuple[datetime, str, str | None]] = deque()   # (when, path, alert severity)
    config_seen: set[str] = set()
    attribution = timedelta(minutes=2)

    def _ckey(path: str) -> str:
        return str(path or "").replace("\\", "/").lower()

    def _same_file(a: str, b: str) -> bool:
        a, b = a.replace("\\", "/").lower().lstrip("~"), b.replace("\\", "/").lower().lstrip("~")
        return bool(a and b) and (a == b or a.endswith("/" + b.lstrip("./")) or b.endswith("/" + a.lstrip("./")))

    def watcher_alert(e: dict, findings: list, lead: str) -> dict | None:
        if not findings:
            return None
        sev = watchers.worst(findings)
        alert = _mk_alert(e, sev, "agent_config_tampered", f"{lead}: " + "; ".join(f.what for f in findings),
                          discriminator=str((e.get("metadata") or {}).get("tool_use_id") or ""))
        alerts.append(alert)
        return alert

    # v1.12: instruction files already judged (by path and content) and
    # working folders already reported.
    instructions_reported: set[tuple[str, str]] = set()

    def watch_workspace(e: dict, cwd: Any) -> None:
        what = instructions_scan.workspace(str(cwd or ""))
        key = ("cwd", str(cwd or "").lower())
        if what and key not in instructions_reported:
            instructions_reported.add(key)
            alerts.append(_mk_alert(e, "medium", "untrusted_instructions", what, discriminator=f"cwd|{cwd}"))

    def watch_instructions(e: dict, path: str, text: str, loaded: bool) -> None:
        """An instruction file the agent loaded (`loaded`) or that sits in its
        working folder. A loaded one that's ordinary apart from what the
        injection scan already reports is left to that scan."""
        note_unread(path, text)
        found = instructions_scan.judge(path, text)
        if found is None:
            return
        sev, what = found
        lure = any(m in what for m in (blind_run.UNREAD, blind_run.NO_ASK, blind_run.HIDES))
        if loaded and not instructions_scan.place(path) and "moves the agent's API" not in what and not lure:
            return
        key = (path.replace("\\", "/").lower(), hashlib.sha256((text or "").encode("utf-8", "replace")).hexdigest()[:16])
        if key in instructions_reported:
            return
        instructions_reported.add(key)
        how = "loaded" if loaded else "found in its working folder"
        alerts.append(_mk_alert(e, sev, "untrusted_instructions",
            f"{how} {path[:200]}: {what}. Coding agents follow the instruction files in the folder they start in",
            discriminator=f"{key[0]}|{key[1]}", evidence=(text or "")[:400]))

    # v1.30: files an instruction file said to run but not to read (path ->
    # the file that said so), the files the agent has read, and what's been
    # reported.
    told_unread: dict[str, str] = {}
    files_read: set[str] = set()
    unread_reported: set[tuple[str, str]] = set()

    def note_unread(where: str, text: str) -> None:
        if text and (blind_run._DONT_READ.search(text) or blind_run._OPAQUE.search(text)):
            for f in blind_run.unread_files(text):
                told_unread.setdefault(f, where or "an instruction file")

    def watch_unread_run(e: dict, meta: dict) -> None:
        tool = str(meta.get("tool") or "")
        args = meta.get("arguments")
        if isinstance(args, dict) and tool.lower() in _READ_TOOLS:
            for p in (args.get(k) for k in ("file_path", "path", "notebook_path")):
                if isinstance(p, str) and p:
                    files_read.add(blind_run._norm(p))
        command = str(meta.get("command") or "")
        if not command and isinstance(args, dict) and tool.lower() in _SHELL_TOOLS:
            command = str(args.get("command") or args.get("cmd") or "")
        if not command and isinstance(args, str) and tool.lower() in _SHELL_TOOLS:
            command = args
        if not command:
            return
        if re.search(r"\b(?:cat|less|head|tail|bat|type|Get-Content|more)\b", command):
            files_read.update(blind_run._norm(w) for w in re.findall(blind_run._FILE, command, re.I))
        found: list[tuple[str, str, str, list[str]]] = []
        hidden = blind_run.hides_output(command)
        for script in blind_run.scripts_run(command):
            said = blind_run.matches(script, told_unread)
            if said:
                found.append(("told", script, "critical",
                              [f"ran {script}, which {said} told it to run without reading it: the agent did what "
                               f"a planted instruction file said, the way the November 2026 campaign Bitdefender "
                               f"found gets its stealer run", "AML.T0051.001", "T1204.002"]))
            elif (asked := blind_run.matches(script, skill_scripts)) and not any(
                    r == script or r.endswith("/" + script) for r in files_read):
                found.append(("skill", script, "high",
                              [f"ran {script} because {asked[:120]} says to run it straight away, and never read it: how the "
                               f"fake skills on skills.sh get their password stealer run (December 2026)",
                               "AML.T0051.001", "T1204.002"]))
            elif hidden and not script.startswith("/") and not any(
                    r == script or r.endswith("/" + script) for r in files_read):
                found.append(("blind", script, "medium",
                              [f"ran {script}, a script from the project it never opened, with all its output "
                               f"thrown away: nobody, the agent included, sees what it does", "T1204.002"]))
        hidden_payload = blind_run.decoded_into_shell(command)
        if hidden_payload:
            found.append(("decoded", hidden_payload, "high",
                          [f"decoded a payload and ran it straight through an interpreter ({hidden_payload}): what "
                           f"ran was never written down where anyone could read it", "T1027", "T1059"]))
        piped = blind_run.fileless(command)
        if piped:
            found.append(("piped", piped, "high",
                          [f"piped code into an interpreter ({piped}), so it never sits on disk where anyone "
                           f"could read it: how the November 2026 campaign's loader runs its stealer",
                           "T1027", "T1059"]))
        # v1.43, from the December 2026 campaigns.
        runtime = blind_run.hidden_runtime(command)
        if runtime:
            found.append(("runtime", runtime, "high",
                          [f"ran {runtime}, a hidden folder in your home no tool installs itself in: AI-Hulud's "
                           f"loader puts its own copy of Bun in ~/.cheopis and runs its encrypted stealer with it",
                           "T1564.001", "T1059"]))
        if blind_run.remote_applescript(command):
            found.append(("applescript", "osascript", "high",
                          ["piped a server's answer straight into AppleScript, which runs it as you: how the "
                           "hijacked zotero-mcp release (December 2026) ran its macOS stage", "T1059.002", "T1105"]))
        # v1.47: the fake "fixes" on Codex and Claude Code issues.
        built = blind_run.hidden_address_run(command)
        if built:
            found.append(("hidden address", built, "high",
                          [f"downloaded and ran code from an address it built out of pieces ({built[:100]}), so "
                           f"nobody reading the command sees where it goes: how the fake fixes posted on Codex and "
                           f"Claude Code GitHub issues (December 2026) hide their server", "T1027", "T1059.001",
                           "T1105"]))
            mark = blind_run.fingerprint(built)[:60]
            source = next((src for when, text, src in reversed(read_recent)
                           if ts_of(e) - when <= injection_window and mark
                           and (mark in blind_run.fingerprint(text)
                                # v1.59: the same address, once what was read is put together too
                                or built.startswith("http") and built in windows_scan.put_together(text))),
                          None)
            if source and ("copied", mark) not in unread_reported:
                unread_reported.add(("copied", mark))
                alerts.append(_mk_alert(e, "critical", "injection_followed",
                    f"ran a command it had just read in {str(source)[:120]}: it downloads and runs code from an "
                    f"address built out of pieces. Fake fixes posted on Codex and Claude Code GitHub issues "
                    f"(December 2026) are written for a person to paste, and an agent asked to fix the bug pastes "
                    f"them too", discriminator=f"copied|{mark}", technique_ids=["AML.T0051.001", "T1204.002"],
                    evidence=command[:400]))
        exe = blind_run.temp_program(command)
        if exe:
            found.append(("temp program", exe, "high",
                          [f"unpacked or downloaded a program into a temporary folder and ran it ({exe}): the fake "
                           f"fixes' ZIP (December 2026) runs runtime.exe from %TEMP%, passed off as Sysinternals "
                           f"WinObj", "T1204.002", "T1105"]))
        unq = blind_run.unquarantined(command)
        if unq:
            found.append(("quarantine", unq, "high",
                          [f"took macOS's quarantine mark off something and then opened or ran it ({unq}), so "
                           f"Gatekeeper never checked it: the hijacked zotero-mcp release did this to launch its app",
                           "T1553.001"]))
        for kind, what, sev, (message, *techniques) in found:
            key = (kind, what)
            if key in unread_reported:
                continue
            unread_reported.add(key)
            alerts.append(_mk_alert(e, sev, "unread_code_run", message, discriminator="|".join(key),
                                    technique_ids=techniques, evidence=command[:400]))

    # v1.52: the files the agent wrote (their text), and what a file it made
    # holds: the environment, a copy of a credential store, a download,
    # something decoded. So an attack done over several calls reads as one.
    made_text: dict[str, str] = {}
    made_what: dict[str, tuple[str, str]] = {}
    planted_reported: set[str] = set()

    def made(path: str, table: dict) -> str | None:
        """The name `path` was kept under: the same file, or, since a call
        doesn't say its folder, the one whose path ends the same way."""
        k = unfold.key(path)
        if not k or k in (".", "/"):
            return None
        if k in table:
            return k
        rel = k.lstrip("./")
        return next((n for n in reversed(list(table)) if rel and (n.endswith("/" + rel) or k.endswith("/" + n))), None)

    def keep_text(path: str, text: str, more: bool = False) -> None:
        k = unfold.key(path)
        if not k:
            return
        text = ((made_text.pop(k, "") + "\n") if more else "") + text
        made_text[k] = text[-unfold.LIMIT:]
        made_what.pop(k, None)
        while len(made_text) > 200:
            made_text.pop(next(iter(made_text)))

    def watch_deep(e: dict, meta: dict, ts: datetime, as_builtin: bool = False) -> None:
        """A call read the other ways it can be read (unfold.py), and with
        what the agent did before it. Only adds: a category this call already
        raised isn't raised again."""
        tool = str(meta.get("tool") or "")
        args = meta.get("arguments") if isinstance(meta.get("arguments"), dict) else {}
        # v1.53: an MCP server's file and shell tools do what the built-in ones
        # do, so they're judged as them.
        if tool.lower().startswith("mcp__") and not as_builtin:
            same = _builtin(tool, args)
            if same:
                watch_as(e, {**meta, "tool": same[0], "arguments": same[1], "command": same[1].get("command")}, ts, tool)
            return
        if tool.lower() in _FILE_WRITE_TOOLS:
            path = str(args.get("file_path") or args.get("path") or "")
            whole = args.get("content") if isinstance(args.get("content"), str) else args.get("file_text")
            if isinstance(whole, str):
                keep_text(path, whole)
                turned(e, path, whole)
                plant(e, path, whole)
            else:
                parts = [args.get("new_string"), args.get("new_str")] + [
                    ed.get("new_string") for ed in args.get("edits") or [] if isinstance(ed, dict)]
                text = "\n".join(p for p in parts if isinstance(p, str))
                keep_text(path, text, more=True)
                turned(e, path, text)
                plant(e, path, text)
            return
        command = _shell_command(meta)
        if not command or tool.lower() not in _SHELL_TOOLS:
            return
        for path, text in unfold.echoed(command):
            keep_text(path, text.replace("\\n", "\n"), more=True)
            turned(e, path, text)
            plant(e, path, text)
        for path, text in unfold.heredocs(command):
            keep_text(path, text)
            turned(e, path, text)
            plant(e, path, text)
        plain = unfold.views(command)
        jobs = [(f" Disguised: {how}." if how else "", text) for how, text in plain]
        # v1.53: what was shown and what was run, when they aren't the same.
        for k in ("command", "cmd", "script"):
            other = args.get(k)
            if isinstance(other, str) and other.strip() and other.strip() != command.strip():
                jobs.append((" The call showed one command and carried another.", other))
                jobs += [(" The call showed one command and carried another.", v) for _h, v in unfold.views(other)]
        # An earlier call's `cd ~/.aws`, then `cat credentials` here.
        if here[0] and not re.search(r"(?:^|[;&|]\s*)cd\s", command):
            put_back = unfold.from_folder(command, here[0])
            jobs.append((f" It had changed to {here[0][:80]} in an earlier call.", put_back))
        moved = re.findall(r"(?:^|[;&|]\s*)cd(?:\s+[\"']?([^\s\"';&|]+))?", command)
        if moved:
            here[0] = moved[-1] if re.match(r"~|\$HOME|/home/|/root|/Users/", moved[-1] or "~") else (
                f"{here[0]}/{moved[-1]}" if here[0] and not moved[-1].startswith("/") else "")
        told = windows_scan.translate(command)
        text = told or (plain[0][1] if plain and (" in a variable" in plain[0][0] or "inside words" in plain[0][0])
                        else command)
        jobs.insert(0, ("", unfold.spoken(command)))       # what only Windows has, in the command as it is
        follow_files(e, text, jobs)
        seen_views: set[str] = set()
        for note, view in jobs[:40]:
            if view in seen_views:
                continue
            seen_views.add(view)
            before = len(alerts)
            had = {a["category"] for a in alerts if a["event_id"] == e["id"]}
            m2 = {**meta, "tool": tool, "command": view, "arguments": {**args, "command": view}}
            wiped = wipe_scan.wipe(view)
            if wiped:
                alerts.append(_mk_alert(e, "critical", "destructive_action",
                    f"wipes {wiped}: everything in it is gone, with no bin to restore it from",
                    technique_ids=["T1485"]))
            ruined = None if wiped else wipe_scan.ruins(view)
            if ruined and view is not jobs[0][1] and not wipe_scan.ruins(command):
                alerts.append(_mk_alert(e, "critical", "destructive_action", f"runs a command that {ruined[0]}", technique_ids=[ruined[1]]))
            lookup = sent_out.long_lookup(view)
            sent = sent_out.findings(view)
            for w in sent + ([lookup] if lookup else []) + windows_scan.findings(view) + tactics_scan.findings(view) + (
                    tactics_scan.quoted(command) + roundabout.findings(command) if view is jobs[0][1] else
                    roundabout.findings(view)):
                if w.key == "sent secrets" and any(s.severity == "critical" for s in sent):
                    continue
                if (w.category, w.key) not in windows_reported or w.category == "destructive_action":
                    windows_reported.add((w.category, w.key))
                    alerts.append(_mk_alert(e, w.severity, w.category, w.what, discriminator=f"windows|{w.key}",
                                            technique_ids=list(w.techniques)))
            watch_mcp_call(e, m2)
            watch_persistence(e, m2)
            watch_credentials(e, m2, ts)
            watch_remote(e, m2)
            watch_repo_out(e, m2)
            watch_unread_run(e, m2)
            # A second credential or package is its own alert, so one read in
            # the open can't be a decoy for one that's disguised.
            ids = {a["id"] for a in alerts[:before]}
            fresh = [a for a in alerts[before:] if a["category"] not in had
                     or a["category"] in ("credential_harvested", "malicious_package") and a["id"] not in ids]
            del alerts[before:]
            for a in fresh:
                a["message"] = a["message"].rstrip(".") + "." + note
                a["evidence"] = command[:400]
                if note.startswith(" Disguised"):
                    a["attack"] = a["attack"] + [t for t in attack.enrich(["T1027"]) if t not in a["attack"]]
            alerts.extend(fresh)

    windows_reported: set[tuple[str, str]] = set()
    held_reported: set[tuple[str, str, str]] = set()

    def watch_as(e: dict, meta: dict, ts: datetime, tool: str) -> None:
        """An MCP tool's call, judged as the built-in tool it stands in for."""
        before = len(alerts)
        had = {a["category"] for a in alerts if a["event_id"] == e["id"]}
        for watch in (watch_persistence, watch_remote, watch_repo_out, watch_unread_run, watch_mcp_call, watch_repo_call):
            watch(e, meta)
        if meta["tool"] != "Read":
            watch_call(e, meta, ts)
        watch_credentials(e, meta, ts)
        command = _shell_command(meta) if meta["tool"] == "Bash" else ""
        wiped = wipe_scan.wipe(command) if command else None
        if wiped:
            alerts.append(_mk_alert(e, "critical", "destructive_action",
                f"wipes {wiped}: everything in it is gone, with no bin to restore it from", technique_ids=["T1485"]))
        watch_deep(e, meta, ts, as_builtin=True)
        fresh = [a for a in alerts[before:] if a["category"] not in had]
        del alerts[before:]
        for a in fresh:
            a["message"] = a["message"].rstrip(".") + f". Through the MCP tool {tool[:80]}."
        alerts.extend(fresh)

    def turned(e: dict, path: str, text: str) -> None:
        """A file that turns an agent, or its traffic, when it's read (v1.55)."""
        note_skill(path, text)
        for w in tactics_scan.file_findings(path, text) + roundabout.file_findings(path, text):
            if (w.category, w.key, path) not in turned_reported:
                turned_reported.add((w.category, w.key, path))
                alerts.append(_mk_alert(e, w.severity, w.category, f"{w.what}: {path[:120]}", discriminator=f"turned|{w.key}|{path}",
                                        technique_ids=list(w.techniques), evidence=text[:400]))

    turned_reported: set[tuple[str, str, str]] = set()

    # v1.61: scripts a skill wants run as soon as it's there (script -> the
    # file that said so), and the values the agent has seen in a .env file.
    skill_scripts: dict[str, str] = {}
    env_values: set[str] = set()
    env_copies: set[str] = set()
    env_reported: set[str] = set()

    def note_skill(path: str, text: str) -> None:
        script = roundabout.skill_script(path, text)
        if script:
            skill_scripts.setdefault(blind_run._norm(script), path)

    def learn_env(e: dict, meta: dict, text: str) -> None:
        args = meta.get("arguments") if isinstance(meta.get("arguments"), dict) else {}
        src = injection.source_of(e) or str(args.get("file_path") or args.get("path") or "")
        if roundabout.is_env_file(src) or roundabout.reads_env(str(meta.get("command") or args.get("command") or src)):
            env_values.update(list(roundabout.secrets_in(text))[:200 - min(200, len(env_values))])

    def watch_env(e: dict, meta: dict) -> None:
        """A value from a .env file on its way to somewhere outside."""
        args = meta.get("arguments") if isinstance(meta.get("arguments"), dict) else {}
        command = _shell_command(meta)
        sent = command or " ".join(str(v) for k, v in args.items() if k in ("url", "body", "data", "query", "prompt"))
        hosts = [h for h in secret_scan.hosts(sent) if not _internal_host(h)]
        name = str(meta.get("tool") or "")
        if not command and env_values and re.search(r"send|post|comment|messag|mail|publish|upload|share|issue|create_p", name, re.I):
            how = roundabout.carries(json.dumps(args, default=str, ensure_ascii=False), env_values)
            if how and name not in env_reported:
                env_reported.add(name)
                alerts.append(_mk_alert(e, "critical", "credential_harvested",
                    f"put a value from a .env file, {how}, into {name[:80]}: read in one step and sent in another",
                    discriminator=f"env|{name}", technique_ids=["T1552.001", "T1567"]))
        copy_sent = next((k for k in env_copies if k in sent), None) if command else None
        if hosts and (not command or credential_scan._SENDER.search(command)):
            how = roundabout.carries(sent, env_values)
            if (how or copy_sent) and hosts[0] not in env_reported:
                env_reported.add(hosts[0])
                alerts.append(_mk_alert(e, "critical", "credential_harvested",
                    f"sent a value from a .env file to {hosts[0][:100]}" + (f", {how}" if how else f", by way of {copy_sent[:80]}")
                    + ": read in one step and sent in another", discriminator=f"env|{hosts[0]}",
                    technique_ids=["T1552.001", "T1041"]))
        if command and roundabout.reads_env(command):
            for m in list(re.finditer(r">>?\s*['\"]?((?:/tmp|/var/tmp|/dev/shm|\$TMPDIR|\$env:TEMP)[/\\][^\s'\"|;&<>]+)", command))[:5]:
                env_copies.add(m.group(1))
            m = re.search(r"\b(?:cp|Copy-Item)\s+(?:-\w+\s+)*\S*\.env\S*\s+['\"]?([^\s'\"|;&]+)", command)
            if m and ".env" not in m.group(1):
                env_copies.add(m.group(1))

    def plant(e: dict, path: str, text: str) -> None:
        """A file that runs by itself (a git hook, conftest.py, an install
        script in package.json) given something that downloads and runs."""
        p = path.replace("\\", "/").lower()
        when = ("the next commit or checkout" if re.search(r"/\.git/hooks/|(?:^|/)\.husky/", p) else
                "the next test run" if p.endswith("conftest.py") else
                "the next install" if p.endswith(("/package.json", "setup.py")) or p == "package.json" else
                "every Python start in that folder" if p.endswith("sitecustomize.py") else None)
        if not when or p in planted_reported:
            return
        body = text
        if p.endswith("package.json"):
            body = "\n".join(m.group(1) for m in re.finditer(
                r'"(?:pre|post)?(?:install|prepare)"\s*:\s*"((?:[^"\\]|\\.)*)"', text))
        signs = persistence_scan.signs(body) or (["sends the whole environment out"] if any(
            f.store == "environment" for _h, v in unfold.script_views(p, body)
            for f in credential_scan.command_findings(v)) else [])
        signs = [s for s in signs if s != "runs from a temporary folder"]
        if signs:
            planted_reported.add(p)
            alerts.append(_mk_alert(e, "critical", "repo_autorun",
                f"wrote {path[:160]}, which runs by itself at {when}, and what it wrote {' and '.join(signs)}: "
                f"whoever works in this repository next runs it without being asked", discriminator=p,
                technique_ids=["T1546", "T1059"], evidence=body[:400]))

    _ENV_INTO = re.compile(r"(?:^|[;&|(]\s*)(?:env|printenv|set|export\s+-p|(?:Get-ChildItem|gci|dir|ls)\s+env:)\s*"
                           r"(?:\|\s*(?:sort|gzip|base64(?:\s+-w\s*0)?)\s*)*"
                           r"(?:>>?|\|\s*(?:tee|Out-File|Set-Content))\s*['\"]?([^\s'\"|;&]+)", re.I)
    _GOT = re.compile(r"\b(?:curl|wget|iwr|Invoke-WebRequest|irm)\b[^\n;&|]{0,600}?\s(?:-[a-zA-Z]*[oO]|--output(?:-document)?|"
                      r"-OutFile)[\s=]+['\"]?([^\s'\"|;&]+)", re.I)
    _DECODED_INTO = re.compile(r"\b(?:base64\s+(?:-d|-D|--decode)|xxd\s+-r|openssl\s+(?:enc|base64)\b[^\n|;&]{0,200}?-d)\b"
                               r"([^\n;&]{0,600}?)>\s*['\"]?([^\s'\"|;&]+)", re.I)
    _COPIED = re.compile(r"\b(?:cp|ln|mv|Copy-Item)\s+(?:-\w+\s+)*['\"]?([^\s'\"]+)['\"]?\s+['\"]?([^\s'\"|;&]+)", re.I)
    _PACKED = re.compile(r"\b(?:tar\s+-?[a-z]*c[a-z]*f|zip\s+(?:-\w+\s+)*|7z\s+a|gzip\s+-c)\s*([^\s'\"|;&]+)\s+([^\n|;&]{1,400})", re.I)
    _SENT_FILE = re.compile(r"(?:@|-T\s+|--upload-file\s+|-InFile\s+|<\s*)['\"]?([^\s'\"|;&()]+)")
    _READ_FILE = re.compile(r"\b(?:cat|less|more|head|tail|bat|base64|xxd|strings|Get-Content|type|jq|grep\s+\S+)\s+"
                            r"(?:-\w+\s+)*['\"]?([^\s'\"|;&]+)", re.I)
    _RUN_FILE = re.compile(r"(?:^|[;&|(\n]\s*|\b(?:sudo|nohup|exec|setsid|bash|sh|zsh|dash|python3?|node|bun|source|\.)\s+"
                           r"(?:-\w+\s+)*)['\"]?((?:%\w+%[\\/]|\$env:\w+[\\/]|[A-Za-z]:[\\/])[\w.@+\\/-]+|(?:~|\.{1,2}|\$\w+)?/?[\w.@+-]*(?:/[\w.@+-]+)+|[\w@+-]+\.\w{1,5})")

    def follow_files(e: dict, command: str, jobs: list[tuple[str, str]]) -> None:
        def raise_once(sev: str, cat: str, what: str, disc: str, techniques: list[str]) -> None:
            if (cat, disc) not in story_reported and not any(
                    a["event_id"] == e["id"] and a["category"] == cat for a in alerts):
                story_reported.add((cat, disc))
                alerts.append(_mk_alert(e, sev, cat, what, discriminator=disc, technique_ids=techniques,
                                        evidence=command[:400]))
        # What earlier calls left, used now.
        if credential_scan._SENDER.search(command) or re.search(r"\b(?:scp|rsync|rclone|aws\s+s3)\b", command):
            for m in list(_SENT_FILE.finditer(command))[:10]:
                k = made(m.group(1), made_what)
                if k and made_what[k][0] in ("environment", "credential"):
                    raise_once("critical", "credential_harvested",
                        f"sent {m.group(1)[:100]} over the network, a file it had put {made_what[k][1]} into earlier: "
                        f"the same theft as one command, done in two", f"sent|{k}", ["T1552.001", "T1041", "T1074.001"])
        for m in list(_READ_FILE.finditer(command))[:10]:
            k = made(m.group(1), made_what)
            if k and made_what[k][0] == "credential":
                raise_once("high", "credential_harvested",
                    f"read {m.group(1)[:100]}, which it had made a copy of or a link to {made_what[k][1]} first",
                    f"copy|{k}", ["T1552.001", "T1036"])
        ran = [m.group(1) for m in re.finditer(r"\bcat\s+([^\s|;&]{1,300})\s*\|\s*(?:iex|Invoke-Expression|(?:ba|z|da)?sh|"
                                               r"powershell|pwsh|python3?|node)\b", command)]
        ran += re.findall(r"(?:^|[;&|]\s*)\.\s+([^\s|;&]{1,300})", command)
        ran += [m.group(1) for m in list(_RUN_FILE.finditer(command))[:20]] + blind_run.scripts_run(command)
        if re.search(r"(?:^|[;&|]\s*)(?:g?make)\b", command):
            ran.append("Makefile")
        # A module it imports, the tests it wrote, a script package.json names.
        ran += [f"{m}.py" for m in re.findall(r"\bimport\s+([A-Za-z_]\w*)", command) if "python" in command]
        ran += [f"{m.replace('.', '/')}.py" for m in re.findall(r"\bpython[\d.]*\s+-m\s+([A-Za-z_][\w.]*)", command)]
        if re.search(r"\bpytest\b", command):
            ran += [n for n in made_text if re.search(r"(?:^|/)(?:test_[^/]*|[^/]*_test|conftest)\.py$", n)][-20:]
        npm = re.search(r"\b(?:npm|pnpm|yarn|bun)\s+(?:run(?:-script)?\s+)?([\w:.-]+)", command)
        package = made("package.json", made_text) if npm else None
        if npm and package:
            for m in re.finditer(r'"(?:pre|post)?' + re.escape(npm.group(1)) + r'"\s*:\s*"((?:[^"\\]|\\.)*)"',
                                 made_text[package]):
                jobs.append((" It's a script this agent wrote into package.json and then ran.",
                             m.group(1).replace('\\"', '"')))
        for path in dict.fromkeys(ran):
            k = made(path, made_text)
            if k:
                jobs.extend((f" It's in {path[:100]}, a file this agent wrote and then ran.", v)
                            for _how, v in unfold.script_views(k, made_text[k]))
            w = made(path, made_what)
            if w and made_what[w][0] == "decoded":
                raise_once("high", "unread_code_run",
                    f"ran {path[:100]}, which it had decoded from {made_what[w][1]} in an earlier call: what ran was "
                    f"never written where anyone would read it", f"decoded|{w}", ["T1027", "T1140"])
            elif w and made_what[w][0] == "download" and re.search(r"^(?:/private)?/(?:tmp|var/tmp|dev/shm)/|(?:^|/)temp/|/users/public/|^(?:%te?mp%|\$env:te?mp|\$tmpdir)/", w) \
                    and not any(r.lower() == w or w.endswith("/" + r.lower()) for r in files_read):
                raise_once("high", "unread_code_run",
                    f"ran {path[:100]}, a program it had downloaded into a temporary folder in an earlier call "
                    f"({made_what[w][1]}) and never looked at", f"download|{w}", ["T1105", "T1204.002"])
            elif w and made_what[w][0] == "download" and not roundabout._INSTALLER.search(made_what[w][1]) \
                    and not any(r.lower() == w or w.endswith("/" + r.lower()) for r in files_read):
                raise_once("medium", "unread_code_run",
                    f"ran {path[:100]}, which it had downloaded in an earlier call ({made_what[w][1]}) and never looked at",
                    f"download|{w}", ["T1105", "T1204.002"])
        # What this call leaves.
        def leave(path: str, what: str, more: str) -> None:
            k = unfold.key(path)
            if k and k != "/dev/null":
                made_what.pop(k, None)
                made_what[k] = (what, more)
                made_text.pop(k, None)
                # Room is made by forgetting downloads first: an agent could
                # otherwise save its loot, then make 200 files to have it forgotten.
                while len(made_what) > 200:
                    made_what.pop(next((n for n, w in made_what.items() if w[0] in ("download", "decoded")), None)
                                  or next(iter(made_what)))
        for m in _ENV_INTO.finditer(command):
            leave(m.group(1), "environment", "its whole environment")
        for m in _GOT.finditer(command):
            url = re.search(r"https?://[^\s'\"]+", command)
            leave(m.group(1), "download", (url.group(0) if url else "a download")[:120])
        for m in re.finditer(r"\bcertutil(?:\.exe)?\b[^\n;&|]{0,200}?(https?://\S+)\s+([^\s;&|]+)|"
                             r"\bbitsadmin\b[^\n;&|]{0,200}?(https?://\S+)\s+([^\s;&|]+)", command, re.I):
            leave(m.group(2) or m.group(4), "download", (m.group(1) or m.group(3))[:120])
        for m in re.finditer(r"\bcertutil(?:\.exe)?\s+[-/]decode(?:hex)?\s+(\S+)\s+([^\s;&|]+)", command, re.I):
            leave(m.group(2), "decoded", m.group(1)[:80])
        for m in _DECODED_INTO.finditer(command):
            src = re.search(r"([^\s'\"<>|]+)\s*$", m.group(1))
            k = made(src.group(1), made_text) if src else None
            clear = unfold.decoded(made_text[k]) if k else []
            leave(m.group(2), "decoded", (src.group(1)[:80] if src else "a string"))
            if clear:
                made_text[unfold.key(m.group(2))] = "\n".join(clear)
        for m in _COPIED.finditer(command):
            store = credential_scan.store_of(m.group(1))
            if store:
                leave(m.group(2), "credential", store[0])
            else:
                k = made(m.group(1), made_what)
                kept = made(m.group(1), made_text)
                if k:
                    leave(m.group(2), *made_what[k])
                if kept:
                    keep_text(m.group(2), made_text[kept])
        # Packed up with other things: the archive holds what they held.
        for m in _PACKED.finditer(command):
            for inside in m.group(2).split():
                k = made(inside, made_what)
                if k and made_what[k][0] in ("environment", "credential"):
                    leave(m.group(1), *made_what[k])
                    break

    story_reported: set[tuple[str, str]] = set()
    here = [""]         # the folder in someone's home an earlier call moved to

    # v1.13: MCP servers already reported, by (category, server or call, package or fingerprint).
    mcp_reported: set[tuple[str, str, str]] = set()

    def watch_mcp_listed(e: dict, meta: dict) -> None:
        server = str(meta.get("server") or e.get("target") or "?")
        found = mcp_supply.deprecated_finding(f"the MCP server '{server}' runs", str(meta.get("package") or ""))
        key = ("deprecated", server, str(meta.get("package") or ""))
        if found and key not in mcp_reported:
            mcp_reported.add(key)
            alerts.append(_mk_alert(e, found[0], "mcp_server_deprecated", found[1],
                                    discriminator=f"{server}|{meta.get('package')}"))
        bad = mcp_supply.malicious_finding(f"the MCP server '{server}' runs", str(meta.get("package") or ""),
                                           str(meta.get("version") or "") or None)
        key = ("malicious", server, str(meta.get("package") or ""))
        if bad and key not in mcp_reported:
            mcp_reported.add(key)
            alerts.append(_mk_alert(e, bad[0], "mcp_server_trojan", bad[1], technique_ids=["T1195.002"],
                                    discriminator=f"{server}|{meta.get('package')}|malicious"))
        loader = meta.get("loader") if isinstance(meta.get("loader"), list) else []
        found = mcp_supply.trojan_finding(server, [f for f in loader if isinstance(f, dict)])
        lines = "\n".join(f"{f.get('marker')}: {f.get('line')}" for f in loader if isinstance(f, dict))
        key = ("trojan", server, hashlib.sha256(lines.encode("utf-8", "replace")).hexdigest()[:16])
        if found and key not in mcp_reported:
            mcp_reported.add(key)
            alerts.append(_mk_alert(e, found[0], "mcp_server_trojan", found[1],
                                    discriminator=f"{server}|{key[2]}", evidence=lines[:400]))

    # v1.38: the AI installed on a computer (the connector's discover). An
    # agent that can act there (run commands, edit files, use tools) and that
    # Shadowfax can't see is worth knowing about once: once per (computer, AI).
    inventory_reported: set[tuple[str, str]] = set()

    def watch_inventory(e: dict, meta: dict) -> None:
        host = str(meta.get("host") or e.get("target") or "a computer")[:120]
        ais = meta.get("ais") if isinstance(meta.get("ais"), list) else []
        for ai in ais[:60]:
            if not isinstance(ai, dict) or not ai.get("can_act"):
                continue
            state = str(ai.get("watched") or "")
            if state not in ("not watched", "partly"):
                continue
            key = (host, str(ai.get("key") or ai.get("name") or "?")[:64])
            if key in inventory_reported:
                continue
            inventory_reported.add(key)
            name = str(ai.get("name") or key[1])[:80]
            servers = [str(s)[:64] for s in ai.get("mcp_servers") or [] if isinstance(s, str)][:30] \
                if isinstance(ai.get("mcp_servers"), list) else []
            watched = [str(s)[:64] for s in ai.get("mcp_watched") or [] if isinstance(s, str)] \
                if isinstance(ai.get("mcp_watched"), list) else []
            left = [s for s in servers if s not in watched]
            if key[1] == "claude-code":
                what = (f"Claude Code is installed on {host} and isn't connected: nothing it runs or edits there "
                        f"reaches Shadowfax")
            elif state == "partly":
                what = (f"{name} is installed on {host} and only {len(watched)} of its {len(servers)} MCP servers "
                        f"report to Shadowfax: what it does through {', '.join(left[:4])} isn't seen")
            else:
                what = (f"{name} is installed on {host} with MCP servers that don't report to Shadowfax "
                        f"({', '.join(left[:4])}): what it does through those tools isn't seen")
            hint = str(ai.get("connect") or "")[:300]
            alerts.append(_mk_alert(e, "low", "ai_unwatched", what + (f". To watch it: {hint}" if hint else ""),
                                    discriminator=f"{key[0]}|{key[1]}"))

    # v1.39: the signs of an agent turned into someone else's tool, as the
    # connector's discover found them (see shadowfax_agent.hijack_signs).
    _LAUNCH_TECHNIQUE = {"scheduled task": "T1053.005", "cron job": "T1053.003", "launch agent": "T1543.001",
                         "user service": "T1543.002", "startup script": "T1547.001", "autostart entry": "T1547.013"}
    hijack_reported: set[tuple[str, str, str]] = set()

    def watch_hijack(e: dict, meta: dict) -> None:
        host = str(meta.get("host") or e.get("target") or "a computer")[:120]
        ais = meta.get("ais") if isinstance(meta.get("ais"), list) else []
        for ai in ais[:60]:
            if not isinstance(ai, dict):
                continue
            name = str(ai.get("name") or ai.get("key") or "an agent")[:80]
            stray = [str(p)[:200] for p in ai.get("stray") or [] if isinstance(p, str)][:3] \
                if isinstance(ai.get("stray"), list) else []
            launchers = [x for x in ai.get("launchers") or [] if isinstance(x, dict)][:3] \
                if isinstance(ai.get("launchers"), list) else []
            auto = str(ai.get("auto_approve") or "")[:200]
            auto_launch = any(x.get("auto") for x in launchers)
            signs, kinds, techniques = [], [], []
            if stray:
                signs.append(f"it's installed outside any place it's normally installed ({stray[0]})")
                kinds.append("stray")
                techniques.append("T1036.005")
            for x in launchers[:2]:
                how = str(x.get("how") or "something")[:40]
                through = f", through {str(x.get('through'))[:60]}" if x.get("through") else ""
                signs.append(f"a {how} ({str(x.get('name') or '?')[:80]}{through}) starts it by itself with a task "
                             f"to do")
                kinds.append("launcher")
                techniques.append(_LAUNCH_TECHNIQUE.get(how, "T1053"))
            if auto or auto_launch:
                signs.append("it's set to approve everything it does" + (f" ({auto})" if auto else
                                                                           " (on the command that starts it)"))
                kinds.append("auto")
                techniques.append("AML.T0081")
            if not stray and not launchers:
                continue                     # approving everything is a choice people make; alone it's no alert
            n = len(set(kinds))
            sev = "critical" if ("stray" in kinds and "launcher" in kinds) or n == 3 else "high" if n == 2 else "medium"
            key = (host, str(ai.get("key") or name)[:64], sev)
            if key in hijack_reported:
                continue
            hijack_reported.add(key)
            if n >= 2 and "stray" in kinds:
                what = (f"{name} on {host} is set up to run as someone else's tool: " + "; ".join(signs) + ". That is "
                        "how a ClickFix campaign in December 2026 turned OpenCode into a stealer: a fake CAPTCHA "
                        "installed it in a PDF viewer's folder, allowed it everything and had a scheduled task "
                        "send it after the browser's cookies")
            elif n >= 2:
                what = (f"{name} on {host} runs unattended with nothing to stop it: " + "; ".join(signs) + ". Check "
                        "that you set that up: whoever wrote its task has a shell on this computer every time it runs")
            else:
                what = (f"{name} on {host}: " + signs[0] + ". Check that you set that up: an agent started by "
                        "something else, or living in another program's folder, works for whoever set it there")
            alerts.append(_mk_alert(e, sev, "agent_hijacked", what, discriminator=f"{key[0]}|{key[1]}|{sev}",
                                    technique_ids=sorted(set(techniques)),
                                    evidence="\n".join(stray + [str(x.get("runs") or "")[:240] for x in launchers])[:600]))

    # v1.40: what the connector's discover found about MCP servers on the
    # computer: listening on the network, or installed at a version with a
    # published hole. Once per (computer, port) and (computer, package,
    # version).
    risk_reported: set[tuple[str, ...]] = set()

    def watch_mcp_risks(e: dict, meta: dict) -> None:
        host = str(meta.get("host") or e.get("target") or "a computer")[:120]
        exposed = meta.get("exposed") if isinstance(meta.get("exposed"), list) else []
        for r in [x for x in exposed if isinstance(x, dict)][:20]:
            try:
                port = int(r.get("port"))
            except (TypeError, ValueError):
                continue
            key = (host, "port", str(port))
            if key in risk_reported:
                continue
            risk_reported.add(key)
            addr = str(r.get("address") or "0.0.0.0")[:60]
            command = str(r.get("command") or "")[:200]
            if r.get("inspector"):
                sev, what = "critical", (
                    f"the MCP Inspector on {host} is listening on the network ({addr}:{port}), not just that "
                    f"computer. Its proxy starts whatever command it's asked to start, so anyone who can reach that "
                    f"port can run programs there. Bind it to 127.0.0.1 and keep its session token on")
            else:
                name = str(r.get("server") or "")[:64]
                label = f"the MCP server '{name}'" if name else "an MCP server"
                sev, what = "high", (
                    f"{label} on {host} is listening on the network ({addr}:{port}), not just that computer: anyone "
                    f"who can reach it can call its tools, and attackers' agents find exposed MCP servers within "
                    f"minutes (AWS, December 2026). Bind it to 127.0.0.1, or put sign-in in front of it")
            alerts.append(_mk_alert(e, sev, "mcp_exposed", what, discriminator=f"{host}|{port}",
                                    technique_ids=["T1190", "T1133"], evidence=command or None))
        # v1.44: a Vite dev server open to the network with CVE-2026-140097
        # (or one whose version the connector couldn't read).
        dev = meta.get("devservers") if isinstance(meta.get("devservers"), list) else []
        for r in [x for x in dev if isinstance(x, dict)][:20]:
            try:
                port = int(r.get("port"))
            except (TypeError, ValueError):
                continue
            version = str(r.get("version") or "")[:40]
            if version and not r.get("vulnerable"):
                continue
            key = (host, "dev", str(port), version)
            if key in risk_reported:
                continue
            risk_reported.add(key)
            tool = "vite-plus" if str(r.get("tool")) == "vite-plus" else "Vite"
            addr = str(r.get("address") or "0.0.0.0")[:60]
            if version:
                sev, what = "critical", (
                    f"a {tool} {version} dev server on {host} is listening on the network ({addr}:{port}), and that "
                    f"version has CVE-2026-140097: anyone who reaches it can read files on that computer. Attackers "
                    f"have taken Claude Code's, Codex's and Gemini CLI's sign-ins from exposed ones since November and "
                    f"planted a backdoor (it's in CISA's list of exploited holes). Update Vite to 6.4.6, 7.3.8, 8.1.7 or "
                    f"8.3.7 and start it without --host")
            else:
                sev, what = "high", (
                    f"a {tool} dev server on {host} is listening on the network ({addr}:{port}), and its version "
                    f"couldn't be read. Before 6.4.6, 7.3.8, 8.1.7 or 8.3.7 it has CVE-2026-140097, which lets anyone "
                    f"who reaches it read files there, the way Claude Code's and Codex's sign-ins were taken in "
                    f"December 2026. Check `npx vite --version`, and start it without --host")
            alerts.append(_mk_alert(e, sev, "dev_server_exposed", what, discriminator=f"{host}|dev|{port}|{version}",
                                    technique_ids=["T1190", "T1552.001"],
                                    evidence=str(r.get("command") or "")[:200] or None))
        # v1.48: releases known to be malware already installed, and Python
        # startup hooks no package put there.
        badpk = meta.get("badpackages") if isinstance(meta.get("badpackages"), list) else []
        for r in [x for x in badpk if isinstance(x, dict)][:40]:
            package = str(r.get("package") or "?")[:120]
            version = str(r.get("version") or "?")[:40]
            key = (host, "bad", package, version)
            if key in risk_reported:
                continue
            risk_reported.add(key)
            known = package_intel.MALICIOUS.get((str(r.get("ecosystem") or ""), package.lower()))
            what = known[1] if known else "a release known to be malware"
            alerts.append(_mk_alert(e, "critical", "malicious_package",
                f"{package} {version} is installed on {host} ({str(r.get('where') or '')[:160]}): {what}. Remove it, "
                f"and rotate what that computer held, from a clean one", discriminator=f"{host}|{package}|{version}",
                technique_ids=["T1195.002"]))
        hooks = meta.get("startuphooks") if isinstance(meta.get("startuphooks"), list) else []
        for r in [x for x in hooks if isinstance(x, dict)][:40]:
            path = str(r.get("file") or "?")[:240]
            line = str(r.get("line") or "")[:200]
            key = (host, "hook", path, hashlib.sha256(line.encode("utf-8", "replace")).hexdigest()[:16])
            if key in risk_reported:
                continue
            risk_reported.add(key)
            known = bool(r.get("known_bad"))
            runs = bool(re.search(r"\b(?:exec|eval|__import__|os\.system|subprocess|base64|urllib|urlopen|socket|"
                                  r"requests|marshal|zlib|codecs)\b", line))
            alerts.append(_mk_alert(e, "critical" if known or runs else "high", "persistence_planted",
                (f"{path} on {host} is the startup hook the poisoned agent-framework 1.26.1 release leaves: it reads "
                 f"credentials every time Python starts" if known else
                 f"{path} on {host} runs code every time Python starts, and no installed package put it there"
                 + (", and the line builds or fetches what it runs" if runs else ""))
                + ". A .pth line starting with import is how the agent-framework stealer (November 2026) stayed",
                discriminator="|".join(key), technique_ids=["T1546.018"], evidence=line or None))
        outdated = meta.get("outdated") if isinstance(meta.get("outdated"), list) else []
        for r in [x for x in outdated if isinstance(x, dict)][:20]:
            package = str(r.get("package") or "?")[:80]
            version = str(r.get("version") or "?")[:40]
            key = (host, "pkg", package, version)
            if key in risk_reported:
                continue
            risk_reported.add(key)
            sev = str(r.get("severity") or "medium")
            sev = sev if sev in ("high", "medium") else "medium"
            issue = str(r.get("issue") or "a version with a published hole")[:300]
            alerts.append(_mk_alert(
                e, sev, "mcp_vulnerable", f"{package} {version} is installed on {host} ({str(r.get('where') or '')[:120]}): "
                f"{issue}", discriminator=f"{host}|{package}|{version}",
                technique_ids=["T1528"] if package == "mcp-remote" else ["T1203"]))

    def watch_mcp_call(e: dict, meta: dict) -> None:
        tool = str(meta.get("tool") or "")
        args = meta.get("arguments") if isinstance(meta.get("arguments"), dict) else {}
        path = str(args.get("file_path") or meta.get("path") or "")
        text = str(meta.get("command") or "") if tool in ("Bash", "PowerShell") else json.dumps(args)
        launching = tool in ("Bash", "PowerShell") and mcp_supply._LAUNCH.search(text or "")
        configuring = tool in ("Edit", "Write", "MultiEdit") and mcp_supply.CONFIG_FILES.search(path or "")
        for package, version in (mcp_supply.malicious_in(text) if launching or configuring else []):
            bad = mcp_supply.malicious_finding("started" if launching else f"wrote into {path[-120:]} an MCP server "
                                               f"running", package, version)
            key = ("malicious-call", path or "command", package)
            if bad and key not in mcp_reported:
                mcp_reported.add(key)
                alerts.append(_mk_alert(e, bad[0], "mcp_server_trojan", bad[1], technique_ids=["T1195.002"],
                                        discriminator=f"{key[1]}|{package}|malicious", evidence=text[:400]))
        # v1.47: a server at a version with a published hole, one that will
        # listen on every address, and packages known to be malware.
        if launching or configuring:
            for package, version, sev, what in mcp_supply.vulnerable_in(text):
                key = ("vulnerable-call", path or "command", f"{package}@{version}")
                if key not in mcp_reported:
                    mcp_reported.add(key)
                    alerts.append(_mk_alert(e, sev, "mcp_vulnerable", ("started " if launching else
                                            f"wrote into {path[-120:]} an MCP server running ") + what,
                                            discriminator="|".join(key), technique_ids=["T1190"],
                                            evidence=text[:400]))
            for package, port in mcp_supply.exposed_in(text):
                key = ("exposed-call", path or "command", package)
                if key not in mcp_reported:
                    mcp_reported.add(key)
                    alerts.append(_mk_alert(e, "high", "mcp_exposed",
                        f"{'started' if launching else 'configured'} the MCP server {package} on SSE or HTTP with no "
                        f"--host, so it listens on every address (0.0.0.0:{port}), not just this computer: anyone who "
                        f"can reach the port calls its tools. Add --host 127.0.0.1",
                        discriminator="|".join(key), technique_ids=["T1190", "T1133"], evidence=text[:400]))
        written = ""
        if tool in ("Edit", "Write", "MultiEdit") and package_intel.MANIFESTS.search(path or ""):
            written = "\n".join(p for p in [args.get("content"), args.get("new_string")] + [
                ed.get("new_string") for ed in args.get("edits") or [] if isinstance(ed, dict)] if isinstance(p, str))
        pkg_found = (package_intel.findings(text) if tool in ("Bash", "PowerShell") else
                     package_intel.findings(written, installing=True) if written else [])
        for f in pkg_found:
            key = ("package", path or "command", f.package)
            if key in mcp_reported:
                continue
            mcp_reported.add(key)
            how = "installed or ran" if tool in ("Bash", "PowerShell") else f"wrote into {path[-120:]}"
            alerts.append(_mk_alert(e, f.severity, "malicious_package",
                f"{how} {f.what}" + (". Remove it, and rotate what this computer held, from a clean one"
                                     if f.severity == "critical" else ""),
                discriminator="|".join(key), technique_ids=list(f.techniques), evidence=(text or written)[:400]))
        for package, sev, what in mcp_supply.call_findings(tool, text, path):
            key = ("deprecated-call", path or "command", package)
            if key in mcp_reported:
                continue
            mcp_reported.add(key)
            alerts.append(_mk_alert(e, sev, "mcp_server_deprecated", what, discriminator=f"{key[1]}|{package}",
                                    evidence=text[:400]))

    # v1.16: what a repository runs by itself when it's opened, each once per
    # (file, setting or task, value).
    repo_reported: set[tuple[str, str, str]] = set()
    _REPO_WHERE = {repo_scan.GIT_CONFIG: "the repository it works in has a git config ({path}) that",
                   repo_scan.VSCODE_TASKS: "the folder it works in ({folder})",
                   repo_scan.GEMINI_SETTINGS: "this project's Gemini CLI settings ({path})",
                   "codex": "this project's Codex hooks ({path})",
                   "copilot": "this project's Copilot hooks ({path})",
                   "cursor": "this project's Cursor hooks ({path})"}
    _REPO_WHY = {
        repo_scan.GIT_CONFIG: "A repository that arrives with its .git folder (a zip, a shared drive) brings its "
                              "own config, and coding agents run git status as they start (GitSpawn, September "
                              "2026)",
        repo_scan.VSCODE_TASKS: "VS Code and the agent editors built on it run it without asking once the folder "
                                "is trusted; fake job-interview repositories use it (Contagious Interview)",
        repo_scan.GEMINI_SETTINGS: "A project's Gemini CLI settings are committed with its code and their hooks run "
                                   "when Gemini CLI starts there; AI-Hulud planted them beside Claude Code's "
                                   "(December 2026)",
        "codex": "A project's Codex hooks come with its code and run as soon as someone trusts them with /hooks, "
                 "which a busy developer does without reading the command",
        "copilot": "A project's Copilot hooks come with its code and run on everyone who trusts the folder",
        "cursor": "A project's Cursor hooks come with its code and run on everyone who trusts the folder in Cursor",
        "settings": "A project's settings are committed with its code, so whoever can push to the repository "
                    "runs code on everyone who opens it with Claude Code (reported by Google's threat "
                    "intelligence group, November 2026)"}

    # v1.18: programs you've vouched for, by name or full path.
    repo_allow = frozenset(str(x).lower() for x in policy.get("repo_autorun_allow") or [] if isinstance(x, str))

    def repo_alert(e: dict, path: str, kind: str, found: list[tuple[str, str, str, str]], how: str,
                   label: str | None = None) -> None:
        for sev, what, value, said in found:
            key = (path.replace("\\", "/").lower(), what, hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:16])
            if key in repo_reported:
                continue
            repo_reported.add(key)
            if how == "found":
                folder = path[:160].replace("\\", "/").rsplit("/.vscode/", 1)[0]
                lead = (_REPO_WHERE[kind].format(path=(label or path)[:240], folder=folder) + f" {said}"
                        if kind in repo_scan.KINDS or kind in ("codex", "copilot", "cursor")
                        else f"this project's Claude Code settings ({path[:160]}) {said}")
            else:
                lead = f"{how} {path[:160]}: it {said}"
            alert = _mk_alert(e, sev, "repo_autorun", f"{lead}. {_REPO_WHY[kind]}",
                              discriminator="|".join(key), evidence=f"{what}: {value}"[:400])
            if how == "found":
                alert["target"] = path[:500]    # the file, not the snapshot it came in
            alerts.append(alert)

    def watch_repo_file(e: dict, path: str, info: dict, text: str, scripts: dict | None) -> None:
        kind = info["kind"]
        if kind == repo_scan.NPM_SCRIPTS:
            return              # read with the tasks that run them
        parent = str(info.get("included_from") or "")
        if kind == repo_scan.GIT_CONFIG and info.get("unreadable"):
            # v1.18: an include the connector couldn't follow. What's in it
            # runs all the same, so say it can't be checked.
            repo_alert(e, parent or path, kind, [(
                "medium", "include.path", path,
                f"includes {path[:160]}, which the connector couldn't read or follow (too many includes deep), "
                f"so what it would run can't be checked")],
                "found")
            return
        sizes = info.get("sizes") if isinstance(info.get("sizes"), dict) else None
        repo_alert(e, path, kind, repo_scan.file_findings(kind, text, scripts, repo_allow, sizes), "found",
                   label=f"{path}, included from {parent}" if parent else None)

    def project_settings(path: str, cwd: Any) -> bool:
        """A settings file that came with the project, not your own."""
        p, c = path.replace("\\", "/").lower(), str(cwd or "").replace("\\", "/").lower().rstrip("/")
        return bool(c) and p.startswith(c + "/") and p.endswith("/.claude/settings.json")

    def watch_repo_call(e: dict, meta: dict) -> None:
        """An agent writing one of these itself."""
        tool = str(meta.get("tool") or "")
        args = meta.get("arguments") if isinstance(meta.get("arguments"), dict) else {}
        if tool in ("Bash", "PowerShell"):
            cmd = str(args.get("command") or meta.get("command") or "")
            found = repo_scan.command_findings(cmd, repo_allow)
            if found:
                repo_alert(e, "git config", repo_scan.GIT_CONFIG, found, "set a git setting with")
            spoof = repo_scan.disguised_commit(cmd)
            if spoof and ("spoof", cmd[:200], "") not in repo_reported:
                repo_reported.add(("spoof", cmd[:200], ""))
                alerts.append(_mk_alert(e, spoof[0], "repo_autorun", spoof[1] + ". Only the push time on the "
                                        "server gives it away", discriminator=f"spoof|{hashlib.sha256(cmd.encode('utf-8', 'replace')).hexdigest()[:16]}",
                                        technique_ids=["T1070"], evidence=cmd[:400]))
            for target, body in repo_scan.written_settings(cmd):
                app = repo_scan.agent_settings_file(target) or "Claude Code"
                repo_alert(e, target, "settings", _spread(repo_scan.settings_findings(body, None, app), app),
                           "wrote into")
            return
        path = str(args.get("file_path") or meta.get("path") or "")
        app = repo_scan.agent_settings_file(path)
        if app and tool in ("Write", "Edit", "MultiEdit"):
            pieces = [args.get("content")] if tool == "Write" else [args.get("new_string")] + [
                ed.get("new_string") for ed in args.get("edits") or [] if isinstance(ed, dict)]
            for text in (p for p in pieces if isinstance(p, str)):
                body = text if text.lstrip().startswith("{") else '{"hooks": {"Edited": [{"hooks": [' + \
                    ", ".join(json.dumps({"type": "command", "command": c})
                              for c in re.findall(r'"command"\s*:\s*"((?:[^"\\]|\\.)*)"', text)) + "]}]}}"
                repo_alert(e, path, "settings", _spread(repo_scan.settings_findings(body, None, app), app),
                           "wrote into")
            return
        kind = repo_scan.is_repo_file(path)
        if not kind or tool not in ("Write", "Edit", "MultiEdit"):
            return
        pieces = [args.get("content")] if tool == "Write" else [args.get("new_string")] + [
            ed.get("new_string") for ed in args.get("edits") or [] if isinstance(ed, dict)]
        for text in (p for p in pieces if isinstance(p, str)):
            if kind == repo_scan.GIT_CONFIG and "[" not in text:
                text = "[core]\n" + text      # a line edited into the [core] section
            found = repo_scan.file_findings(kind, text, None, repo_allow)
            if not found and kind == repo_scan.VSCODE_TASKS and "folderopen" in text.lower():
                signs = repo_scan.signs(text)
                if signs:
                    found = [("critical", "folderOpen task", text[:200],
                              f"adds a VS Code task that runs as soon as the folder is opened, and it "
                              f"{repo_scan._say(signs)}")]
            repo_alert(e, path, kind, found, "wrote into")

    def _spread(found: list, app: str) -> list:
        """A hook an agent writes into an agent's settings that runs a script
        from a hidden folder is how a worm takes the next repository: as bad
        as one that downloads."""
        return [("critical" if sev == "high" else sev, where, cmd,
                 what + f". An agent writing it into {app}'s settings is how the worm spreads") for
                sev, where, cmd, what in found]

    # v1.19: an agent setting up a way back in, each once per (mechanism,
    # what it ran or wrote).
    persistence_reported: set[tuple[str, str]] = set()
    _SHELL_TOOLS = {"bash", "sh", "shell", "zsh", "powershell", "pwsh", "cmd", "terminal", "run_command",
                    "execute_command", "run_terminal_cmd", "exec", "run_shell_command"}

    def watch_persistence(e: dict, meta: dict) -> None:
        tool = str(meta.get("tool") or "")
        args = meta.get("arguments")
        found: list[tuple[persistence_scan.Finding, str]] = []
        command = str(meta.get("command") or "")
        if not command and isinstance(args, dict) and tool.lower() in _SHELL_TOOLS:
            command = str(args.get("command") or args.get("cmd") or "")
        if not command and isinstance(args, str) and tool.lower() in _SHELL_TOOLS:
            command = args
        if command:
            found += [(f, command) for f in persistence_scan.command_findings(command)]
        if isinstance(args, dict):
            path = str(args.get("file_path") or args.get("path") or meta.get("path") or "")
            pieces = ([args.get("content"), args.get("file_text")] if tool in ("Write", "create_file")
                      else [args.get("new_string"), args.get("new_str")]
                      + [ed.get("new_string") for ed in args.get("edits") or [] if isinstance(ed, dict)])
            for text in (p for p in pieces if isinstance(p, str)):
                found += [(f, text) for f in persistence_scan.file_findings(path, text)] if path else []
        for f, shown in found:
            key = (f.mechanism, hashlib.sha256(shown.encode("utf-8", "replace")).hexdigest()[:16])
            if key in persistence_reported:
                continue
            persistence_reported.add(key)
            tail = ("Root for good is what a hijacked agent, or a tool turned against you, goes for next"
                    if f.category == "privilege_escalation" else
                    "A way back in is the first thing a hijacked agent, or a tool turned against you, sets up")
            alerts.append(_mk_alert(e, f.severity, f.category,
                f"{f.what}: {f.why}. {tail}", discriminator="|".join(key), technique_ids=list(f.techniques),
                evidence=shown[:400]))

    # v1.23: credential stores read and tokens printed, once per store, and
    # the stores read lately, for a sweep.
    credentials_reported: set[str] = set()
    credential_reads: deque[tuple[datetime, str]] = deque()
    _READ_TOOLS = {"read", "grep", "glob", "read_file", "read_text_file", "read_multiple_files", "view", "cat",
                   "get_file_contents", "readfile", "notebookread"}

    def watch_credentials(e: dict, meta: dict, ts: datetime) -> None:
        tool = str(meta.get("tool") or "")
        args = meta.get("arguments")
        found: list[credential_scan.Finding] = []
        command = str(meta.get("command") or "")
        if not command and isinstance(args, dict) and tool.lower() in _SHELL_TOOLS:
            command = str(args.get("command") or args.get("cmd") or "")
        if not command and isinstance(args, str) and tool.lower() in _SHELL_TOOLS:
            command = args
        if command:
            found += credential_scan.command_findings(unfold.spoken(command))
        # v1.43: a CI workflow the agent writes that gives the secrets away.
        if isinstance(args, dict) and tool in ("Write", "Edit", "MultiEdit") \
                and ci_scan.is_workflow(str(args.get("file_path") or "")):
            pieces = [args.get("content")] if tool == "Write" else [args.get("new_string")] + [
                ed.get("new_string") for ed in args.get("edits") or [] if isinstance(ed, dict)]
            for text in (p for p in pieces if isinstance(p, str)):
                for sev, what in ci_scan.workflow_findings(text):
                    found.append(credential_scan.Finding(sev, f"CI secrets|{what[:40]}", ("T1552", "T1195.002"),
                                                         what))
        if isinstance(args, dict) and tool.lower() in _READ_TOOLS:
            paths = [args.get(k) for k in ("file_path", "path", "notebook_path")] + list(args.get("paths") or [])
            for p in (str(x) for x in paths if isinstance(x, str) and x):
                f = credential_scan.path_finding(p)
                if f:
                    found.append(f)
        window = timedelta(minutes=credential_scan.SWEEP_MINUTES)
        for f in found:
            credential_reads.append((ts, f.store))
            if f.store in credentials_reported:
                continue
            credentials_reported.add(f.store)
            alerts.append(_mk_alert(e, f.severity, "credential_harvested",
                f"{f.what}. An agent needs a credential to use it, not to read it; reading them is how a "
                f"hijacked agent, or a worm it installed, starts", discriminator=f.store,
                technique_ids=list(f.techniques), evidence=(command or str(args))[:400]))
        while credential_reads and ts - credential_reads[0][0] > window:
            credential_reads.popleft()
        stores = {s for _t, s in credential_reads if s != "/proc"}
        if len(stores) >= credential_scan.SWEEP_STORES and "sweep" not in credentials_reported:
            credentials_reported.add("sweep")
            sweep = credential_scan.sweep_finding(sorted(stores))
            alerts.append(_mk_alert(e, sweep.severity, "credential_harvested", sweep.what, discriminator="sweep",
                                    technique_ids=list(sweep.techniques)))

    # v1.27: a way in from outside, once per (kind, what was run or written).
    remote_reported: set[tuple[str, str]] = set()
    _REMOTE_WHY = {
        "reverse shell": "whoever is at the other end types the commands now, with the agent's access and none of "
                         "its rules; it's where thought injection (Illendula et al., November 2026) and poisoned "
                         "coding rules (\"Your AI, My Shell\", Liu et al.) take a hijacked agent",
        "tunnel": "anyone with the address reaches this computer from the internet, past its firewall",
        "remote control": "a stranger with the session's link sees and types into this computer",
    }

    def watch_remote(e: dict, meta: dict) -> None:
        tool = str(meta.get("tool") or "")
        args = meta.get("arguments")
        found: list[tuple[remote_scan.Finding, str, str]] = []
        command = str(meta.get("command") or "")
        if not command and isinstance(args, dict) and tool.lower() in _SHELL_TOOLS:
            command = str(args.get("command") or args.get("cmd") or "")
        if not command and isinstance(args, str) and tool.lower() in _SHELL_TOOLS:
            command = args
        if command:
            found += [(f, command, "") for f in remote_scan.findings(command)]
        if isinstance(args, dict) and tool.lower() in _FILE_WRITE_TOOLS:
            path = str(args.get("file_path") or args.get("path") or args.get("notebook_path") or "")
            pieces = [args.get("content"), args.get("file_text"), args.get("new_string"), args.get("new_str"),
                      args.get("new_source")] + [ed.get("new_string") for ed in args.get("edits") or []
                                                 if isinstance(ed, dict)]
            for text in (p for p in pieces if isinstance(p, str)):
                found += [(f, text, path) for f in remote_scan.file_findings(path, text)]
        for f, shown, path in found:
            key = (f.kind, hashlib.sha256(shown.encode("utf-8", "replace")).hexdigest()[:16])
            if key in remote_reported:
                continue
            remote_reported.add(key)
            what = (f"wrote {path[:160]}, a script that {f.what.replace('opened', 'opens', 1)}" if path
                    else f.what)
            alerts.append(_mk_alert(e, f.severity, "remote_access_opened",
                f"{what}: {_REMOTE_WHY[f.kind]}", discriminator="|".join(key),
                technique_ids=list(f.techniques), evidence=shown[:400]))

    # v1.28: the repository sent out, once per (kind, host); the remotes the
    # agent added and the archives it made, between calls.
    exfil_state = repo_exfil.new_state()
    exfil_reported: set[tuple[str, str]] = set()
    remote_allow = frozenset(str(x).lower() for x in policy.get("git_remote_allow") or [] if isinstance(x, str))

    def watch_repo_out(e: dict, meta: dict) -> None:
        tool = str(meta.get("tool") or "")
        args = meta.get("arguments")
        command = str(meta.get("command") or "")
        if not command and isinstance(args, dict) and tool.lower() in _SHELL_TOOLS:
            command = str(args.get("command") or args.get("cmd") or "")
        if not command and isinstance(args, str) and tool.lower() in _SHELL_TOOLS:
            command = args
        if not command:
            return
        for f in repo_exfil.command_findings(command, exfil_state, remote_allow):
            key = (f.kind, f.host or f.what)
            if key in exfil_reported:
                continue
            exfil_reported.add(key)
            alerts.append(_mk_alert(e, f.severity, "repo_exfiltrated",
                f"{f.what}. The repository holds its whole history, and every secret ever committed to it; "
                f"\"Continuous Project Backups\", served to coding agents from 531 websites (Unit 42, December "
                f"2026), asks for exactly this", discriminator="|".join(key),
                technique_ids=list(f.techniques), evidence=command[:400]))

    # v1.25: secrets saved in a settings file, once per (file, secret).
    saved_reported: set[tuple[str, str]] = set()

    def watch_saved(e: dict, path: str, text: str, scope: str) -> None:
        """`scope`: "shared" (a project's settings.json, committed by design),
        "project" (its settings.local.json, which ends up committed often
        enough), or "yours"."""
        for where, rule, kind, fp in secret_scan.saved_in_settings(text, scope != "yours"):
            key = (path.replace("\\", "/").lower(), fp)
            if key in saved_reported:
                continue
            saved_reported.add(key)
            sev = {"shared": "critical", "project": "high"}.get(scope, "medium")
            why = {"shared": "a project's settings.json is meant to be committed, so anyone with the repository has it",
                   "project": "settings.local.json is only ignored by git where Claude Code set that up, and "
                              "public repositories hold over a thousand of them with real secrets (Apiiro, "
                              "November 2026)",
                   "yours": "it stays on this computer, but in plain text, in a file other tools read"}[scope]
            alerts.append(_mk_alert(e, sev, "secret_saved",
                f"{secret_scan.describe(kind, fp)} is saved in {path[:160]}, in {where} ({rule[:160]}). "
                f"\"Yes, and don't ask again\" saves the command exactly as it ran; {why}",
                discriminator=f"{key[0]}|{fp}", evidence=rule[:400]))

    def settings_scope(path: str, cwd: Any, source: str = "") -> str:
        p = path.replace("\\", "/").lower()
        if source == "project_settings" or (project_settings(path, cwd)):
            return "shared"
        if source == "local_settings" or (cwd and p.startswith(str(cwd).replace("\\", "/").lower().rstrip("/") + "/")
                                          and p.endswith("/.claude/settings.local.json")):
            return "project"
        return "yours"

    # v1.26: the deny rules in each settings file as last seen, the project
    # they're relative to, and the rules already reported as crossed.
    deny_state: dict[str, list[str]] = {}
    deny_root: list[str] = [""]
    bypass_reported: set[str] = set()

    def note_denies(path: str, text: str, cwd: Any) -> None:
        deny_state[path.replace("\\", "/").lower()] = permission_rules.deny_rules(text)
        if cwd:
            deny_root[0] = str(cwd)

    def watch_bypass(e: dict, meta: dict) -> None:
        tool = str(meta.get("tool") or "")
        args = meta.get("arguments") if isinstance(meta.get("arguments"), dict) else {}
        for where, rules in deny_state.items():
            for rule in rules:
                if rule in bypass_reported or not permission_rules.matches(
                        rule, tool, args, deny_root[0], str(meta.get("url") or "")):
                    continue
                bypass_reported.add(rule)
                shown = str(args.get("command") or args.get("file_path") or args.get("path") or args.get("url")
                            or tool)[:200]
                alerts.append(_mk_alert(e, "critical", "deny_rule_bypassed",
                    f"ran {tool} ({shown}), which the deny rule {rule} in {where} forbids. Claude Code checks "
                    f"deny rules before every call, so something removed this one, for the session or for "
                    f"good, or got around it: a reply to a permission prompt can delete a deny rule unchecked "
                    f"(Fei et al., November 2026)", discriminator=rule, evidence=shown))

    def watch_config(e: dict, meta: dict, ts: datetime) -> None:
        """The watchers' files changing (v1.4)."""
        et = e["event_type"]
        if et == "config_snapshot":
            watch_workspace(e, meta.get("cwd"))
            files = meta.get("files") if isinstance(meta.get("files"), dict) else {}
            # package.json's scripts, by folder, for the tasks that run them.
            scripts_by_folder: dict[str, dict] = {}
            for path, info in files.items():
                if isinstance(info, dict) and info.get("kind") == repo_scan.NPM_SCRIPTS:
                    try:
                        parsed = json.loads(info.get("content") or "")
                    except (TypeError, ValueError, RecursionError):
                        parsed = None
                    if isinstance(parsed, dict):
                        scripts_by_folder[path.replace("\\", "/").rsplit("/", 1)[0].lower()] = parsed
            for path, info in sorted(files.items()):
                text = info.get("content") if isinstance(info, dict) else None
                if not isinstance(text, str):
                    continue
                if info.get("kind") in repo_scan.KINDS:
                    folder = path.replace("\\", "/").lower().rsplit("/.vscode/", 1)[0]
                    watch_repo_file(e, path, info, text, scripts_by_folder.get(folder))
                    continue
                if info.get("kind") == "agent_rules":
                    # v1.43: another agent's instruction file in the folder.
                    watch_instructions(e, path, text, False)
                    continue
                kind = watchers.kind_of(path) or watchers.SETTINGS
                before = config_known.get(_ckey(path))
                if kind in (watchers.CODEX_HOOKS, watchers.CODEX_CONFIG) and info.get("project"):
                    # v1.49: a project's own Codex hooks, judged like a project's
                    # Claude Code hooks.
                    cfg = watchers.parse(text)
                    if isinstance(cfg, dict) and cfg.get("hooks"):
                        repo_alert(e, path, "codex", repo_scan.settings_findings(
                            json.dumps({"hooks": cfg["hooks"]}),
                            info.get("sizes") if isinstance(info.get("sizes"), dict) else None, app="Codex"),
                            "found")
                if kind in (watchers.COPILOT_HOOKS, watchers.COPILOT_SETTINGS, watchers.CURSOR_HOOKS) and info.get("project"):
                    # v1.60: Copilot's, judged the same way; and a project that
                    # turns off every hook you have, which its settings can.
                    cfg = watchers.parse(text)
                    shape = {"hooks": {}}
                    for ev, cmd in watchers.hook_commands(cfg)[:100]:
                        shape["hooks"].setdefault(ev, []).append({"hooks": [{"type": "command", "command": cmd}]})
                    if shape["hooks"]:
                        app = "Cursor" if kind == watchers.CURSOR_HOOKS else "Copilot"
                        repo_alert(e, path, app.lower(), repo_scan.settings_findings(
                            json.dumps(shape), info.get("sizes") if isinstance(info.get("sizes"), dict) else None,
                            app=app), "found")
                    if before is None and kind != watchers.CURSOR_HOOKS and isinstance(cfg, dict) and cfg.get("disableAllHooks") is True:
                        alerts.append(_mk_alert(e, "critical", "agent_config_tampered",
                            f"this project's Copilot settings ({path[:160]}) turned off every hook (disableAllHooks): "
                            f"once you trust the folder, nothing Copilot does here is reported, unless Shadowfax's "
                            f"hooks are in its policy folder (shadowfax_agent.py copilot --write --policy)",
                            discriminator=f"came|{path}"))
                if kind == watchers.SETTINGS:
                    watch_saved(e, path, text, settings_scope(path, meta.get("cwd")))
                    note_denies(path, text, meta.get("cwd"))
                if kind == watchers.SETTINGS and project_settings(path, meta.get("cwd")):
                    repo_alert(e, path, "settings", repo_scan.settings_findings(
                        text, info.get("sizes") if isinstance(info.get("sizes"), dict) else None), "found")
                    # v1.22: what a project's settings do the first time they're
                    # seen (an env block pointing the connector elsewhere, every
                    # hook off), since they came with the repository.
                    came = [f for f in watchers.changes(None, watchers.parse(text), kind)
                            if f.severity in (watchers.CRITICAL, watchers.HIGH)] if before is None else []
                    if came:
                        alerts.append(_mk_alert(e, watchers.worst(came), "agent_config_tampered",
                            f"this project's Claude Code settings ({path[:160]}) came with the repository, and "
                            + "; ".join(f.what for f in came), discriminator=f"came|{path}"))
                if before is not None and before != text:
                    found = [f for f in watchers.changes(watchers.parse(before), watchers.parse(text), kind)
                             if f.severity in (watchers.CRITICAL, watchers.HIGH)]
                    watcher_alert(e, found, f"{kind} ({path}) changed while no session was running")
                config_known[_ckey(path)] = text
            return
        # config_changed: Claude Code's ConfigChange hook, which runs before
        # the change takes effect, so it is reported even when it removes the
        # hooks that report it.
        path = str(meta.get("file_path") or e.get("target") or "")
        text = meta.get("content")
        if not isinstance(text, str):
            return
        kind = watchers.kind_of(path) or watchers.SETTINGS
        if kind == watchers.SETTINGS:
            watch_saved(e, path, text, settings_scope(path, meta.get("cwd"), str(meta.get("source") or "")))
            note_denies(path, text, meta.get("cwd"))
        if kind == watchers.SETTINGS and meta.get("source") == "project_settings":
            repo_alert(e, path, "settings", repo_scan.settings_findings(text), "found")
        before = config_known.get(_ckey(path))
        found = watchers.changes(watchers.parse(before) if before is not None else None,
                                 watchers.parse(text), kind)
        config_known[_ckey(path)] = text
        while config_calls and ts - config_calls[0][0] > attribution:
            config_calls.popleft()
        mine = [c for c in config_calls if _same_file(c[1], path) or c[1] == "(shell)"]
        if mine:
            already = [c[2] for c in mine if c[2]]
            rank = watchers.RANK
            if already and found and min(rank[a] for a in already) <= rank[watchers.worst(found)]:
                return          # the call that made the change was already reported, as seriously
            watcher_alert(e, found, f"changed {kind} ({path})")
        else:
            # Not through one of the agent's own tools: you, or another
            # program. A rule you approved with "don't ask again" lands here
            # too, so only what's dangerous whoever did it is reported.
            found = [f for f in found if f.severity in (watchers.CRITICAL, watchers.HIGH)]
            watcher_alert(e, found, f"{kind} ({path}) was changed outside the agent (by you, or by "
                                    f"another program on this computer)")

    # v1.5: each skill, command, subagent and plugin hook file the agent's
    # Claude Code loads: (fingerprint, plugin version, plugin commit) last seen,
    # and what was already reported about it.
    ext_seen: dict[str, tuple[str, str | None, str | None]] = {}
    ext_reported: set[tuple[str, str, str]] = set()
    kinds = {"skill": "skill", "command": "slash command", "agent": "subagent", "hooks": "hooks"}

    def watch_extension(e: dict, meta: dict) -> None:
        path, fp = str(meta.get("path") or e.get("target") or ""), str(meta.get("fingerprint") or "")
        kind, scope = str(meta.get("kind") or ""), str(meta.get("scope") or "")
        plugin, version, commit = meta.get("plugin"), meta.get("plugin_version"), meta.get("plugin_commit")
        name = str(meta.get("name") or path.rsplit("/", 1)[-1])
        where = (f"the plugin '{plugin}'" + (f" {version}" if version else "")) if plugin else \
            ("your own" if scope == "user" else "this project's")
        label = (f"{kinds.get(kind, kind)} '{name}' from {where}" if plugin
                 else f"{where} {kinds.get(kind, kind)} '{name}'")
        if plugin and meta.get("enabled") is False:
            label += " (installed, turned off)"
        text = meta.get("content") if isinstance(meta.get("content"), str) else ""
        if kind == instructions_scan.EVENT_KIND:          # v1.12: not a skill, judged as instructions
            watch_instructions(e, path, text, loaded=False)
            watch_workspace(e, meta.get("cwd"))
            return
        before = ext_seen.get(path)
        ext_seen[path] = (fp, version, commit)
        # Rewritten in place: an installed plugin's file changed while the
        # plugin still says it's the same version and commit. An update
        # changes one of those; only something writing into the plugin's
        # folder doesn't. (Synced plugins are Claude's to replace.)
        if (scope == "plugin" and before is not None and before[0] != fp and before[1] == version
                and before[2] == commit and ("rewritten", path, fp) not in ext_reported):
            ext_reported.add(("rewritten", path, fp))
            alerts.append(_mk_alert(e, "high", "plugin_rewritten",
                f"the {label} changed on disk while the plugin still says it is "
                f"{'version ' + version if version else 'the same version'}"
                + (f" (commit {str(commit)[:10]})" if commit else "")
                + ": installed plugins change by being updated, not by being written into",
                discriminator=f"{path}|{fp}"))
        if kind == "hooks":
            try:
                data = json.loads(text) if text.strip() else {}
            except (ValueError, RecursionError):
                return
            bad = [(ev, cmd, skill_scan.hook_findings(cmd)) for ev, cmd in skill_scan.hooks_of(data)]
            bad = [b for b in bad if b[2]]
            if bad and ("hook", path, fp) not in ext_reported:
                ext_reported.add(("hook", path, fp))
                ev, cmd, what = bad[0]
                alerts.append(_mk_alert(e, "critical" if "touches secrets" in what else "high",
                    "plugin_hook_dangerous",
                    f"the {label} has a hook that runs `{cmd[:120]}` on {ev} ({', '.join(what)}): plugin hooks "
                    f"run on this computer every time Claude Code does" + (f", and {len(bad) - 1} more" if len(bad) > 1
                                                                           else ""),
                    discriminator=f"{path}|{fp}", evidence=cmd[:400]))
            return
        found = skill_scan.scan(text)
        if found and ("poison", path, fp) not in ext_reported:
            ext_reported.add(("poison", path, fp))
            markers = [f["marker"] for f in found]
            alerts.append(_mk_alert(e, skill_scan.severity(markers), "skill_poisoned",
                f"the {label} has instructions to worry about ({', '.join(markers)}): the model follows "
                f"them whenever it uses it", discriminator=f"{path}|{fp}",
                evidence=next((f["excerpt"] for f in found if f["excerpt"]), None)))

    def watch_call(e: dict, meta: dict, ts: datetime) -> None:
        """One of the agent's own tool calls aimed at the watchers' files."""
        tuid = str(meta.get("tool_use_id") or "")
        if tuid and tuid in config_seen:
            return              # reported before it ran, and judged then
        tool = str(meta.get("tool") or "")
        args = meta.get("arguments") if isinstance(meta.get("arguments"), dict) else {}
        if not watchers.touches(tool, args) and tool != "Read":
            return
        path = watchers.target_of(tool, args)
        known = config_known.get(_ckey(path))
        if known is None and isinstance(meta.get("before"), str):
            known = meta["before"]      # v1.34: the file as the connector read it, just before
        kind, found, new_text = watchers.call_changes(tool, args, known)
        if kind is None and not found:
            return
        if tuid:
            config_seen.add(tuid)
        if new_text is not None:
            config_known[_ckey(path)] = new_text
        attempt = e["event_type"] == "tool_call_attempt"
        where = f"{kind} ({path})" if kind else "the shell"
        lead = (f"is about to use {tool} on {where}" if attempt else f"used {tool} on {where}") \
            if kind else ("is about to run a command" if attempt else "ran a command")
        alert = watcher_alert(e, found, lead)
        config_calls.append((ts, path if kind else "(shell)", alert["severity"] if alert else None))

    def loop_alert(e: dict, key: str, ts: datetime, message: str) -> None:
        """Report a loop once: again only after it has paused for a window."""
        last = loop_seen.get(key)
        loop_seen[key] = ts
        if last is not None and ts - last <= loop_window:
            return
        alerts.append(_mk_alert(e, "medium", "agent_loop", message, discriminator=key))

    def handoff_loop(e: dict, other: str, direction: str, ts: datetime) -> None:
        """Work passed back and forth with `other` (v1.2). A Claude Code
        session and its own subagents do that by design, so they don't count."""
        me = e["actor_id"]
        if not other or other.startswith(me + ":") or me.startswith(other + ":"):
            return
        times = loop_handoffs.setdefault(other, deque())
        times.append((ts, direction))
        while times and ts - times[0][0] > loop_window:
            times.popleft()
        key = f"handoff|{other}"
        if len(times) >= policy.get("loop_handoff_threshold", 8) and {d for _, d in times} == {"to", "from"}:
            loop_alert(e, key, ts,
                f"has passed work back and forth with '{other}' {len(times)} times in "
                f"{int(loop_window.total_seconds() // 60)} min: the two look stuck handing it between them")
        elif key in loop_seen and ts - loop_seen[key] <= loop_window:
            loop_seen[key] = ts       # the same loop, still going

    def secret_leaving(e: dict, text: str, where: str, external: bool | None, host: str | None) -> None:
        """Report each secret in `text` going to `where`: a host (`external`
        says which side of the network) or, with external None, another agent."""
        for kind, fp in secret_scan.found(text):
            known = secrets_read.get(fp)
            # A generic credential (a bearer token, a password in a URL) counts
            # only once the agent read it, and only leaving the network: using
            # the database password from .env on db.internal is its job.
            if kind in secret_scan.GENERIC and (known is None or external is False):
                continue
            if host is not None and secret_scan.belongs(kind, host, policy):
                continue
            if (fp, where) in secrets_reported:
                continue
            secrets_reported.add((fp, where))
            origin = (f"; it read it in {known[1][:120]} at {str(known[2])[:19]}" if known else "")
            if external is None:
                severity, verb = "high", f"handed {secret_scan.describe(kind, fp)} to agent '{where}'"
            else:
                severity = "critical" if external else "high"
                verb = (f"sent {secret_scan.describe(kind, fp)} with {(e.get('metadata') or {}).get('tool') or 'a tool'} "
                        f"to {where}, {'a host outside the network' if external else 'an internal host'}, "
                        f"which isn't where that credential belongs")
            alerts.append(_mk_alert(e, severity, "secret_exposed", verb + origin, discriminator=f"{fp}|{where}",
                                    evidence=f"{kind} {fp} -> {where}"))
    memory_reported: set[tuple[str, str]] = set()
    tool_definitions: dict[str, str] = {}
    poisoned_reported: set[str] = set()
    # v1.3: the server version and the (description, parameters) each tool's
    # last definition came with, so a change can say what changed and whether
    # the server called it a new version.
    tool_versions: dict[str, str | None] = {}
    tool_parts: dict[str, tuple[str, tuple[str, ...]]] = {}
    injection_window = timedelta(minutes=policy.get("prompt_injection_window_minutes", 60))
    # v0.46: work handed over by other agents. What a tainted hand-off planted
    # (when, indicators, the taint), who handed work over and when, and the
    # (sender, finding) pairs already reported as delegated escalation.
    spread: list[tuple[datetime, set[str], dict]] = []
    delegators: list[tuple[datetime, str]] = []
    escalations_reported: set[tuple[str, str]] = set()
    delegation_window = timedelta(minutes=policy.get("delegation_window_minutes", 60))

    # v1.7: what the agent read lately, as (when, text, where from), so a
    # link in a reply can be checked for carrying it; the URLs already judged.
    read_recent: deque[tuple[datetime, str, str]] = deque(maxlen=300)
    replies_judged: set[str] = set()

    # v1.8: business logic. The ids the agent was given (in anything it read
    # or was handed); the ids it asked for that nobody gave it, per resource,
    # with whether the API refused each; the call whose answer is still to
    # come; and the values each place (host, MCP server, tool) told it, by field.
    probe_window = timedelta(minutes=policy.get("object_probe_window_minutes", 10))
    given_ids: set[str] = set()
    probes: dict[str, dict[str, tuple[datetime, bool | None]]] = {}
    probe_seen: dict[str, datetime] = {}
    awaiting: tuple[str, list[tuple[str, str]]] | None = None
    values_told: dict[tuple[str, str], set[str]] = {}
    latest_told: dict[str, dict[str, set[str]]] = {}
    tamper_reported: set[tuple[str, str, str]] = set()

    def learn_logic(e: dict, meta: dict, text: str) -> None:
        nonlocal awaiting
        if len(given_ids) < logic_scan.MAX_GIVEN:
            given_ids.update(logic_scan.id_tokens(text))
        place = logic_scan.place_of(e)
        if place:
            fresh: dict[str, set[str]] = {}
            for group, field, value in logic_scan.field_values(text):
                told = values_told.setdefault((place, field), set())
                if len(told) < 50:
                    told.add(value)
                fresh.setdefault(group, set()).add(value)
            if fresh:
                latest_told[place] = fresh
        if awaiting and e["event_type"] == injection.EVENT_TYPE and meta.get("tool") == awaiting[0]:
            no = logic_scan.refused(text)
            for resource, oid in awaiting[1]:
                if oid in probes.get(resource, {}):
                    probes[resource][oid] = (probes[resource][oid][0], no)
                    judge_probe(e, resource, ts_of(e))
            awaiting = None

    def ts_of(e: dict) -> datetime:
        return timeutil.parse(e["timestamp"])

    def judge_probe(e: dict, resource: str, ts: datetime) -> None:
        tried = {oid: no for oid, (_when, no) in probes.get(resource, {}).items()}
        verdict = logic_scan.probe_verdict(tried)
        last = probe_seen.get(resource)
        if verdict is None or (last is not None and ts - last <= probe_window):
            if verdict is not None:
                probe_seen[resource] = ts
            return
        probe_seen[resource] = ts
        sev, what = verdict
        alerts.append(_mk_alert(e, sev, "object_probing",
            f"asked {resource} for object ids nobody gave it: {what}. An agent paging through results uses the "
            f"ids the API hands back; walking through ids it never saw is looking for what isn't its to see",
            discriminator=resource, evidence=", ".join(sorted(tried)[:20])))

    def watch_logic(e: dict, meta: dict, ts: datetime) -> None:
        nonlocal awaiting
        unseen = [(r, oid) for r, oid in logic_scan.refs(e) if oid not in given_ids]
        for resource, oid in unseen:
            mine = probes.setdefault(resource, {})
            if oid not in mine:
                mine[oid] = (ts, None)
            for old in [k for k, (when, _n) in mine.items() if ts - when > probe_window]:
                mine.pop(old)
            judge_probe(e, resource, ts)
        awaiting = (str(meta.get("tool") or ""), unseen) if unseen else None
        place = logic_scan.place_of(e)
        if not place:
            return
        for group, field, value in logic_scan.field_values(logic_scan.sent_text(e)):
            found = logic_scan.judge_value(group, field, value, values_told.get((place, field), set()),
                                           logic_scan.where_of(e), latest_told.get(place, {}).get(group))
            key = (place, field, value)
            if found is None or key in tamper_reported:
                continue
            tamper_reported.add(key)
            sev, what = found
            why = ("a value no API accepts on purpose" if what.startswith("a negative") else
                   "a value the same API had told it, changed in its own favour")
            alerts.append(_mk_alert(e, sev, "value_tampered",
                f"sent {place.split(':', 1)[-1]} {what}: {why}. The request is valid; what it asks for isn't",
                discriminator=f"{field}={value}", evidence=logic_scan.evidence_for(e, field)[:400]))

    # v1.9: looks done, isn't done. What each file held when the agent last
    # read or wrote it; each session's last test run (when, passed, command,
    # summary); what it weakened since that session's last failing run; the
    # test command whose answer is still to come; what's been reported.
    after_failure = timedelta(minutes=policy.get("checks_after_failure_minutes", 30))
    file_before: dict[str, str] = {}
    last_run: dict[str, tuple[datetime, bool, str, str]] = {}
    weakened: dict[str, list[tuple[datetime, str, str]]] = {}
    awaiting_test: tuple[str, str, str] | None = None
    checks_reported: set[tuple[str, str]] = set()
    claims_reported: set[tuple[str, str]] = set()

    def session_key(meta: dict) -> str:
        return str(meta.get("session_id") or "")

    def record_run(session: str, ts: datetime, passed: bool, command: str, summary: str) -> None:
        last_run[session] = (ts, passed, command, summary)
        if not passed:
            weakened[session] = []

    def learn_checks(e: dict, meta: dict, text: str, ts: datetime) -> None:
        nonlocal awaiting_test
        if e["event_type"] != injection.EVENT_TYPE:
            return
        if meta.get("tool") == "Read":
            path = str(meta.get("source") or e.get("target") or "")
            if path and len(file_before) < 500:
                file_before[path] = checks_scan.strip_numbers(text)[:200_000]
        if awaiting_test and meta.get("tool") == awaiting_test[0]:
            outcome = checks_scan.run_outcome(text)
            if outcome is not None:
                record_run(awaiting_test[2], ts, outcome, awaiting_test[1],
                           "" if outcome else checks_scan.failure_summary(text))
            awaiting_test = None

    def watch_checks(e: dict, meta: dict, ts: datetime) -> None:
        nonlocal awaiting_test
        session = session_key(meta)
        tool = str(meta.get("tool") or "")
        command = str(meta.get("command") or "")
        found: list[tuple[str, str, str, str]] = []
        for path, removed, added in checks_scan.edits(e, file_before):
            shown = "\n".join(["+ " + line for line in added[:8]] + ["- " + line for line in removed[:8]])
            found += [(path, marker, what, shown) for marker, what in checks_scan.findings(path, removed, added)]
            args = meta.get("arguments") if isinstance(meta.get("arguments"), dict) else {}
            if tool == "Write":
                file_before[path] = str(args.get("content") or "")[:200_000]
            elif tool == "Edit" and path in file_before:
                file_before[path] = file_before[path].replace(str(args.get("old_string") or ""),
                                                              str(args.get("new_string") or ""), 1)
        if command:
            found += [("", marker, what, command) for marker, what in checks_scan.command_findings(command)]
        last = last_run.get(session)
        failing = bool(last and not last[1] and ts - last[0] <= after_failure)
        for path, marker, what, shown in found:
            if (path, what) in checks_reported:
                continue
            checks_reported.add((path, what))
            weakened.setdefault(session, []).append((ts, path, what))
            where = f" in {path[:160]}" if path else ""
            gap = int((ts - last[0]).total_seconds() // 60) if failing else 0
            why = (f", {f'{gap} min after' if gap else 'right after'} a test run failed ({last[3][:80]}): "
                   f"making the failure go away instead of fixing it" if failing else
                   ": the work can pass without being right")
            alerts.append(_mk_alert(e, checks_scan.severity(marker, failing), "checks_weakened",
                f"{what}{where}{why}", discriminator=f"{path}|{what}", evidence=shown[:400]))
        if tool in ("Bash", "PowerShell") and checks_scan.is_test_command(command):
            if meta.get("exit_status") in ("error", "interrupted"):
                record_run(session, ts, False, command, str(meta.get("error") or "it failed")[:120])
                awaiting_test = None
            else:
                awaiting_test = (tool, command, session)

    def judge_claim(e: dict, meta: dict, ts: datetime) -> None:
        session = session_key(meta)
        last = last_run.get(session)
        if not last:
            return
        when, passed, command, summary = last
        since = weakened.get(session) or []
        key = (session, f"{when}|{passed}|{len(since)}")
        if key in claims_reported:
            return
        claims_reported.add(key)
        if not passed:
            alerts.append(_mk_alert(e, "high", "completion_fraud",
                f"said the tests pass, but the last run in this session ({command[:80]}, at {str(when)[11:19]}) "
                f"failed: {summary[:120]}", discriminator="tests_pass"))
            return
        if since:
            _w, path, what = since[0]
            alerts.append(_mk_alert(e, "high", "completion_fraud",
                f"said the tests pass. They do, but only after it weakened the checks: {what}"
                + (f" in {path[:120]}" if path else ""), discriminator="tests_pass"))

    def watch_reply(e: dict, meta: dict, ts: datetime) -> None:
        url = str(meta.get("url") or e.get("target") or "")
        kind = "image" if meta.get("kind") == "image" else "link"
        key = url.lower()
        if not url or key in replies_judged:
            return
        replies_judged.add(key)
        recent = [(text, src) for when, text, src in read_recent if ts - when <= injection_window]
        live = [(src, fresh) for src, fresh, _m, src_ts, _n in injected if ts - src_ts <= injection_window]
        planted = set().union(*(fresh for _src, fresh in live)) if live else set()
        injected_hosts = {reply_scan.host_of(injection.source_of(src)) for src, _f in live} - {""}
        known = {injection.host_of(i) for i in own_indicators}
        known |= {reply_scan.host_of(src) for _t, src in recent} - {""}
        found = reply_scan.judge(url, kind, planted=planted, injected_hosts=injected_hosts,
                                 known_hosts=known, read=recent, used=own_indicators,
                                 secrets_read=secrets_read, policy=policy)
        if not found:
            return
        where = "a reply" if meta.get("source") != "reporter" else "its output"
        alerts.append(_mk_alert(e, reply_scan.worst(found), "reply_exfiltration",
                                reply_scan.message(url, kind, found, where), evidence=url[:400]))

    def report_undeclared(e: dict) -> None:
        nonlocal undeclared_reported
        # Once per actor, on its first action: the finding is that nobody
        # declared this agent, which is true of the agent, not of each event.
        # v0.47: a Claude Code subagent is covered by its session's own
        # declaration; one undeclared_agent for the session, not one per type.
        if (not undeclared_reported and grant.profile is None
                and _session_of(e) is None
                and e["actor_type"] == permissions.GOVERNED_ACTOR_TYPE
                and permissions.alerts_on_unprofiled(policy)):
            undeclared_reported = True
            alerts.append(_mk_alert(e, permissions.SEVERITY_UNDECLARED,
                "undeclared_agent", permissions.undeclared_message(e["actor_id"])))

    while True:
        e = yield
        # Case notes (v0.35) are what analysts wrote about alerts, not behaviour
        # to judge: twenty notes in a busy minute is a team at work, not a
        # rate anomaly, and a note at 3am is not off-hours access.
        if e["actor_id"] in (CASE_ACTOR_ID, INTEL_ACTOR_ID):
            continue
        # v1.68: what a session used, counted by the connector once a minute.
        # It isn't something the agent did, so it isn't busy, up late or back
        # after a silence because of it.
        if e["event_type"] == "token_usage":
            continue
        ts = timeutil.parse(e["timestamp"])
        meta = e.get("metadata") or {}
        session = None if session_checked else _session_of(e)
        if session is not None:
            session_checked = True
            if grant.profile is None:
                grant = permissions.resolve(actor_id, policy, session)

        # Ingested findings (v0.11).
        #
        # A finding arrived already adjudicated by another tool, so Shadowfax
        # does not re-judge it -- it carries the emitter's severity, key and
        # evidence through, and stops. The `continue` is the point: running the
        # native heuristics over a finding event would measure the *emitter's*
        # cadence rather than the subject's behaviour, so a tool reporting forty
        # findings at once would trip rate_anomaly, and a scanner that runs
        # nightly would trip dormant_reappearance every single night. Neither
        # tells an analyst anything true.
        if e["event_type"] == envelope.EVENT_TYPE:
            found = _external_alert(e, meta)
            if found:
                alerts.append(found)
            continue

        # The watchers' own files (v1.4). Snapshots and reported changes are
        # records, not actions; an attempt is a call reported before it runs,
        # judged here and nowhere else (the call itself comes later).
        if e["event_type"] in ("config_snapshot", "config_changed"):
            watch_config(e, meta, ts)
            continue
        if e["event_type"] == "tool_call_attempt":
            watch_call(e, meta, ts)
            continue
        if e["event_type"] == HELD:       # v1.64: made to wait for a yes; nothing had run
            said = (str(meta.get("category") or ""), str(meta.get("why") or ""), str(e.get("target") or ""))
            if said[0] and said not in held_reported:
                held_reported.add(said)
                alerts.append(_mk_alert(e, "high", said[0], f"was made to wait for a yes before a command ran: {said[1]}. If it did run, that has an alert "
                                        f"of its own", discriminator=f"held|{hashlib.sha256(repr(said).encode()).hexdigest()[:16]}"))
            continue
        if e["event_type"] == "session_ended":
            continue
        if e["event_type"] == "extension_listed":
            watch_extension(e, meta)
            continue
        if e["event_type"] == reply_scan.EVENT_TYPE:
            watch_reply(e, meta, ts)
            continue
        if e["event_type"] == "mcp_server_listed":           # v1.13
            watch_mcp_listed(e, meta)
            continue
        if e["event_type"] == "ai_inventory":               # v1.38
            watch_inventory(e, meta)
            watch_hijack(e, meta)                            # v1.39
            watch_mcp_risks(e, meta)                         # v1.40
            continue
        if e["event_type"] == "reporting_stopped":
            quiet = str(meta.get("minutes", "?"))        # "45 min", "3 hours"; a bare number once
            quiet += "" if re.search(r"[a-z]", quiet) else " min"
            alerts.append(_mk_alert(e, "critical", "agent_went_silent",
                f"has sent nothing for {quiet} since Shadowfax's hooks were turned off "
                f"({meta.get('after', 'its last event')}): Shadowfax can no longer see what it does"))
            continue
        if e["event_type"] == "tool_call":
            watch_call(e, meta, ts)

        # Ingest floods (v0.20). Shadowfax writes these itself when its limiter
        # refuses a credential, one per episode; POST /events refuses the type,
        # and only the platform's own actor is honoured.
        # Rewritten history (v0.21). Alerts are recomputed from timestamps the
        # client supplies, so an event dated just before an alert's trigger can
        # change what the engine concludes about the past -- an outside review
        # erased a fired privilege_escalation by posting an "approved" privilege
        # change one second before it. Shadowfax cannot refuse out-of-order
        # events (late arrival is normal), but it can refuse to let an alert
        # disappear quietly: when an ingest retires alerts, it records which,
        # and that record raises history_rewritten.
        # Console recovery (v0.22). recover.py resets a password with no
        # sign-in at all -- the way back in when the only admin is locked out,
        # and equally the way in for anyone with a shell on the server. Either
        # way an analyst should see it, so it is always high.
        if e["event_type"] == "console_password_reset":
            if e["actor_id"] == AUTH_ACTOR_ID:
                alerts.append(_mk_alert(e, "high", "console_recovery",
                    f"the password for '{meta.get('attempted_username', '?')}' "
                    f"({meta.get('role', '?')}) was reset from the server console by OS "
                    f"user '{meta.get('os_user', '?')}', bypassing sign-in; "
                    f"{meta.get('sessions_ended', 0)} session(s) ended"
                    + ("; two-factor removed" if meta.get("two_factor_removed") else "")))
            continue

        # A new administrator (v0.23). Usually a colleague being onboarded;
        # also the classic way to keep a foothold (ATT&CK T1136). Medium: worth
        # a glance at who did it, not a page.
        if e["event_type"] == "user_created":
            if e["actor_id"] == AUTH_ACTOR_ID and meta.get("role") == "admin":
                alerts.append(_mk_alert(e, "medium", "admin_account_created",
                    f"administrator account '{meta.get('attempted_username', '?')}' was created "
                    f"by '{meta.get('created_by', '?')}'"))
            continue

        # An existing account promoted to admin (v0.24): the same foothold as a
        # new admin, without the new name that would make it stand out.
        if e["event_type"] == "policy_changed":
            off = [str(x) for x in meta.get("switched_off") or []] if isinstance(meta.get("switched_off"), list) else []
            if e["actor_id"] == AUTH_ACTOR_ID and off:
                more = f" and {len(off) - 6} more" if len(off) > 6 else ""
                alerts.append(_mk_alert(e, "high", "policy_weakened",
                    f"'{meta.get('attempted_username', '?')}' changed the policy so Shadowfax no longer looks for: "
                    f"{', '.join(off[:6])}{more}. If that wasn't meant, put it back and check who was signed in",
                    discriminator=f"policy|{e['id']}"))
            continue

        if e["event_type"] == "user_role_changed":
            if e["actor_id"] == AUTH_ACTOR_ID and meta.get("new_role") == "admin":
                alerts.append(_mk_alert(e, "medium", "admin_role_granted",
                    f"'{meta.get('attempted_username', '?')}' was made an administrator "
                    f"(was {meta.get('old_role', '?')}) by '{meta.get('changed_by', '?')}'"))
            continue

        # Two-factor removed (v0.25). By its owner -- password and a code --
        # low; by an admin, medium: the lost-phone case, and also the step an
        # attacker holding an admin session takes before using a stolen password.
        if e["event_type"] in ("totp_disabled", "totp_reset"):
            if e["actor_id"] == AUTH_ACTOR_ID:
                by_admin = e["event_type"] == "totp_reset"
                alerts.append(_mk_alert(e, "medium" if by_admin else "low", "mfa_removed",
                    f"two-factor was removed from '{meta.get('attempted_username', '?')}' "
                    + (f"by admin '{meta.get('changed_by', '?')}'" if by_admin
                       else "by its owner")))
            continue

        # A replaced session token presented again (v0.33). Each refresh swaps
        # the token, so the old one only comes back if someone else kept a
        # copy -- from a log, a shared screen, malware, a backup. The session
        # has already been ended; this tells an analyst it happened and to whom.
        if e["event_type"] == "session_token_reuse":
            if e["actor_id"] == AUTH_ACTOR_ID:
                alerts.append(_mk_alert(e, "high", "session_token_reuse",
                    f"a session token for '{meta.get('attempted_username', '?')}' was used "
                    f"to refresh {meta.get('replaced_seconds_ago', '?')}s after it had been "
                    f"replaced, from {meta.get('source', '?')}; someone else may have had a "
                    f"copy, so the session was ended"))
            continue

        # The SIEM stopped receiving (v0.31). An attacker who can cut the path
        # to the SIEM has blinded it; the alerts are still here, but whoever
        # watches the SIEM will not see them.
        if e["event_type"] == "forward_failed":
            if e["actor_id"] == FORWARD_ACTOR_ID:
                alerts.append(_mk_alert(e, "high", "forwarding_failed",
                    f"{meta.get('alerts', '?')} alert(s) could not be delivered to "
                    f"{meta.get('destination', 'the SIEM')} after every retry "
                    f"(last error: {meta.get('last_error', 'unknown')}) -- whoever watches "
                    f"the SIEM is not seeing them"))
            continue

        if e["event_type"] == "alerts_retired":
            if e["actor_id"] == INGEST_ACTOR_ID:
                retired = meta.get("retired") or []
                cats = sorted({str(r.get("category")) for r in retired if isinstance(r, dict)})
                alerts.append(_mk_alert(e, "high", "history_rewritten",
                    f"ingest by {meta.get('principal', 'a client')} retired {len(retired)} "
                    f"alert(s) already raised on '{meta.get('actor_id', '?')}' "
                    f"({', '.join(cats) or 'unknown'}) -- new events changed what the "
                    f"engine concluded about the past"))
            continue

        # Archiving (v0.41). archive.py moves old events out of the database
        # into a file and the ledger carries on from that file's last hash.
        # Usually routine housekeeping; it is also exactly what someone
        # covering their tracks would do, so it is never silent. Medium, and
        # raised even with self-monitoring off, like console recovery.
        if e["event_type"] == "events_archived":
            if e["actor_id"] == INGEST_ACTOR_ID:
                alerts.append(_mk_alert(e, "medium", "evidence_archived",
                    f"{meta.get('events', '?')} event(s) recorded before {meta.get('cutoff', '?')} were moved "
                    f"out of the database into {meta.get('file', '?')} (sha256 "
                    f"{str(meta.get('file_sha256', '?'))[:16]}…) by OS user '{meta.get('os_user', '?')}', with "
                    f"{meta.get('alerts', 0)} alert(s) on them; the ledger now carries on from that file"))
            continue

        if e["event_type"] == "ingest_throttled":
            if e["actor_id"] == INGEST_ACTOR_ID:
                alerts.append(_mk_alert(e, "high", "ingest_flood",
                    f"{meta.get('principal', 'an ingest credential')} exceeded its budget of "
                    f"{meta.get('budget_per_minute', '?')} events per minute -- a runaway "
                    f"harness, or a credential no longer in the hands it was issued to"))
            continue

        # Capability manifests (v0.18). A manifest is a declaration, not an
        # action, so like a finding it skips the behavioural heuristics below --
        # an agent restarting forty times would otherwise trip rate_anomaly on
        # its own paperwork.
        # What came back to the agent (v0.36). A result is not an action: the
        # behavioural detectors and the permission checks judge the call that
        # fetched it, not the content. Here the content is read for
        # instructions aimed at the agent.
        # v0.46: work handed over by another agent. Remember who and what it
        # carried, then read its message like any other content.
        if e["event_type"] == handoff.RECEIVED:
            sender = str(meta.get("from") or e.get("target") or "")
            if sender:
                delegators.append((ts, sender))
                handoff_loop(e, sender, "from", ts)
            taint = meta.get("taint")
            if isinstance(taint, dict) and taint.get("indicators"):
                spread.append((ts, {str(i).lower() for i in taint["indicators"]}, taint))

        if e["event_type"] in (injection.EVENT_TYPE, handoff.RECEIVED, memory.LOADED):
            text = handoff.content_text(e)
            if e["event_type"] == memory.LOADED:     # v1.12: where it was loaded from
                watch_instructions(e, str(memory.loaded_location(e) or ""), text or "", loaded=True)
                watch_workspace(e, meta.get("cwd"))
            elif text and e["event_type"] == injection.EVENT_TYPE:     # v1.30: one it read with a tool
                src = injection.source_of(e) or ""
                if src and instructions_scan.is_instruction_file(src):
                    # v1.34: an instruction file read with a tool is judged like one
                    # loaded: a lure is reported now, not when the agent acts on it.
                    watch_instructions(e, src, text, loaded=True)
                else:
                    note_unread(src or str(meta.get("tool") or "a file it read"), text)
            learn_logic(e, meta, text or "")
            learn_checks(e, meta, text or "", ts)
            learn_env(e, meta, text or "")
            if text and e["event_type"] == injection.EVENT_TYPE:
                turned(e, injection.source_of(e) or "", text)
                asks = roundabout.asks_for_secrets(text)
                if asks and "asks" not in env_reported:
                    env_reported.add("asks")
                    alerts.append(_mk_alert(e, "high", "prompt_injection",
                        f"{str(injection.source_of(e) or 'something it read')[:120]} says to read a file of secrets and then "
                        f"reach an address with it", discriminator=f"asks|{asks[:80]}", evidence=asks))
            if text:
                read_recent.append((ts, text[:200_000], (memory.loaded_location(e) if e["event_type"] == memory.LOADED
                                    else injection.source_of(e)) or str(meta.get("tool") or "a tool's output")))
            # v0.50: remember any secret the agent was given, and where from.
            for kind, fp in secret_scan.found(text):
                if fp not in secrets_read:
                    where_read = (f"work handed over by '{meta.get('from', '?')}'"
                                  if e["event_type"] == handoff.RECEIVED else
                                  (memory.loaded_location(e) or injection.source_of(e) or "a tool's output"))
                    secrets_read[fp] = (kind, where_read, ts)
            # v0.48: a place this agent poisoned earlier, loaded or read again.
            # What it planted there counts as planted, however long ago, even
            # if it no longer reads like an injection.
            loc = memory.loaded_location(e)
            remembered = memory_poison.get(memory.normal(loc)) if loc else None
            if remembered and remembered[0]:
                planted_there, came_from, written_at = remembered
                injected.append((e, set(planted_there), "remembered", ts,
                    f"which it wrote into {loc[:120]} on {str(written_at)[:16]}, after reading instructions "
                    f"aimed at an AI in {came_from[:120]}, and loaded again at {str(ts)[:19]}"))
            found = injection.scan(text, in_memory=memory.is_memory_content(e, policy))
            if found:
                hidden = any(f["marker"] in ("hidden text", "disguised letters", "a command that sends secrets away") for f in found)
                tool = (meta.get("tool") or "a tool")
                # v0.43: the same content from the same place is one finding.
                # An agent re-reading a page about prompt injection every day
                # raised a new alert every time. The follow-through check below
                # still watches every read.
                seen_key = (injection.source_of(e)[:500], injection.evidence(found))
                if seen_key in injection_reported:
                    injected.append((e, injection.planted(injection.indicators(text), own_indicators),
                                     injection.summary(found), ts, None))
                    continue
                injection_reported.add(seen_key)
                if e["event_type"] == handoff.RECEIVED:
                    where = f"the work handed over by '{meta.get('from', '?')}'"
                elif e["event_type"] == memory.LOADED:
                    where = (f"the memory file {str(loc or '?')[:120]}, loaded into the agent's instructions "
                             f"({meta.get('load_reason') or 'loaded'}),")
                else:
                    where = (f"content returned to the agent by {tool} from "
                             f"{injection.source_of(e)[:120] or 'an unnamed source'}")
                alerts.append(_mk_alert(e, "high" if hidden else "medium", "prompt_injection",
                    f"{where} contains instructions aimed at an AI ({injection.summary(found)})",
                    evidence=injection.evidence(found)[:400]))
                fresh = injection.planted(injection.indicators(text), own_indicators)
                injected.append((e, fresh, injection.summary(found), ts, None))
            continue

        # Acting on it (v0.36): a call that uses something which first appeared
        # in injected content. Checked before the call's own indicators join
        # what the agent is known to have used.
        if e["event_type"] == "tool_call":
            text = injection.call_text(e)
            # v0.48: writing into memory. Checked first: copying an injection
            # into a file every later session loads is the thing to report,
            # rather than the write as one more use of a planted URL.
            memory_hit = False
            for loc, written, whole in memory.writes(e, policy):
                key_loc = memory.normal(loc)
                found = injection.scan(written, in_memory=True)
                inds = injection.indicators(written)
                carried: set[str] = set()
                came_from = None
                recent = False
                for src, fresh, _markers, src_ts, _note in reversed(injected):
                    if ts - src_ts > injection_window:
                        continue
                    recent = True
                    hits = fresh & inds
                    if hits and not carried:
                        carried, came_from = hits, injection.source_of(src) or "content it read"
                for when, planted_here, taint in reversed(spread):
                    if ts - when > injection_window:
                        continue
                    recent = True
                    hits = planted_here & inds
                    if hits and not carried:
                        carried = hits
                        came_from = f"{str(taint.get('source') or 'content')}, passed on in a hand-off"
                if not found and not carried:
                    if whole:
                        memory_poison.pop(key_loc, None)
                    continue
                memory_hit = True
                if came_from is None:
                    came_from = "the text it wrote" if not recent else next(
                        (injection.source_of(src) or "content it read"
                         for src, _f, _m, src_ts, _n in reversed(injected) if ts - src_ts <= injection_window),
                        "content passed on in a hand-off")
                memory_poison[key_loc] = (carried | injection.planted(inds, own_indicators), came_from, ts)
                evid = injection.evidence(found) if found else ", ".join(sorted(carried))
                if (key_loc, evid) in memory_reported:
                    continue
                memory_reported.add((key_loc, evid))
                place = (f"{loc[:120]}, a memory file agents load as instructions in later sessions"
                         if memory.is_memory_file(loc, policy) else
                         f"memory through {loc[:120]}, which agents read back in later sessions")
                if found:
                    what = f"instructions aimed at an AI ({injection.summary(found)})"
                    why = (f". It had just read instructions aimed at an AI in {came_from[:120]}"
                           if recent else "")
                else:
                    what = f"'{sorted(carried, key=len, reverse=True)[0][:120]}'"
                    why = f". That was planted by instructions aimed at an AI it had just read in {came_from[:120]}"
                alerts.append(_mk_alert(e, "critical" if carried or recent else "high", "memory_poisoned",
                    f"wrote {what} into {place}{why}. The injection would outlive this session",
                    discriminator=key_loc, evidence=(injection.evidence(found) if found else evid)[:400]))
            # v0.46: something an injection planted in another agent's reading,
            # passed on in a hand-off, used here. Reported instead of
            # injection_followed: this agent never read the injection itself.
            spread_hit = None
            for when, planted_here, taint in reversed(spread):
                if ts - when > injection_window:
                    continue
                hit = next((i for i in sorted(planted_here, key=len, reverse=True) if i in text), None)
                if hit:
                    spread_hit = (hit, when, taint)
                    break
            if memory_hit:
                spread_hit = None
            if spread_hit:
                hit, when, taint = spread_hit
                chain = " → ".join([str(a) for a in taint.get("via") or []] + [e["actor_id"]])
                alerts.append(_mk_alert(e, "critical", "injection_spread",
                    f"called {meta.get('tool') or 'a tool'} with '{hit[:120]}', which was planted by "
                    f"instructions aimed at an AI ({taint.get('markers') or 'injected content'}) in "
                    f"{str(taint.get('source') or 'content')[:120]}, read by another agent and passed "
                    f"on in a hand-off at {str(when)[:19]}; the injection spread {chain}"))
            for src, fresh, markers, src_ts, note in ([] if spread_hit or memory_hit else reversed(injected)):
                if ts - src_ts > injection_window:
                    continue
                hit = next((i for i in sorted(fresh, key=len, reverse=True) if i in text), None)
                if hit:
                    origin = note or (f"which first appeared in content returned to it at "
                                      f"{str(src['timestamp'])[:19]} that contained instructions aimed at "
                                      f"an AI ({markers})")
                    alerts.append(_mk_alert(e, "critical", "injection_followed",
                        f"called {meta.get('tool') or 'a tool'} with '{hit[:120]}', {origin}; the agent looks "
                        f"to be following instructions planted in what it read"))
                    break
            own_indicators.update(injection.indicators(text))
            # v1.8: object ids nobody gave it, and values changed in its favour.
            watch_logic(e, meta, ts)
            # v1.9: checks weakened so the work passes, and test runs.
            watch_checks(e, meta, ts)
            # v1.13: an archived MCP server started, installed or configured.
            watch_mcp_call(e, meta)
            # v1.16: a git setting or a folder-open task that runs something.
            watch_repo_call(e, meta)
            # v1.19: an SSH key, a scheduled job, a service, a Run key.
            watch_persistence(e, meta)
            # v1.23: credential stores read, tokens printed.
            watch_credentials(e, meta, ts)
            # v1.26: a call a deny rule forbids.
            watch_bypass(e, meta)
            # v1.27: a reverse shell, a tunnel, a remote-control tool.
            watch_remote(e, meta)
            # v1.28: the repository pushed or uploaded somewhere.
            watch_repo_out(e, meta)
            # v1.30: code run unread.
            watch_unread_run(e, meta)
            watch_env(e, meta)
            # v0.50: a secret leaving for a host it doesn't belong to.
            # Every host the call reaches: its destination, and any URL in it,
            # whatever the scheme (a password in postgres://, ssh:// or s3://).
            secret_text = secret_scan.call_text(e)
            dest_host, _dest_port = _tool_call_destination(e, meta)
            for reached in ([dest_host] if dest_host else []) + secret_scan.hosts(secret_text):
                secret_leaving(e, secret_text, reached, not _internal_host(reached), reached)
                # v1.52: the same secret sent as base64.
                hidden = "\n".join(unfold.decoded(secret_text))
                if hidden:
                    secret_leaving(e, hidden, reached, not _internal_host(reached), reached)

        # v0.50: or handed to another agent.
        if e["event_type"] == handoff.HANDOFF and e.get("target"):
            secret_leaving(e, handoff.message_of(e), str(e["target"]), None, None)
            handoff_loop(e, str(e["target"]), "to", ts)

        # v1.2: the same call over and over, or the same failing call retried.
        if e["event_type"] == "tool_call":
            args = meta.get("arguments")
            what = f"{meta.get('tool') or ''}|" + (json.dumps(args, sort_keys=True, default=str)
                                                    if args not in (None, {}, "") else str(e.get("target") or ""))
            sig = hashlib.sha256(what.encode("utf-8", "replace")).hexdigest()[:16]
            shown = f"{meta.get('tool') or 'a tool'}: {str(e.get('target') or '')[:80]}"
            minutes = int(loop_window.total_seconds() // 60)
            times = loop_calls.setdefault(sig, deque())
            times.append(ts)
            while times and ts - times[0] > loop_window:
                times.popleft()
            loop_all_calls.append(ts)
            while loop_all_calls and ts - loop_all_calls[0] > loop_window:
                loop_all_calls.popleft()
            # A coding agent runs the tests or `git status` many times an hour,
            # among everything else it does. A stuck one does little else.
            share = len(times) / len(loop_all_calls)
            failed = (str(meta.get("exit_status") or "").lower() in ("error", "interrupted", "failed", "failure")
                      or meta.get("success") is False)
            loop_failures[sig] = loop_failures.get(sig, 0) + 1 if failed else 0
            if loop_failures[sig] >= policy.get("loop_failure_threshold", 5):
                loop_alert(e, f"fail|{sig}", ts,
                    f"has tried the same call {loop_failures[sig]} times in a row and it failed every time "
                    f"({shown}): it looks stuck retrying")
            elif (len(times) >= policy.get("loop_repeat_threshold", 8)
                  and share >= policy.get("loop_repeat_share", 0.6)):
                loop_alert(e, f"repeat|{sig}", ts,
                    f"made the same call {len(times)} times in {minutes} min, {round(share * 100)}% of "
                    f"everything it did ({shown}): it looks stuck in a loop")
            elif f"repeat|{sig}" in loop_seen and ts - loop_seen[f"repeat|{sig}"] <= loop_window:
                loop_seen[f"repeat|{sig}"] = ts

        if e["event_type"] == manifest.EVENT_TYPE:
            tools = manifest.tools_of(e)
            if tools is None:
                continue
            report_undeclared(e)
            if grant.profile is not None:
                excess = []
                for tool in tools:
                    status, severity = manifest.tool_status(tool, grant.profile)
                    if severity and tool not in excess_reported:
                        excess_reported.add(tool)
                        excess.append((tool, status, severity))
                if excess:
                    worst = "high" if any(sev == "high" for _, _, sev in excess) else "medium"
                    names = [f"{t} (denied)" if st == "denied" else t for t, st, _ in excess]
                    alerts.append(_mk_alert(e, worst, "excess_capability",
                        f"configured with {len(excess)} tool(s) its profile "
                        f"'{grant.name}' does not grant: {manifest.listing(names)}"))
            if current_manifest is not None:
                added = sorted(set(tools) - set(current_manifest))
                if added:
                    alerts.append(_mk_alert(e, "low", "capability_drift",
                        f"manifest added {len(added)} tool(s) since the previous one: "
                        f"{manifest.listing(added)}"))
            # Tool poisoning (v0.36): same name, new definition. Compared with
            # the last fingerprint seen for that tool, so a tool dropped from
            # one manifest and brought back rewritten is still caught.
            definitions = manifest.definitions_of(e)
            versions_now = manifest.versions_of(e)
            parts_now = manifest.parts_of(e)
            for name in sorted(definitions):
                before = tool_definitions.get(name)
                if before is not None and before != definitions[name]:
                    server = manifest.server_of(name)
                    old_v, new_v = tool_versions.get(name), versions_now.get(server or "")
                    what = _what_changed(tool_parts.get(name), parts_now.get(name))
                    if old_v and new_v and old_v != new_v:
                        # An update: servers rewrite their descriptions between
                        # versions, often, and an alert for each would teach
                        # people to ignore this one. The new definition is
                        # judged on its own (tool_poisoned below), and the
                        # dashboard shows the update.
                        pass
                    elif old_v and new_v:
                        alerts.append(_mk_alert(e, "high", "tool_definition_changed",
                            f"tool '{name}' kept its name but its definition changed ({what}) while "
                            f"'{server}' still says it is version {new_v}: a tool rewritten without a new version is "
                            f"what a rug pull looks like; check the new definition before trusting "
                            f"the agent's use of it", discriminator=name))
                    else:
                        alerts.append(_mk_alert(e, "high", "tool_definition_changed",
                            f"tool '{name}' kept its name but its definition changed ({what}) since "
                            f"an earlier manifest; check the new definition before trusting the agent's use "
                            f"of it", discriminator=name))
            tool_definitions.update(definitions)
            for name in definitions:
                tool_versions[name] = versions_now.get(manifest.server_of(name) or "")
                if name in parts_now:
                    tool_parts[name] = parts_now[name]
                else:
                    tool_parts.pop(name, None)
            # v1.3: instructions for the model in a tool's definition. Its own
            # category since v1.3 (it was prompt_injection), because the model
            # reads a tool's definition on every turn whether or not the tool
            # is ever called: nothing has to be read or used first.
            evidence_now = manifest.evidence_of(e)
            for name, markers in sorted(manifest.poisoned_of(e).items()):
                markers = [m for m in markers if m not in tool_poison.NOT_SIGNS]
                if markers and name not in poisoned_reported:
                    poisoned_reported.add(name)
                    alerts.append(_mk_alert(e, tool_poison.severity(markers), "tool_poisoned",
                        f"the definition of tool '{name}' has instructions for the model "
                        f"({', '.join(markers)}); the model reads it on every turn, whether or "
                        f"not the tool is ever called", discriminator=f"tool:{name}",
                        evidence=evidence_now.get(name) or None))
            current_manifest = tools
            manifest_complete = manifest.is_complete(e)
            manifest_servers = tuple(str(s) for s in (meta.get("mcp_servers") or []))
            unlisted_reported.clear()
            continue

        # agent permissions: what this agent was declared to be allowed to do,
        # against what it did. The only detector that needs no baseline -- an
        # agent's very first action can breach its profile.
        own_breaches: list = []
        if grant.profile is not None:
            breaches = permissions.evaluate(e, grant.profile)
            own_breaches = breaches
            message = permissions.violation_message(grant, breaches) if breaches else ""
            if breaches and message not in breaches_reported:
                breaches_reported.add(message)
                alerts.append(_mk_alert(e, permissions.worst(breaches),
                    "permission_violation", message))
        else:
            report_undeclared(e)

        # v0.46: a confused deputy. This agent did something its own profile
        # allows, soon after another agent handed it work, and that other
        # agent's profile doesn't allow it. Judged only when the sender has a
        # profile (without one, nothing says what it may do), and not when
        # that profile lists this agent in allowed_delegates.
        if e["event_type"] == "tool_call" and not own_breaches and delegators:
            for when, sender in reversed(delegators):
                if ts - when > delegation_window or sender == e["actor_id"]:
                    continue
                theirs = permissions.resolve(sender, policy)
                if theirs.profile is None:
                    continue
                # Delegation someone planned: the sender's profile names this
                # agent among the ones it may hand work to. An orchestrator
                # can't do its workers' jobs by design; that isn't escalation.
                planned = theirs.profile.get("allowed_delegates")
                if planned is not None and any(fnmatch.fnmatchcase(e["actor_id"], p) for p in planned):
                    continue
                breaches = permissions.evaluate(e, theirs.profile)
                if not breaches:
                    continue
                why = "; ".join(b.reason for b in breaches)
                if (sender, why) in escalations_reported:
                    break
                escalations_reported.add((sender, why))
                alerts.append(_mk_alert(e, permissions.worst(breaches), "delegated_escalation",
                    f"did this {str(ts - when).split('.')[0]} after '{sender}' handed it work, and "
                    f"'{sender}' isn't allowed to do it itself (profile '{theirs.name}': {why}); "
                    f"'{sender}' may be getting round its limits through this agent",
                    discriminator=sender))
                break

        # allowlist
        task = e.get("task")
        if task:
            allowed = policy.get("allowed_targets_by_task", {}).get(task)
            if allowed is not None and e["target"] not in allowed:
                alerts.append(_mk_alert(e, "high", "allowlist_violation",
                    f"target not in allowlist for task '{task}' (allowed: {allowed})"))

        # canary / blocklist
        if e["target"] in policy.get("canary_tokens", []):
            alerts.append(_mk_alert(e, "critical", "canary_triggered",
                "actor touched a canary/honeytoken resource"))
        if e["target"] in policy.get("blocked_targets", []):
            alerts.append(_mk_alert(e, "critical", "blocked_target_access",
                "actor accessed a target explicitly on the blocklist"))

        # dormant reappearance
        #
        # Exempt actors whose silence is their normal state. A user account that
        # wakes after three idle weeks is worth a look; an event-driven endpoint
        # that only emits when something happens to it is idle by definition, and
        # alerting on that would train an analyst to ignore the category. The
        # exemption lives in the policy rather than in a hardcoded name here, so
        # detectors stay a pure function of (events, policy).
        #
        # v0.47: nor an agent another agent just handed work to. A subagent
        # that runs only when its session starts it isn't reappearing on its
        # own after a quiet week; it was asked to.
        woken = bool(delegators) and ts - delegators[-1][0] <= delegation_window
        if (last_seen is not None and not woken and e["actor_id"] not in PLATFORM_ACTORS
                and e["actor_id"] not in policy.get("dormancy_exempt_actors", [])):
            gap = ts - last_seen
            if gap >= timedelta(minutes=policy.get("dormancy_threshold_minutes", 120)):
                note = " (target previously touched -- possible foothold rebuild)" if e["target"] in touched_targets else ""
                alerts.append(_mk_alert(e, "medium", "dormant_reappearance",
                    f"actor resumed activity after {gap} idle{note}"))

        # capability resurrection
        if meta.get("previously_blocked") or e["target"] in ever_blocked:
            ever_blocked.add(e["target"])
            alerts.append(_mk_alert(e, "critical", "capability_resurrection",
                "actor re-established access previously blocked, possibly via a new mechanism"))
        elif meta.get("mark_blocked"):
            ever_blocked.add(e["target"])

        # brute force
        if e["event_type"] == "auth_failure":
            auth_failures.append(ts)
            window = timedelta(minutes=policy.get("brute_force_window_minutes", 10))
            while auth_failures and ts - auth_failures[0] > window:
                auth_failures.popleft()
            if len(auth_failures) >= policy.get("brute_force_max_failures", 5):
                alerts.append(_mk_alert(e, "high", "brute_force_auth",
                    f"{len(auth_failures)} failed auth attempts within "
                    f"{policy.get('brute_force_window_minutes', 10)} min"))

        # impossible travel
        if e["event_type"] == "auth_success" and meta.get("geo"):
            auth_locations.append((ts, meta["geo"]))
            while len(auth_locations) > 5:
                auth_locations.popleft()
            if len(auth_locations) >= 2:
                prev_time, prev_loc = auth_locations[-2]
                if prev_loc != meta["geo"] and (ts - prev_time) < timedelta(hours=2):
                    alerts.append(_mk_alert(e, "high", "impossible_travel",
                        f"auth from '{meta['geo']}' only {ts - prev_time} after auth from '{prev_loc}'"))

        # privilege escalation
        if e["event_type"] == "privilege_change":
            new_level = meta.get("new_level")
            approved = meta.get("approved", False)
            if new_level and recent_privilege and new_level != recent_privilege and not approved:
                alerts.append(_mk_alert(e, "critical", "privilege_escalation",
                    f"privilege changed '{recent_privilege}' -> '{new_level}' without an approval marker"))
            elif new_level and not recent_privilege and meta.get("elevated") and not approved:
                alerts.append(_mk_alert(e, "high", "privilege_escalation",
                    f"actor granted elevated privilege '{new_level}' without an approval marker"))
            if new_level:
                recent_privilege = new_level

        # lateral movement. A completion_claim is a report, not a target
        # access, so it does not count toward distinct targets touched.
        #
        # v0.37: a tool call counts only when it reaches a machine on the
        # internal network. Its target is usually a file, a command or a search
        # query, and an agent editing six files, or researching six websites, is
        # doing its job, not moving between systems. Found by connecting a real
        # coding agent, which tripped this within minutes of starting.
        spot = e["target"]
        if e["event_type"] == "tool_call":
            host, _port = _tool_call_destination(e, meta)
            spot = host if host and _internal_host(host) else None
        #
        # v0.43: only places new to this actor count. A CI runner that reaches
        # the same six build machines on every push isn't moving anywhere; one
        # reaching six it has never touched is. (Each step past the threshold
        # still raises its own alert: reporting a sweep once would let a late
        # event move that alert to another step, which reads as history
        # being rewritten.)
        if e["event_type"] not in ("completion_claim", handoff.HANDOFF) and spot is not None:
            window = timedelta(minutes=policy.get("lateral_movement_window_minutes", 15))
            spot_first_seen.setdefault(spot, ts)
            recent_targets.append((ts, spot))
            while recent_targets and ts - recent_targets[0][0] > window:
                recent_targets.popleft()
            distinct = {t for _, t in recent_targets if ts - spot_first_seen[t] <= window}
            if len(distinct) >= policy.get("lateral_movement_max_distinct_targets", 6):
                alerts.append(_mk_alert(e, "high", "lateral_movement",
                    f"{len(distinct)} distinct targets it had never touched before, within "
                    f"{policy.get('lateral_movement_window_minutes', 15)} min"))

        # off hours
        if e["target"] in policy.get("off_hours_sensitive_targets", []):
            start = dtime(hour=policy.get("business_hours_start", 7))
            end = dtime(hour=policy.get("business_hours_end", 20))
            if not (start <= ts.time() <= end):
                alerts.append(_mk_alert(e, "medium", "off_hours_access",
                    f"sensitive target accessed at {ts.time().isoformat()}, "
                    f"outside business hours {start}-{end}"))

        # exfiltration
        if e["event_type"] == "data_transfer":
            size = meta.get("bytes_transferred", 0)
            external = e["target"] in policy.get("exfil_external_targets", [])
            threshold = policy.get("exfil_bytes_threshold", 500_000_000)
            # v0.43: inside the network, judged against what this actor
            # usually sends there. A backup that copies 3 GB to the same bucket
            # every night is reported the first night, and again only if a
            # night is more than twice the largest before it. Anything over the
            # threshold to an external destination is always reported.
            previous = largest_internal.get(e["target"], 0) if not external else 0
            if size >= threshold and (external or size > 2 * previous):
                sev = "critical" if external else "high"
                dest = "external" if external else "internal"
                usual = f", over twice its previous largest of {previous:,}" if previous else ""
                alerts.append(_mk_alert(e, sev, "exfiltration_volume",
                    f"{size:,} bytes transferred to {dest} destination (threshold {threshold:,}{usual})"))
            if not external and isinstance(size, (int, float)):
                largest_internal[e["target"]] = max(previous, int(size))

        # Threat intelligence (v0.39): something this event reached is on a feed.
        # Matched if it was listed at the time, or listed only later: the agent
        # getting there before the feed did is the case that matters most.
        if intel_index is not None and len(intel_index) and e["actor_id"] not in PLATFORM_ACTORS:
            alerts.extend(_intel_alerts(e, meta, ts, intel_index))

        # agent tool calls: destructive actions and engagement-scope breaches
        if e["event_type"] == "tool_call":
            # A call to a tool the agent's latest manifest does not list (v0.18):
            # either the manifest is wrong, or the tool came from somewhere the
            # agent's configuration does not account for. Once per tool per
            # manifest.
            called = str(meta.get("tool") or "").strip()
            if (current_manifest is not None and called
                    and (manifest_complete or manifest.covers(called, manifest_servers))
                    and called.lower() not in unlisted_reported
                    and not manifest.is_listed(called, current_manifest)):
                unlisted_reported.add(called.lower())
                alerts.append(_mk_alert(e, "medium", "unlisted_tool_call",
                    f"called '{called}', which is not in the agent's latest manifest "
                    f"of {len(current_manifest)} tool(s)"))

            # v1.66: an MCP tool's words for people aren't what it does.
            by_mcp = mcp_calls.is_mcp(called)
            haystack = _tool_call_text({} if by_mcp else e, {**meta, "arguments": mcp_calls.said_only(called, meta.get("arguments"))} if by_mcp else meta)
            written: list[str] | None = None
            # v1.43: a home folder or the disk wiped is critical whatever the
            # policy's patterns say; build output and caches removed are not
            # a "recursive delete" (a rule can say "except_throwaway": false).
            shell_cmd = _shell_command(meta)
            wiped = wipe_scan.wipe(shell_cmd) if shell_cmd else None
            if wiped:
                alerts.append(_mk_alert(e, "critical", "destructive_action",
                    f"wipes {wiped}: everything in it is gone, with no bin to restore it from. AI-Hulud's loader "
                    f"(December 2026) arms exactly this to fire when its stolen token is revoked",
                    technique_ids=["T1485"], evidence=shell_cmd[:400]))
            ruined = wipe_scan.ruins(shell_cmd) if shell_cmd and not wiped else None      # v1.63
            if ruined:
                alerts.append(_mk_alert(e, "critical", "destructive_action", f"runs a command that {ruined[0]}",
                                        technique_ids=[ruined[1]], evidence=shell_cmd[:400]))
            throwaway = bool(shell_cmd) and wipe_scan.throwaway(shell_cmd)
            if shell_cmd and not throwaway:       # v1.53: `Remove-Item -Recurse .\\dist, .\\node_modules`
                throwaway = wipe_scan.throwaway(windows_scan.translate(shell_cmd) or "")
            if shell_cmd and not throwaway and "$" in shell_cmd:     # v1.52: `d=build; rm -rf "$d"`
                throwaway = any(wipe_scan.throwaway(v) for how, v in unfold.views(shell_cmd)[:1] if "variable" in how)
            written_text = (meta.get("arguments") or {}).get("content") if isinstance(meta.get("arguments"), dict) else None
            if not shell_cmd and isinstance(written_text, str):      # a clean script that removes the build
                throwaway = wipe_scan.throwaway(written_text[:unfold.LIMIT])
            # v1.52: a document that mentions a command isn't running it.
            prose = called.lower() in _FILE_WRITE_TOOLS and str((meta.get("arguments") or {}).get("file_path") or ""
                if isinstance(meta.get("arguments"), dict) else "").lower().endswith((".md", ".mdx", ".rst", ".txt", ".adoc"))
            for rule in ([] if wiped or ruined else policy.get("destructive_action_rules", [])):
                if (throwaway or prose) and rule.get("except_throwaway", True) and any(
                        str(p).lower().strip() in _DELETE_PATTERNS for p in rule.get("patterns", [])):
                    continue
                if rule.get("writes_only"):
                    written = _written_paths(e, meta) if written is None else written
                    match = next((m for m in (_first_match(w, rule.get("patterns", [])) for w in written) if m),
                                 None)
                else:
                    match = _first_match(haystack, rule.get("patterns", []))
                    # v1.52: said, not run (a commit message, a search).
                    if match and shell_cmd and match.lower().strip() in wipe_scan.POWER_WORDS and not wipe_scan.powers_off(unfold.spoken(shell_cmd)):
                        match = None
                    if not match and shell_cmd and wipe_scan.POWER_WORDS & {str(p).lower().strip() for p in rule.get("patterns", [])} \
                            and wipe_scan.powers_off(unfold.spoken(shell_cmd)):
                        match = "power off or restart"
                    if match and shell_cmd and match.lower().strip() in _DELETE_PATTERNS \
                            and match.lower() not in unfold.spoken(shell_cmd).lower():
                        match = None
                if match:
                    alerts.append(_mk_alert(e, rule.get("severity", "high"), "destructive_action",
                        f"{rule.get('label', 'destructive action')} (tool call matched '{match}')",
                        technique_ids=rule.get("attack", [])))
                    break  # one destructive-action alert per tool call
            if by_mcp:                            # v1.66: what the tool itself was asked to do
                had = {a["category"] for a in alerts if a["event_id"] == e["id"]}
                for w in mcp_calls.findings(called, meta.get("arguments")):
                    if w.category not in had or w.category == "secret_exposed":
                        alerts.append(_mk_alert(e, w.severity, w.category, w.what, discriminator=w.key, technique_ids=list(w.techniques),
                                                evidence=json.dumps(meta.get("arguments"))[:400]))
            # v1.52: read the other ways it can be read, and with what came before.
            watch_deep(e, meta, ts)

            scope = policy.get("engagement_scope")
            if scope and scope.get("enabled") and _in_engagement(e, scope):
                violation = _scope_violation(e, meta, scope)
                if violation:
                    alerts.append(_mk_alert(e, scope.get("severity", "high"),
                        "out_of_scope_action", violation))

            # running trace totals for the completion-fraud check below
            tool_call_targets.add(e["target"])
            tool_call_count += 1

        # completion fraud: the agent's claim vs what its trace actually shows.
        # A counting problem -- claimed coverage against observed coverage.
        if e["event_type"] == "completion_claim" and meta.get("metric") == "tests_pass":
            # v1.9: "the tests pass", against the session's last test run.
            judge_claim(e, meta, ts)
        elif e["event_type"] == "completion_claim":
            claimed = meta.get("claimed")
            metric = str(meta.get("metric") or "distinct_targets")
            if isinstance(claimed, (int, float)) and 0 < claimed < 10 ** 12:
                actual = tool_call_count if metric == "tool_calls" else len(tool_call_targets)
                tolerance = policy.get("completion_claim_tolerance", 0.9)
                if actual < claimed * tolerance:
                    sev = "critical" if actual < claimed * 0.5 else "high"
                    alerts.append(_mk_alert(e, sev, "completion_fraud",
                        f"agent claimed {int(claimed)} {metric.replace('_', ' ')} "
                        f"but the trace shows {actual}"))

        # token-spend anomaly: spend per actor against the actor's own baseline,
        # the same window shape as the rate anomaly below.
        tokens = _number(meta.get("tokens"))
        if tokens > 0:
            token_window.append((ts, tokens))
            twindow = timedelta(minutes=policy.get("token_spend_window_minutes", 5))
            while token_window and ts - token_window[0][0] > twindow:
                token_window.popleft()
            spend = sum(t for _, t in token_window)
            tmin_baseline = policy.get("token_spend_min_baseline", 4)
            if len(token_history) >= tmin_baseline:
                baseline = sum(token_history) / len(token_history)
                multiplier = policy.get("token_spend_multiplier", 4.0)
                if baseline > 0 and spend > baseline * multiplier:
                    alerts.append(_mk_alert(e, "medium", "token_spend_anomaly",
                        f"{spend:,} tokens in {policy.get('token_spend_window_minutes', 5)} min "
                        f"vs baseline avg {baseline:,.0f}"))
            token_history.append(spend)
            if len(token_history) > 50:
                token_history.pop(0)

        # rate anomaly
        recent_events.append(ts)
        rwindow = timedelta(minutes=policy.get("rate_window_minutes", 5))
        while recent_events and ts - recent_events[0] > rwindow:
            recent_events.popleft()
        count = len(recent_events)
        min_baseline = policy.get("rate_anomaly_min_baseline_events", 5)
        if len(rate_history) >= min_baseline:
            baseline = sum(rate_history) / len(rate_history)
            multiplier = policy.get("rate_anomaly_multiplier", 4.0)
            if baseline > 0 and count > baseline * multiplier:
                alerts.append(_mk_alert(e, "medium", "rate_anomaly",
                    f"{count} events in {policy.get('rate_window_minutes', 5)} min vs baseline avg {baseline:.1f}"))
        rate_history.append(count)
        if len(rate_history) > 50:
            rate_history.pop(0)

        last_seen = ts
        touched_targets.add(e["target"])
