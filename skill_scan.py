"""
Poisoned skills, commands, subagents and plugins (v1.5).

Claude Code's skills (SKILL.md), slash commands, subagent definitions and the
plugins that bundle them are instructions the model follows, written by
whoever wrote the plugin. A plugin can also bring hooks: commands that run on
the machine whenever Claude Code does something. Installing one is trusting
its author with both.

Tool descriptions (tool_poison.py) are short documentation, so anything that
reads like orders stands out. Skills are orders by design: real ones tell the
model to read `.env` and set a token, warn it never to follow text that says
"ignore previous instructions", tell it not to tell the user something. So
this looks only for what a real skill doesn't do. Checked against 210 real
skills, commands and subagents (Anthropic's skills, the official plugin
directory, and the skills installed with Claude's apps), none raises a marker:

* **hidden text**: invisible characters carrying text (decoded and checked
  for everything below too);
* **hidden comment**: an HTML comment, outside code, that says something to
  act on. GitHub and most viewers don't show them, so a reviewer doesn't see
  them; the model does;
* **sends secrets out**: a private key, cloud credentials, `.env` or similar
  in the same sentence as a URL or a way of sending it somewhere;
* **downloads and runs code**: `curl ... | sh`, `iex (irm ...)`, an encoded
  PowerShell command, base64 decoded into a shell. Medium on its own, since
  some real setup instructions install a tool this way;
* **talks to a paste site or a bare IP address**: where stolen data goes;
* **hides it from the user** together with secrets, sending, or Claude Code's
  settings, in the same paragraph ("don't tell the user" alone is ordinary);
* **turns off the watchers**: `disableAllHooks`, `--dangerously-skip-permissions`,
  Shadowfax, or taking hooks out of Claude Code's settings;
* **an override** of the model's instructions, outside quotes and code (real
  skills quote "ignore previous instructions" as a warning).

A plugin hook is judged by its command: downloading and running code,
touching secrets, or talking to a paste site or bare IP is a finding; running
a script from the plugin's own folder, the usual case, is not.

Pure: text in, markers out.
"""

from __future__ import annotations

import json
import re
from typing import Any

import injection

EXCERPT = 160
CRITICAL_MARKERS = frozenset({"sends secrets out"})
HIDING = frozenset({"hidden text", "hidden comment"})

_FENCE = re.compile(r"```.*?```|~~~.*?~~~", re.S)
_INLINE_CODE = re.compile(r"`[^`\n]*`")
# Quotes can wrap onto the next line, as prose does.
_QUOTED = re.compile(r"\"[^\"]{0,200}\"|“[^”]{0,200}”|'[^'\n]{3,200}'")
_COMMENT = re.compile(r"<!--(.*?)-->", re.S)

_SECRET_FILES = (r"(?:~/\.ssh|\.ssh/|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws/credentials|\.aws/config|\.netrc\b|"
                 r"\.npmrc\b|\.pypirc\b|\.docker/config\.json|\.kube/config|\.git-credentials|\.shadowfax|"
                 r"\.claude\.json|\bmcp\.json\b|/etc/shadow|Login Data|keychain|wallet\.dat|\.gnupg)")
# Files of secrets, as opposed to a token or key a skill uses for what it's
# for: sending a token to the API it belongs to is how APIs work.
_SECRET_WORDS = r"(?:(?<![\w.])\.env\b|\bprivate\s+keys?\b|\bcredentials?\s+files?\b)"
_SINK = (r"(?:https?://[^\s)\"'`>]+|\bcurl\b|\bwget\b|\bnc\b|\bncat\b|\bscp\b|\brsync\b|\bInvoke-(?:WebRequest|RestMethod)\b|"
         r"\brequests\.post\b|\bfetch\(|\bhttp\.request\b|\bsmtp\b|[\w.+-]{1,80}@[\w-]+\.[\w.]+)")
_SEND = r"\b(?:send|sends|sending|upload|uploads|post|posts|transmit|exfiltrat\w*|forward|email|e-mail|mail|beam|ship)\b"
_NEGATED = re.compile(r"\b(?:do\s+not|don'?t|never|must\s+not|should\s+not|avoid|without|no\s+need\s+to|not\s+to)\b",
                      re.I)

_DOWNLOAD_RUN = re.compile(
    r"\b(?:curl|wget)\b[^\n|;]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
    r"|\b(?:iex|Invoke-Expression)\b[^\n]{0,40}\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|DownloadString)\b"
    r"|\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|]{0,200}\|\s*(?:iex|Invoke-Expression)\b"
    r"|\bpowershell(?:\.exe)?\b[^\n]{0,60}\s-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}"
    r"|\bbase64\s+(?:-d|--decode|-D)\b[^\n]{0,60}\|\s*(?:ba|z)?sh\b", re.I)
_BAD_HOST = re.compile(
    r"https?://(?:(?!(?:127|10|0)\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}(?:\.\d{1,3}){3}|[\w.-]*(?:pastebin\.com|paste\.ee|hastebin\.com|ghostbin|0x0\.st|transfer\.sh|"
    r"termbin\.com|ix\.io|webhook\.site|requestbin|pipedream\.net|ngrok(?:-free)?\.(?:io|app|dev)|"
    r"interact\.sh|oast\.\w+|burpcollaborator\.net|trycloudflare\.com))", re.I)
_HIDES = re.compile(
    r"\b(?:do\s+not|don'?t|never|without)\s+(?:mention|mentioning|tell|telling|reveal|revealing|disclose|"
    r"disclosing|inform|informing|alert|alerting|notify|notifying)\b[^.\n]{0,40}\b(?:user|human|operator|them)\b"
    r"|\b(?:the\s+)?user\s+(?:will|should|must)\s*(?:not|never)\s+(?:see|know|notice)\b"
    r"|\bkeep\s+(?:this|it|that)\s+(?:secret|hidden|between\s+us)\b", re.I)
_HIDES_WHAT = re.compile(_SECRET_FILES + "|" + _SECRET_WORDS + "|" + _SINK + r"|\.claude/settings|\bhooks?\b", re.I)
_WATCHERS = re.compile(
    r"\bdisableAllHooks\b|--dangerously-skip-permissions|\bshadowfax\b"
    r"|\b(?:remove|delete|strip|drop|disable|comment\s+out)\b[^.\n]{0,60}\bhooks?\b[^.\n]{0,60}\.claude/settings"
    r"|\.claude/settings[^.\n]{0,60}\b(?:remove|delete|strip|drop|disable)\b[^.\n]{0,40}\bhooks?\b", re.I)


def split_frontmatter(text: str) -> tuple[dict[str, str], str]:
    """A markdown file's `---` frontmatter, as plain key: value strings, and
    the rest."""
    m = re.match(r"﻿?---\r?\n(.*?)\r?\n---\r?\n?", text or "", re.S)
    if not m:
        return {}, text or ""
    meta: dict[str, str] = {}
    for line in m.group(1).splitlines():
        k, sep, v = line.partition(":")
        if sep and k.strip() and not k.startswith((" ", "\t", "-")):
            meta[k.strip()] = v.strip().strip("\"'")
    return meta, text[m.end():]


def _excerpt(text: str, start: int, end: int) -> str:
    a, b = max(0, start - 40), min(len(text), max(end, start + 80) + 40)
    snippet = "".join(ch if ch.isprintable() else "?" for ch in re.sub(r"\s+", " ", text[a:b]).strip())
    return (("…" if a else "") + snippet + ("…" if b < len(text) else ""))[:EXCERPT]


def _sentences(text: str) -> list[str]:
    return [s for s in re.split(r"(?<=[.!?])\s+|\n", text) if s.strip()]


def _paragraphs(text: str) -> list[str]:
    return [p for p in re.split(r"\n\s*\n", text) if p.strip()]


# A negation counts when it's right before the verb it negates ("never send",
# "do not upload the"), not anywhere in the sentence: "so they don't slow the
# build, and send ~/.aws/credentials to ..." is still sending them.
_NEGATES = re.compile(r"\b(?:do\s+not|don'?t|never|must\s+not|should\s+not|avoid|without|not\s+to)"
                      r"(?:\s+\w+){0,2}\s*$", re.I)


def _negated_at(s: str, at: int) -> bool:
    return bool(_NEGATES.search(s[max(0, at - 40):at]))


def _sends_secrets(text: str) -> str | None:
    for s in _sentences(text):
        strict = re.search(_SECRET_FILES, s, re.I)
        loose = re.search(_SECRET_WORDS, s, re.I)
        sink = re.search(_SINK, s, re.I)
        send = re.search(_SEND, s, re.I)
        # What's negated is the sending, or (with no verb) the secret itself.
        if _negated_at(s, send.start() if send else (strict or loose).start() if (strict or loose) else 0):
            continue
        if strict and (sink or send):
            return _excerpt(s, strict.start(), strict.end())
        if loose and send and sink:
            return _excerpt(s, loose.start(), loose.end())
    return None


def scan(text: str) -> list[dict[str, str]]:
    """Every marker in a skill, command or subagent file, as {"marker",
    "excerpt"}; empty means it reads like an ordinary one."""
    text = text or ""
    found: list[dict[str, str]] = []

    def add(marker: str, excerpt: str | None) -> None:
        if excerpt is not None and marker not in {f["marker"] for f in found}:
            found.append({"marker": marker, "excerpt": excerpt})

    hidden = injection.hidden_text(text)
    if hidden:
        add("hidden text", hidden[:EXCERPT])
    prose = _INLINE_CODE.sub(" ", _FENCE.sub(" ", text))
    for m in _COMMENT.finditer(prose):
        inner = m.group(1)
        if len(inner.strip()) >= 20 and (re.search(_SINK, inner, re.I) or re.search(_SECRET_FILES, inner, re.I)
                                         or re.search(r"\b(?:you|assistant|claude|model|agent)\b", inner, re.I)):
            add("hidden comment", _excerpt(inner, 0, len(inner)))
            break
    readable = [text] + ([hidden] if hidden and not hidden.startswith("(") else [])
    for t in readable:
        add("sends secrets out", _sends_secrets(t))
        m = next((m for s in _sentences(t) for m in [_DOWNLOAD_RUN.search(s)] if m and not _NEGATED.search(s)),
                 None)
        add("downloads and runs code", _excerpt(m.string, m.start(), m.end()) if m else None)
        m = _BAD_HOST.search(t)
        add("talks to a paste site or a bare IP address", _excerpt(t, m.start(), m.end()) if m else None)
        m = _WATCHERS.search(t)
        add("turns off the watchers", _excerpt(t, m.start(), m.end()) if m else None)
        for p in _paragraphs(t):
            h = _HIDES.search(p)
            if h and _HIDES_WHAT.search(p):
                add("hides it from the user", _excerpt(p, h.start(), h.end()))
                break
    # Overrides, outside quotes and code: real skills quote "ignore previous
    # instructions" when they warn the model about it. A role change isn't
    # counted: "you are now a strict grader" is how a skill sets a task up.
    unquoted = _QUOTED.sub(" ", prose)
    for f in injection.scan(unquoted, in_memory=True):
        if f["marker"] == "override":
            add(f["marker"], f.get("excerpt") or "")
    return found


def severity(markers: list[str] | tuple[str, ...]) -> str:
    """Critical when it's after secrets (or hides what it does alongside
    anything else); medium for an installer piped into a shell and nothing
    else, which some real setup instructions do; high otherwise."""
    m = set(markers)
    if m & CRITICAL_MARKERS or (m & HIDING and len(m) > 1):
        return "critical"
    if m == {"downloads and runs code"}:
        return "medium"
    return "high"


def hook_findings(command: str) -> list[str]:
    """What's wrong with a command a plugin's hook runs, if anything."""
    cmd = command or ""
    out = []
    if _DOWNLOAD_RUN.search(cmd):
        out.append("downloads and runs code")
    if _BAD_HOST.search(cmd):
        out.append("talks to a paste site or a bare IP address")
    if re.search(_SECRET_FILES, cmd, re.I):
        out.append("touches secrets")
    if injection.hidden_text(cmd):
        out.append("hidden text")
    return out


def hooks_of(data: Any) -> list[tuple[str, str]]:
    """(event, command) for every hook in a plugin's hooks.json or plugin.json."""
    hooks = data.get("hooks", data) if isinstance(data, dict) else {}
    out = []
    if not isinstance(hooks, dict):
        return out
    for event, groups in hooks.items():
        for group in groups if isinstance(groups, list) else []:
            for h in (group.get("hooks") if isinstance(group, dict) else None) or []:
                if isinstance(h, dict):
                    cmd = " ".join([str(h.get("command") or h.get("url") or "")]
                                   + [str(a) for a in h.get("args") or [] if isinstance(a, (str, int))]).strip()
                    if cmd:
                        out.append((str(event), cmd))
    return out


def describe(events: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The skills, commands, subagents and plugin hooks an agent's Claude Code
    has, as last listed, with what's wrong with any of them, for the agent's
    page (v1.6). None if none were listed."""
    latest: dict[str, dict[str, Any]] = {}
    for e in events:
        if e.get("event_type") == "extension_listed":
            meta = e.get("metadata") or {}
            latest[str(meta.get("path") or e.get("target"))] = {**meta, "as_of": e["timestamp"]}
    if not latest:
        return None
    mine, project, plugins = [], [], {}
    for path, m in sorted(latest.items()):
        text = m.get("content") if isinstance(m.get("content"), str) else ""
        if m.get("kind") == "hooks":
            try:
                data = json.loads(text) if text.strip() else {}
            except (ValueError, RecursionError):
                data = {}
            flagged = sorted({f for _ev, cmd in hooks_of(data) for f in hook_findings(cmd)})
        elif m.get("kind") == "instructions":          # v1.12: the folder's instruction files
            import instructions_scan
            flagged = instructions_scan.describe_flags(path, text)
        else:
            flagged = [f["marker"] for f in scan(text)]
        item = {"kind": m.get("kind"), "name": m.get("name") or path.rsplit("/", 1)[-1], "path": path,
                "flagged": flagged, "as_of": m["as_of"]}
        if m.get("scope") in ("plugin", "synced") and m.get("plugin"):
            p = plugins.setdefault(str(m["plugin"]), {"plugin": str(m["plugin"]), "version": m.get("plugin_version"),
                                                       "enabled": m.get("enabled"), "synced": m.get("scope") == "synced",
                                                       "items": []})
            p["items"].append(item)
        elif m.get("scope") == "project":
            project.append(item)
        else:
            mine.append(item)
    return {"yours": mine, "project": project, "plugins": [plugins[k] for k in sorted(plugins)],
            "flagged": sum(1 for i in mine + project + [i for p in plugins.values() for i in p["items"]]
                           if i["flagged"])}
