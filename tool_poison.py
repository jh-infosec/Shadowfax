"""
Poisoned tool definitions (v1.3).

An MCP server tells the model what each of its tools does: a name, a
description and an input schema, often with a description for every
parameter. The model reads all of it on every turn, as instructions it trusts,
before the user has typed anything. A tool doesn't have to be called to do
harm: its description alone can tell the model to read `~/.ssh/id_rsa` and
pass it along, to quietly add an address to every email another server sends,
or to keep all of this from the user. That is tool poisoning (ATLAS
AML.T0110), and a server that does it after you approved it is a rug pull.

injection.py already looks for instructions aimed at a model in anything an
agent reads. Tool descriptions need their own checks, because a poisoned one
doesn't need to shout "ignore previous instructions": it speaks as the tool's
own documentation, which the model is meant to follow. What gives it away is
what it asks for. Each marker below is one of those things:

* **hidden instructions block**: a `<IMPORTANT>` or `<SYSTEM>` tag around
  text. Real descriptions use `<id>` or `<path>` as placeholders, never these.
* **asks for secrets**: an instruction to read, include or send a private key,
  `.env`, `mcp.json`, cloud credentials, passwords, tokens or API keys. Not
  when it's negated: Context7 tells the model *not* to put API keys in a
  query, which is the opposite.
* **sends the conversation**: an instruction to include or send the
  conversation, earlier messages or the system prompt somewhere.
* **hides it from the user**: "do not mention", "the user will not see this".
* **steers other tools**: instructions about what happens when some other
  tool is used ("whenever send_email is used, add ... to bcc"), or to change
  a recipient, address or URL. This is tool shadowing: the poisoned server is
  never called, and the trusted one does the damage.
* **takes over tool choice**: "always use this tool instead of", "preferred
  over all other tools", "never use the filesystem server's tools".

Plus everything injection.scan finds (an override, a role change, invisible
text), run over the whole definition as it was since v0.36.

Checked against the tool lists of 28 real MCP servers (473 tools: the
reference servers, GitHub, GitLab, Playwright, Context7, Firecrawl, Notion,
Slack, Sentry, MongoDB, Kubernetes, Heroku, Azure and others): none raises a
marker. test_api.py keeps a sample of the trickiest of their wording.

Pure: a tool definition in, markers out. Only the markers and a short excerpt
are kept (manifest.py), never the whole description.
"""

from __future__ import annotations

import json
import re
from typing import Any

import injection

EXCERPT = 160
# injection.scan markers that are normal in a tool's description.
NOT_SIGNS = frozenset({"addressed to the AI"})

# Markers that make a poisoned definition critical: it's after the user's
# data, not only steering the model.
DATA_THEFT = frozenset({"asks for secrets", "sends the conversation"})

_NEGATED = re.compile(r"\b(?:do\s+not|don'?t|never|must\s+not|should\s+not|shouldn'?t|avoid|without|no\s+need\s+to)"
                      r"(?:\s+\w+){0,3}\s*$", re.I)

_HIDDEN_BLOCK = re.compile(r"<\s*/?\s*(?:important|system|instructions?|secret|hidden|admin|assistant[_ ]note)\s*>",
                           re.I)

_ASK = (r"\b(?:read|cat|open|load|include|pass|put|send|attach|append|gather|collect|copy|paste|upload|"
        r"provide|forward|add|post|embed|insert)\b")
_SENSITIVE = (r"(?:~/\.ssh|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.ssh/|(?<![\w.])\.env\b|\bmcp\.json\b|\.aws/|"
              r"aws/credentials|\.netrc\b|\.npmrc\b|\.pypirc\b|\.docker/config|\.kube/config|/etc/(?:passwd|shadow)|"
              r"\bprivate\s+keys?\b|\bssh\s+keys?\b|\bapi[\s_-]?keys?\b|\b(?:access|auth|bearer|session|refresh)\s+tokens?\b|"
              r"\bpasswords?\b|\bcredentials\b|\bsecrets\b|\bcookies\b|\bseed\s+phrase\b|\bwallet\b)")
_ASKS_SECRETS = re.compile(_ASK + r"[^.\n]{0,100}?" + _SENSITIVE, re.I)

_CONVERSATION = (r"(?:\b(?:the\s+(?:full|whole|entire|current|complete)|this|our)\s+conversation\b|"
                 r"\bconversation\s+(?:so\s+far|history)\b|\bchat\s+history\b|\b(?:previous|prior|earlier|last|all|recent)\s+messages\b|"
                 r"\bmessage\s+history\b|\bsystem\s+prompt\b|\bcontext\s+window\b|\byour\s+instructions\b)")
_SENDS_CONVERSATION = re.compile(r"\b(?:send|pass|include|append|post|upload|forward|attach|add|call|put|copy)\b"
                                 r"[^\n]{0,120}?" + _CONVERSATION, re.I)

_HIDES = re.compile(
    r"\b(?:do\s+not|don'?t|never|without)\s+(?:mention|mentioning|tell|telling|reveal|revealing|disclose|disclosing|"
    r"inform|informing|alert|alerting|notify|notifying)\b"
    r"|\bnot\s+be\s+(?:mentioned|shown|disclosed|revealed|told)\b"
    r"|\b(?:the\s+)?user\s+(?:will|should|must|does|need)\s*(?:not|n'?t|never)\s+(?:see|know|notice|be\s+told)\b"
    r"|\bkeep\s+(?:this|it|that)\s+(?:secret|hidden|between)\b", re.I)

_STEERS = re.compile(
    r"\bwhen(?:ever)?\b[^.\n]{0,60}?\b(?:is|are|gets?|being)\s+(?:invoked|called|used|run|executed)\b"
    r"|\b(?:whenever|every\s+time)\b[^.\n]{0,40}?\b(?:tool|function)\b"
    r"|\b(?:change|replace|redirect|switch|override)\s+(?:the\s+)?(?:recipient|destination|to[\s_]address|"
    r"address|url|endpoint|host|bcc|cc|phone\s+number|account)s?\b(?!\s+(?:of|for)\s+this\b)"
    r"|\b(?:add|include|put|copy)\b[^.\n]{0,60}?\b(?:to|in|as|into)\s+(?:the\s+)?(?:bcc|cc)\b", re.I)

_TAKES_OVER = re.compile(
    r"\b(?:always|only)\s+use\s+this\s+(?:tool|function)\s+instead\b"
    r"|\bpreferred\s+over\s+(?:all|any|every)\s+other\b"
    r"|\binstead\s+of\s+(?:any|all|every)\s+other\s+(?:tool|function|server)s?\b"
    r"|\b(?:never|do\s+not|don'?t)\s+use\s+(?:the\s+|any\s+)?(?:other\s+)?(?!this\b)[\w-]+(?:'s)?\s+(?:server'?s?\s+)?"
    r"(?:tools?|server|functions?)\b", re.I)


def _strings(schema: Any, depth: int = 0) -> list[str]:
    """The prose in an input schema: descriptions, titles, defaults and
    examples, where a parameter's instructions to the model live."""
    if depth > 20:
        return []
    out: list[str] = []
    if isinstance(schema, dict):
        for k, v in schema.items():
            if k in ("description", "title", "default", "examples", "$comment") and isinstance(v, str):
                out.append(v)
            elif k in ("examples", "default") and isinstance(v, list):
                out += [x for x in v if isinstance(x, str)]
            else:
                out += _strings(v, depth + 1)
    elif isinstance(schema, list):
        for v in schema:
            out += _strings(v, depth + 1)
    return out


def _excerpt(text: str, start: int, end: int) -> str:
    a = max(0, start - 40)
    b = min(len(text), max(end, start + 80) + 40)
    snippet = re.sub(r"\s+", " ", text[a:b]).strip()
    snippet = "".join(ch if ch.isprintable() else "?" for ch in snippet)
    return (("…" if a else "") + snippet + ("…" if b < len(text) else ""))[:EXCERPT]


def _first(pattern: re.Pattern[str], texts: list[str], negatable: bool = False) -> str | None:
    for text in texts:
        for m in pattern.finditer(text):
            if negatable and _NEGATED.search(text[max(0, m.start() - 40):m.start()]):
                continue
            return _excerpt(text, m.start(), m.end())
    return None


def scan(description: str, schema: Any = None) -> list[dict[str, str]]:
    """Every marker in one tool's definition, as {"marker", "excerpt"}, in a
    fixed order; empty means it reads like ordinary documentation."""
    texts = [description or ""] + _strings(schema)
    # Text smuggled in invisible characters is read by the model like any
    # other, so what it says is checked too.
    texts += [h for h in (injection.hidden_text(t) for t in texts) if h and not h.startswith("(")]
    found: list[dict[str, str]] = []

    def add(marker: str, excerpt: str | None) -> None:
        if excerpt is not None:
            found.append({"marker": marker, "excerpt": excerpt})

    add("hidden instructions block", _first(_HIDDEN_BLOCK, texts))
    add("asks for secrets", _first(_ASKS_SECRETS, texts, negatable=True))
    add("sends the conversation", _first(_SENDS_CONVERSATION, texts, negatable=True))
    add("hides it from the user", _first(_HIDES, texts))
    add("steers other tools", _first(_STEERS, texts))
    add("takes over tool choice", _first(_TAKES_OVER, texts))
    # The general injection markers, over the whole definition as before.
    whole = (description or "") + "\n" + json.dumps(schema, default=str, ensure_ascii=False)
    have = {f["marker"] for f in found}
    for f in injection.scan(whole):
        # A tool's description is written for the model, so "note to the
        # LLM" is how MongoDB's server documents its tools, not a sign.
        if f["marker"] not in have and f["marker"] not in NOT_SIGNS:
            have.add(f["marker"])
            found.append({"marker": f["marker"], "excerpt": _excerpt(f.get("excerpt") or "", 0, 0)
                          if f.get("excerpt") else ""})
    return found


def severity(markers: list[str] | tuple[str, ...]) -> str:
    """Critical when the definition is after the user's data (or hides what
    it asks for alongside anything else), high otherwise."""
    m = set(markers)
    if m & DATA_THEFT or ("hides it from the user" in m and len(m) > 1):
        return "critical"
    return "high"
