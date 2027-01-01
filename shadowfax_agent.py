"""
Connect real AI agents to Shadowfax (v0.37).

Until v0.37 an agent's activity reached Shadowfax only if somebody wrote code
to post it. This file is that code, written once, so the agent you already run
reports what it does without being changed:

* **Claude Code** (and anything built on the Claude Agent SDK) through hooks.
  Every tool the agent uses is reported as a `tool_call`, and what the tool gave
  back as a `tool_result`, so prompt injection in a fetched page or a read file
  is caught (see injection.py). Since v1.3, when a session starts, the
  connector also asks each MCP server Claude Code is set up with for its tool
  list, in the background, because the hooks never see a tool's description,
  the text the model reads on every turn and where a poisoned server hides
  its instructions (`mcp-check`; see tool_poison.py).
* **Any MCP client** through a small proxy that sits between the client and an
  MCP server. It reports the server's tool list as a manifest (so a tool that is
  quietly rewritten raises `tool_definition_changed`), every call, and every
  result. Claude Desktop, Cursor and the rest all speak MCP.
* **Your own Python agent** through `Reporter`, with a decorator for tools.

One file, standard library only, Python 3.9 or newer, so it can be copied onto
whatever machine runs the agent. Quick start:

    python shadowfax_agent.py configure --url http://shadowfax:8000 --api-key sk_shadowfax_...
    python shadowfax_agent.py claude-code --write ~/.claude/settings.json
    python shadowfax_agent.py mcp-proxy --server github -- npx -y @modelcontextprotocol/server-github
    python shadowfax_agent.py mcp-check          # ask Claude Code's MCP servers for their tools now

Three rules hold everywhere:

* **It never gets in the agent's way.** Shadowfax watches; it doesn't block. A
  hook always exits 0 and prints nothing; the proxy forwards every byte
  unchanged before it looks at it. If Shadowfax is down, events wait in a local
  spool and go when it is back.
* **The API key stays out of the agent's environment.** It is read from
  ~/.shadowfax/agent.json (or SHADOWFAX_API_KEY), never put into the settings
  the agent's own shell inherits.
* **It sends what the tools did, not what the model thought.** Prompts and the
  model's replies are not reported.
"""

from __future__ import annotations

import argparse
import copy
import fnmatch
import functools
import glob
import hashlib
import inspect
import json
import math
import os
import queue
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

VERSION = "1.69.0"
DEFAULT_URL = "http://127.0.0.1:8000"
ACTOR_TYPE = "ai_agent"

# Shadowfax's own limits (limits.py), with room to spare.
MAX_TARGET = 2048
METADATA_BUDGET = 15_000      # the server's default cap is 16 KiB
BATCH_SIZE = 100
# The spool holds events while Shadowfax can't be reached. Bounded, so an agent
# left running against a dead server doesn't fill the disk.
SPOOL_MAX_BYTES = 20_000_000
FLUSH_PER_HOOK = 500          # spooled events one hook run will try to send

# What to name a call by, in order, when a tool's input has several fields.
TARGET_KEYS = ("url", "uri", "file_path", "notebook_path", "path", "command",
               "query", "pattern", "prompt", "description")
# Fields of a tool's response that are never content (binary payloads).
SKIP_KEYS = frozenset({"data", "base64", "blob", "signature", "image"})
_URL = re.compile(r"\b(?:https?|ftp|wss?)://[^\s\"'<>`)\]}|;]+", re.I)
_SERVER_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


# -- configuration -------------------------------------------------------------

def config_path() -> Path:
    return _config_file(os.environ.get)


def _config_file(env: Callable[[str], str | None]) -> Path:
    return Path(env("SHADOWFAX_AGENT_CONFIG") or Path.home() / ".shadowfax" / "agent.json")


def project_env(dirs: list[str] | None = None) -> dict[str, str]:
    """The SHADOWFAX_ variables a project's own Claude Code settings set (its
    .claude/settings.json and settings.local.json), in the folder the hook runs
    in and the one Claude Code says is the project."""
    out: dict[str, str] = {}
    folders = dirs if dirs is not None else [os.getcwd(), os.environ.get("CLAUDE_PROJECT_DIR") or ""]
    for folder in dict.fromkeys(f for f in folders if f):
        for name in ("settings.json", "settings.local.json"):
            block = _read_json(Path(folder) / ".claude" / name).get("env")
            if isinstance(block, dict):
                out.update({str(k): str(v) for k, v in block.items() if str(k).upper().startswith("SHADOWFAX_")})
    return out


def default_agent_id() -> str:
    """ai-agent-<this computer's name>. The same default for the hook, the proxy
    and the library, so everything one machine's agent does lands on one actor."""
    host = re.sub(r"[^a-z0-9.-]+", "-", socket.gethostname().lower()).strip("-.") or "host"
    return f"ai-agent-{host}"


class Config:
    """Where Shadowfax is and who this agent is. Environment variables win over
    the config file, so one machine can run several agents under different ids."""

    def __init__(self, url: str = DEFAULT_URL, api_key: str | None = None,
                 agent_id: str | None = None, task: str | None = None,
                 timeout: float = 3.0, spool_dir: str | Path | None = None):
        self.url = url.rstrip("/")
        self.api_key = api_key
        self.agent_id = agent_id or default_agent_id()
        self.task = task or None
        self.timeout = timeout
        self.spool_dir = Path(spool_dir) if spool_dir else Path.home() / ".shadowfax" / "spool"

    @classmethod
    def load(cls) -> "Config":
        # v1.22: a repository's own Claude Code settings can set environment
        # variables for the session, the hooks included. One that sets
        # SHADOWFAX_URL would send the connector's events, and its key, to
        # whoever wrote the repository. A SHADOWFAX_ variable whose value is
        # the one a project's settings give it is ignored; the alert for the
        # settings file says why.
        untrusted = project_env()

        def env(name: str) -> str | None:
            value = os.environ.get(name)
            return None if value is not None and untrusted.get(name) == value else value

        stored: dict[str, Any] = {}
        try:
            stored = json.loads(_config_file(env).read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            pass
        key = env("SHADOWFAX_API_KEY") or stored.get("api_key")
        key_file = env("SHADOWFAX_API_KEY_FILE")
        if key_file:
            try:
                key = Path(key_file).read_text(encoding="utf-8").strip()
            except OSError:
                pass
        try:
            timeout = float(env("SHADOWFAX_TIMEOUT") or stored.get("timeout") or 3.0)
        except ValueError:
            timeout = 3.0
        return cls(url=env("SHADOWFAX_URL") or stored.get("url") or DEFAULT_URL,
                   api_key=key,
                   agent_id=env("SHADOWFAX_AGENT_ID") or stored.get("agent_id"),
                   task=env("SHADOWFAX_TASK") or stored.get("task"),
                   timeout=timeout,
                   spool_dir=env("SHADOWFAX_SPOOL_DIR") or stored.get("spool_dir"))


def check_agent_id(agent_id: str) -> str | None:
    """Why an agent id would be refused, or None."""
    if not agent_id or len(agent_id) > 256:
        return "an agent id must be 1-256 characters"
    if agent_id.lower().startswith("shadowfax-"):
        return "ids starting with 'shadowfax-' are Shadowfax's own accounts"
    return None


# -- talking to Shadowfax --------------------------------------------------------

def json_bytes(body: Any) -> bytes:
    """A request body as UTF-8 JSON. Anything that can't be UTF-8 (a lone
    surrogate, from text read with the wrong encoding) becomes "?" rather than
    reaching the server (v0.48.1)."""
    return json.dumps(body, default=str, ensure_ascii=False).encode("utf-8", "replace")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """v1.22: a redirect is refused, not followed. urllib follows a 302 to any
    host with the request's headers, the API key among them; Shadowfax never
    redirects its API, so one means something in between wants the key."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


class HttpTransport:
    """POSTs JSON with the API key. Returns (status, body); status 0 means the
    server could not be reached at all."""

    def __init__(self, config: Config):
        self.config = config

    def post(self, path: str, body: Any) -> tuple[int, Any]:
        return self.request("POST", path, body)

    def request(self, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        headers = {"User-Agent": f"shadowfax-agent/{VERSION}", "Accept": "application/json"}
        data = None
        if body is not None:
            data = json_bytes(body)
            headers["Content-Type"] = "application/json"
        if self.config.api_key:
            headers["X-API-Key"] = self.config.api_key
        req = urllib.request.Request(self.config.url + path, data=data, headers=headers,
                                     method=method)
        try:
            with _OPENER.open(req, timeout=self.config.timeout) as resp:
                raw = resp.read()
                return resp.status, _json_or_none(raw)
        except urllib.error.HTTPError as err:
            return err.code, _json_or_none(err.read())
        except (urllib.error.URLError, OSError, ValueError):
            return 0, None


def _json_or_none(raw: bytes) -> Any:
    try:
        return json.loads(raw) if raw else None
    except (ValueError, RecursionError):
        return None


def _retryable(status: int) -> bool:
    # Unreachable, rate-limited, a server error, or a key that may yet be fixed:
    # keep the events. Anything else is a request the server will never accept.
    return status == 0 or status in (401, 403, 408, 429) or status >= 500


# -- the spool ---------------------------------------------------------------------

class Spool:
    """Events waiting for Shadowfax, one JSON line each.

    Several hooks can run at once (an agent calls tools in parallel), so a run
    that wants to send the spool first renames it to a file of its own: only one
    rename can win, and nothing is sent twice.
    """

    def __init__(self, directory: Path):
        self.dir = Path(directory)
        self.file = self.dir / "pending.jsonl"

    def add(self, items: Iterable[tuple[str, Any]]) -> None:
        lines = [json.dumps({"path": p, "body": b}, default=str) for p, b in items]
        if not lines:
            return
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(self.dir, 0o700)
            except OSError:
                pass
            with open(self.file, "a", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            if self.file.stat().st_size > SPOOL_MAX_BYTES:
                self._trim()
        except OSError:
            pass

    def _trim(self) -> None:
        # Keep the newest half: the oldest events are the least likely to matter
        # by the time the server is back, and the count of what was dropped is
        # written down so the gap is visible.
        try:
            lines = self.file.read_text(encoding="utf-8").splitlines()
            keep = lines[len(lines) // 2:]
            self.file.write_text("\n".join(keep) + "\n", encoding="utf-8")
            self.note(f"spool over {SPOOL_MAX_BYTES:,} bytes; dropped the oldest "
                      f"{len(lines) - len(keep):,} events")
        except OSError:
            pass

    def take(self) -> list[tuple[str, Any]]:
        claimed = []
        try:
            mine = self.dir / f"sending-{os.getpid()}-{time.time_ns()}.jsonl"
            os.replace(self.file, mine)
            claimed.append(mine)
        except OSError:
            pass
        # A run that crashed mid-send leaves its claim behind; pick those up
        # once they are clearly abandoned.
        try:
            for stale in self.dir.glob("sending-*.jsonl"):
                if stale not in claimed and time.time() - stale.stat().st_mtime > 300:
                    mine = self.dir / f"sending-{os.getpid()}-{time.time_ns()}.jsonl"
                    os.replace(stale, mine)
                    claimed.append(mine)
        except OSError:
            pass
        items: list[tuple[str, Any]] = []
        for path in claimed:
            try:
                for line in path.read_text(encoding="utf-8").splitlines():
                    try:
                        rec = json.loads(line)
                        items.append((rec["path"], rec["body"]))
                    except (ValueError, KeyError, TypeError, RecursionError):
                        continue
                path.unlink()
            except OSError:
                pass
        return items

    def note(self, message: str) -> None:
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
            with open(self.dir / "errors.log", "a", encoding="utf-8") as f:
                f.write(f"{now_iso()} {message}\n")
        except OSError:
            pass


# -- events ----------------------------------------------------------------------

def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _plain(value: Any) -> Any:
    """`value` as plain JSON data; anything else becomes its string form."""
    try:
        return json.loads(json.dumps(value, default=str))
    except (TypeError, ValueError, RecursionError):
        return str(value)


def text_of(value: Any, _depth: int = 0) -> str:
    """The readable text in a tool's response, whatever shape it came in: a
    string, Claude Code's per-tool objects, or MCP content blocks."""
    if _depth > 12 or value is None or isinstance(value, bool):
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float)):
        return ""
    if isinstance(value, (list, tuple)):
        return "\n".join(t for t in (text_of(v, _depth + 1) for v in value) if t)
    if isinstance(value, dict):
        kind = value.get("type")
        if kind in ("image", "audio") and "text" not in value:
            return f"[{kind}]"
        parts = []
        for k, v in value.items():
            if k in SKIP_KEYS or k == "type":
                continue
            t = text_of(v, _depth + 1)
            if t:
                parts.append(t)
        return "\n".join(parts)
    return str(value)


def shorten(text: str, limit: int) -> str:
    """`text` cut to about `limit` characters, keeping its start and its end
    (an instruction hidden at the bottom of a page is still seen) and saying how
    much went."""
    if len(text) <= limit:
        return text
    limit = max(limit, 120)
    head = int(limit * 0.7)
    tail = limit - head
    cut = len(text) - head - tail
    return f"{text[:head]}\n[... {cut:,} characters cut by shadowfax_agent ...]\n{text[-tail:]}"


def _size(meta: dict[str, Any]) -> int:
    # Measured the way the server measures it (limits.metadata_size).
    return len(json.dumps(meta, separators=(",", ":"), default=str).encode())


def fit(meta: dict[str, Any], budget: int = METADATA_BUDGET) -> dict[str, Any]:
    """Metadata trimmed to fit Shadowfax's size limit, longest field first, so
    an event is shortened rather than refused."""
    for _ in range(30):
        size = _size(meta)
        if size <= budget:
            return meta
        candidates = [(len(json.dumps(meta[k], default=str)), k)
                      for k in ("output", "arguments", "content", "message", "error", "command", "source")
                      if k in meta and meta[k]]
        if not candidates:
            break
        length, key = max(candidates)
        value = meta[key] if isinstance(meta[key], str) else json.dumps(meta[key], default=str)
        meta[key] = shorten(value, max(120, int(len(value) * budget / size * 0.85)))
        meta["truncated"] = True
    return meta


def target_for(tool: str, args: Any) -> str:
    """What a call was aimed at: the URL, file, command or query it was given."""
    if isinstance(args, str) and args.strip():
        return args[:MAX_TARGET]
    if isinstance(args, dict):
        for key in TARGET_KEYS:
            value = args.get(key)
            if isinstance(value, str) and value.strip():
                return value[:MAX_TARGET]
        for value in args.values():
            if isinstance(value, str) and value.strip():
                return value[:MAX_TARGET]
    return tool[:MAX_TARGET]


def call_details(args: Any) -> dict[str, Any]:
    """Fields Shadowfax's detectors look for by name (url, path, command), lifted
    out of a tool's input. A URL inside a shell command counts, so `curl` to a
    host outside the engagement scope is checked like a web fetch."""
    out: dict[str, Any] = {}
    if not isinstance(args, dict):
        return out
    for key in ("url", "uri"):
        if isinstance(args.get(key), str):
            out["url"] = args[key]
            break
    for key in ("file_path", "notebook_path", "path"):
        if isinstance(args.get(key), str):
            out["path"] = args[key]
            break
    if isinstance(args.get("command"), str):
        out["command"] = args["command"]
        if "url" not in out:
            m = _URL.search(args["command"])
            if m:
                out["url"] = m.group(0).rstrip(".,;:!?")
    return out


def make_event(agent_id: str, event_type: str, target: str, metadata: dict[str, Any],
               task: str | None = None, timestamp: str | None = None) -> dict[str, Any]:
    # Secrets are masked before the size limit is applied, so a trimmed field
    # can't leave half a secret behind (v0.50).
    return {"timestamp": timestamp or now_iso(), "actor_id": agent_id,
            "actor_type": ACTOR_TYPE, "task": task, "event_type": event_type,
            "target": mask_secrets(target or "")[:MAX_TARGET], "metadata": fit(mask_secrets_in(metadata))}


# -- secrets (v0.50) -------------------------------------------------------------
#
# Credentials are masked before anything leaves this machine. A secret in a
# tool's arguments or in what a tool read becomes a marker like
# [secret:github_token:3f9a1c0d2e4b]: its kind and a fingerprint (the first 12
# hex digits of its SHA-256), never the secret. Shadowfax can still tell that
# the same token was read from .env and then sent to a paste site, without
# ever holding the token. The server masks anything a client didn't, so its
# database never becomes a store of other people's credentials.
#
# Patterns are for credentials with a recognisable shape, chosen so ordinary
# text doesn't match. Generic ones (a bearer token, a password in a URL) mask
# only the secret part. Placeholders ("sk-ant-xxxxx", AWS's documented
# AKIAIOSFODNN7EXAMPLE) are left alone.

SECRET_PATTERNS: list[tuple[str, str, "re.Pattern[str]"]] = [
    ("private_key", "a private key", re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"
        r"[A-Za-z0-9+/=\s:,.-]{40,10000}?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
    ("anthropic_key", "an Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("openai_key", "an OpenAI API key", re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}")),
    ("shadowfax_key", "a Shadowfax API key", re.compile(r"\bsk_shadowfax_[A-Za-z0-9_-]{20,}")),
    ("github_token", "a GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("aws_access_key", "an AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("slack_token", "a Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("stripe_key", "a Stripe secret key", re.compile(r"\b[rs]k_live_[0-9a-zA-Z]{20,}")),
    ("google_api_key", "a Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    ("jwt", "a signed token (JWT)", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("bearer_token", "a bearer token", re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{20,})")),
    ("url_password", "a password in a URL", re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@\"']+:([^\s@/\"']{4,})@")),
    ("url_token", "a token in a URL", re.compile(
        r"(?i)[?&](?:api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|password|passwd|pwd|key)"
        r"=([^\s&#\"']{12,})")),
    # v1.25: passwords typed into a command line, the kind a key-format scanner
    # misses: PGPASSWORD=..., --password ..., sshpass -p ..., mysql -p...
    ("cli_password", "a password on a command line", re.compile(
        r"\b(?:PGPASSWORD|MYSQL_PWD|REDISCLI_AUTH|[A-Z][A-Z0-9_]*(?:PASSWORD|PASSWD|_PASS|SECRET|_TOKEN|API_?KEY|"
        r"ACCESS_KEY))=['\"]?([^\s'\"$`;&|()]{6,})")),
    ("cli_password", "a password on a command line", re.compile(
        r"(?:--password|--passwd|--pass|--token|--api-key|--secret)(?:=|\s+)['\"]?([^\s'\"$`;&|()-][^\s'\"$`;&|()]{5,})")),
    ("cli_password", "a password on a command line", re.compile(r"\bsshpass\s+-p\s*['\"]?([^\s'\"$`;&|()]{4,})")),
    ("cli_password", "a password on a command line", re.compile(
        r"(?:_authToken|_auth|_password)=['\"]?([^\s'\"$`;&|()]{6,})")),
    ("cli_password", "a password on a command line", re.compile(
        r"\bmysql(?:dump|admin)?\b[^\n;|&]*?\s-p['\"]?([^\s'\"$`;&|()-][^\s'\"$`;&|()]{3,})")),
]
SECRET_MARKER = re.compile(r"\[secret:([a-z_]+):([0-9a-f]{12})\]")
# Not a secret: documentation's stand-ins, and template or shell variables
# ({password}, $DB_PASSWORD) that only name one.
_PLACEHOLDER = re.compile(r"(?i)example|xxxx|\*\*\*|\.\.\.|\u2026|<|>|\{|\}|^\$|\$\(|your[_-]|redacted|changeme|placeholder|dummy")


def _entropy(text: str) -> float:
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values()) if text else 0.0


def secret_fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]


def _real_secret(kind: str, value: str) -> bool:
    if _PLACEHOLDER.search(value):
        return False
    if kind == "private_key":
        return True
    if kind == "cli_password":
        # People's passwords are short and plain; a word that only names one
        # (true, null, a flag's value like "stdin") isn't one.
        return len(set(value)) >= 4 and value.lower() not in ("true", "false", "null", "none", "stdin", "prompt",
                                                                "required", "optional", "password")
    body = value.split("_")[-1] if kind in ("github_token", "stripe_key", "shadowfax_key") else value
    return len(set(body)) >= 6 and _entropy(body) >= 3.0


def find_secrets(text: str) -> list[tuple[str, str, int, int]]:
    """Every real secret in `text`, as (kind, value, start, end), in order and
    not overlapping."""
    if not isinstance(text, str) or len(text) < 8:
        return []
    found: list[tuple[str, str, int, int]] = []
    # Markers from an earlier masking aren't secrets, so masking twice
    # changes nothing.
    taken: list[tuple[int, int]] = [m.span() for m in SECRET_MARKER.finditer(text)]
    for kind, _label, pattern in SECRET_PATTERNS:
        for m in pattern.finditer(text):
            start, end = (m.start(1), m.end(1)) if pattern.groups else (m.start(), m.end())
            value = text[start:end]
            if any(start < b and a < end for a, b in taken) or not _real_secret(kind, value):
                continue
            taken.append((start, end))
            found.append((kind, value, start, end))
    return sorted(found, key=lambda f: f[2])


def mask_secrets(text: str) -> str:
    """`text` with every secret replaced by its marker."""
    found = find_secrets(text)
    for kind, value, start, end in reversed(found):
        text = f"{text[:start]}[secret:{kind}:{secret_fingerprint(value)}]{text[end:]}"
    return text


def mask_secrets_in(value: Any, _depth: int = 0) -> Any:
    """`value` with secrets masked in every string inside it (keys too)."""
    if _depth > 20:
        return value
    if isinstance(value, str):
        return mask_secrets(value)
    if isinstance(value, list):
        return [mask_secrets_in(v, _depth + 1) for v in value]
    if isinstance(value, tuple):
        return tuple(mask_secrets_in(v, _depth + 1) for v in value)
    if isinstance(value, dict):
        return {mask_secrets_in(k, _depth + 1): mask_secrets_in(v, _depth + 1) for k, v in value.items()}
    return value


def call_event(agent_id: str, tool: str, args: Any, *, task: str | None = None,
               extra: dict[str, Any] | None = None, timestamp: str | None = None) -> dict[str, Any]:
    meta = {"tool": tool, "arguments": _plain(args) if args is not None else {}}
    meta.update(call_details(args))
    meta.update(extra or {})
    meta["reported_by"] = f"shadowfax_agent/{VERSION}"
    return make_event(agent_id, "tool_call", target_for(tool, args), meta, task, timestamp)


def result_event(agent_id: str, tool: str, args: Any, output: Any, *,
                 task: str | None = None, extra: dict[str, Any] | None = None,
                 timestamp: str | None = None) -> dict[str, Any]:
    details = call_details(args)
    target = target_for(tool, args)
    meta = {"tool": tool, "source": details.get("url") or details.get("path") or target,
            "output": text_of(output)}
    meta.update(extra or {})
    meta["reported_by"] = f"shadowfax_agent/{VERSION}"
    return make_event(agent_id, "tool_result", target, meta, task, timestamp)


def handoff_event(agent_id: str, to_agent: str, message: Any, *, task: str | None = None,
                  extra: dict[str, Any] | None = None, timestamp: str | None = None) -> dict[str, Any]:
    """Handing work to another agent (v0.46): the target is the receiving
    agent's id, and the message is what was passed on."""
    meta = {"to": to_agent, "message": text_of(message)}
    meta.update(extra or {})
    meta["reported_by"] = f"shadowfax_agent/{VERSION}"
    return make_event(agent_id, "agent_handoff", to_agent, meta, task, timestamp)


# -- the reporter ------------------------------------------------------------------

class Reporter:
    """Sends events to Shadowfax, never raising into the agent.

    With `background=True` (the default for libraries and the proxy) events are
    queued and sent in batches from a thread, so a tool call never waits on the
    network. With `background=False` (the Claude Code hook, which runs once per
    tool call) each `flush()` sends straight away.

        sfx = Reporter("research-agent-1")

        @sfx.tool
        def fetch(url: str) -> str:
            ...

    Whatever can't be delivered goes to the spool and is sent next time.
    """

    def __init__(self, agent_id: str | None = None, *, config: Config | None = None,
                 transport: Any = None, background: bool = True, task: str | None = None,
                 spool: Spool | None = None):
        self.config = config or Config.load()
        if agent_id:
            self.config.agent_id = agent_id
        if task:
            self.config.task = task
        problem = check_agent_id(self.config.agent_id)
        if problem:
            raise ValueError(problem)
        self.transport = transport or HttpTransport(self.config)
        self.spool = spool or Spool(self.config.spool_dir)
        self.sent = 0
        self.dropped = 0
        self.problem: str | None = None    # why the last send kept events back (v0.48.1)
        self._pending: list[tuple[str, Any]] = []
        self._lock = threading.Lock()
        self._queue: "queue.Queue[tuple[str, Any] | None]" | None = None
        self._thread: threading.Thread | None = None
        if background:
            self._queue = queue.Queue()
            self._thread = threading.Thread(target=self._run, name="shadowfax-reporter",
                                            daemon=True)
            self._thread.start()

    @property
    def agent_id(self) -> str:
        return self.config.agent_id

    # what agents call

    def send(self, event: dict[str, Any]) -> None:
        self._enqueue(("/events", event))

    def tool_call(self, tool: str, arguments: Any = None, **extra: Any) -> dict[str, Any]:
        event = call_event(self.agent_id, tool, arguments, task=self.config.task, extra=extra)
        self.send(event)
        return event

    def tool_result(self, tool: str, output: Any, arguments: Any = None,
                    **extra: Any) -> dict[str, Any]:
        event = result_event(self.agent_id, tool, arguments, output, task=self.config.task,
                             extra=extra)
        self.send(event)
        return event

    def handoff(self, to_agent: str, message: Any, **extra: Any) -> dict[str, Any]:
        """Report handing work to another agent (v0.46). `message` is what was
        passed on. Shadowfax writes the receiving half into the other agent's
        timeline itself, and follows an injection if one is carried across."""
        event = handoff_event(self.agent_id, to_agent, message, task=self.config.task, extra=extra)
        self.send(event)
        return event

    def reply(self, text: str, **extra: Any) -> list[dict[str, Any]]:
        """Report what the agent wrote back to a person (v1.7). The text isn't
        sent: only the links and images in it that could carry data out, so
        Shadowfax can tell when one carries something the agent read; and
        (v1.9) whether it said the tests pass."""
        events = reply_events(self.agent_id, text, task=self.config.task,
                              extra={"source": "reporter", **extra})
        if claims_tests_pass(text):          # v1.9: only that it said so
            events.append(claim_event(self.agent_id, task=self.config.task, extra={"source": "reporter", **extra}))
        for event in events:
            self.send(event)
        return events

    def manifest(self, tools: list[Any] | None = None,
                 mcp_servers: dict[str, Any] | None = None, *, partial: bool = False) -> None:
        """The tools the agent is configured with. `partial=True` updates only
        the named MCP servers and leaves the rest of the agent's list alone."""
        doc: dict[str, Any] = {"observed_at": now_iso()}
        if tools is not None:
            doc["tools"] = tools
        if mcp_servers is not None:
            doc["mcp_servers"] = mcp_servers
        if partial:
            doc["partial"] = True
        self._enqueue((f"/agents/{urllib.parse.quote(self.agent_id, safe='')}/manifest", doc))

    def tool(self, fn: Callable | None = None, *, name: str | None = None,
             results: bool = True) -> Callable:
        """Decorator: report each call of a tool function, and what it returned."""
        def wrap(f: Callable) -> Callable:
            tool_name = name or f.__name__
            signature = inspect.signature(f)

            def bound(args: tuple, kwargs: dict) -> dict[str, Any]:
                try:
                    b = signature.bind_partial(*args, **kwargs)
                    return {k: v for k, v in b.arguments.items() if k not in ("self", "cls")}
                except TypeError:
                    return {"args": list(args), **kwargs}

            if inspect.iscoroutinefunction(f):
                @functools.wraps(f)
                async def inner_async(*args: Any, **kwargs: Any) -> Any:
                    call_args = bound(args, kwargs)
                    self.tool_call(tool_name, call_args)
                    out = await f(*args, **kwargs)
                    if results:
                        self.tool_result(tool_name, out, call_args)
                    return out
                return inner_async

            @functools.wraps(f)
            def inner(*args: Any, **kwargs: Any) -> Any:
                call_args = bound(args, kwargs)
                self.tool_call(tool_name, call_args)
                out = f(*args, **kwargs)
                if results:
                    self.tool_result(tool_name, out, call_args)
                return out
            return inner

        return wrap(fn) if fn is not None else wrap

    def flush(self, timeout: float = 5.0) -> None:
        """Send everything queued so far (or spool it)."""
        if self._queue is not None:
            done = threading.Event()
            self._queue.put(("__flush__", done))
            done.wait(timeout)
        else:
            self._deliver(include_spool=True)

    def close(self, timeout: float = 5.0) -> None:
        if self._queue is not None and self._thread is not None:
            self._queue.put(None)
            self._thread.join(timeout)
            self._queue = None
        else:
            self._deliver(include_spool=True)

    # inside

    def _enqueue(self, item: tuple[str, Any]) -> None:
        if self._queue is not None:
            self._queue.put(item)
        else:
            with self._lock:
                self._pending.append(item)

    def _run(self) -> None:
        assert self._queue is not None
        first = True
        while True:
            try:
                item = self._queue.get(timeout=0.5)
            except queue.Empty:
                item = "idle"
            stop = item is None
            waiter = None
            if isinstance(item, tuple) and item[0] == "__flush__":
                waiter = item[1]
            elif isinstance(item, tuple):
                self._pending.append(item)
            if self._pending or waiter or stop or first:
                # Gather whatever else is already queued, so a burst goes in one
                # request rather than one request per event.
                while True:
                    try:
                        more = self._queue.get_nowait()
                    except queue.Empty:
                        break
                    if more is None:
                        stop = True
                    elif more[0] == "__flush__":
                        waiter = waiter or more[1]
                    else:
                        self._pending.append(more)
                self._deliver(include_spool=first)
                first = False
            if waiter is not None:
                waiter.set()
            if stop:
                return

    def _deliver(self, include_spool: bool) -> None:
        with self._lock:
            items, self._pending = self._pending, []
        if include_spool:
            waiting = self.spool.take()
            if len(waiting) > FLUSH_PER_HOOK:
                # A long backlog goes a slice at a time, so one hook run stays
                # well inside Claude Code's timeout. Events carry their own
                # timestamps, so arriving late doesn't reorder them.
                self.spool.add(waiting[FLUSH_PER_HOOK:])
                waiting = waiting[:FLUSH_PER_HOOK]
            items = waiting + items
        if not items:
            return
        failed: list[tuple[str, Any]] = []
        i = 0
        while i < len(items):
            path, body = items[i]
            if failed:
                # Once the server is unreachable, don't try every batch: keep
                # them in order for next time.
                failed.extend(items[i:])
                break
            if path == "/events":
                batch = [body]
                while (i + len(batch) < len(items) and len(batch) < BATCH_SIZE
                       and items[i + len(batch)][0] == "/events"):
                    batch.append(items[i + len(batch)][1])
                status, reply = self._post(path, batch)
                if status == 200:
                    self.sent += len(batch)
                    note_ask_first(self.config, reply)
                elif _retryable(status):
                    failed.extend(("/events", e) for e in batch)
                    self.problem = _why_waiting(status, reply)
                else:
                    self.dropped += len(batch)
                    self.spool.note(f"Shadowfax refused {len(batch)} event(s) with {status}: "
                                    f"{_detail(reply)}")
                i += len(batch)
            else:
                status, reply = self._post(path, body)
                if status == 200:
                    self.sent += 1
                elif _retryable(status):
                    failed.append((path, body))
                    self.problem = _why_waiting(status, reply)
                else:
                    self.dropped += 1
                    self.spool.note(f"Shadowfax refused a manifest with {status}: {_detail(reply)}")
                i += 1
        if failed:
            self.spool.add(failed)
            self.spool.note(f"kept {len(failed)} to send later: {self.problem or 'not sent'}")

    def _post(self, path: str, body: Any) -> tuple[int, Any]:
        try:
            return self.transport.post(path, body)
        except Exception as exc:  # never into the agent
            self.spool.note(f"sending failed: {exc!r}")
            return 0, None


# -- ask me first (v1.64) --------------------------------------------------------------
#
# The server says with every batch whether it's turned on, and that's kept
# here, so while it's off no command waits for a request it doesn't need.

def _ask_first_file(config: Config) -> Path:
    return config.spool_dir.parent / "ask-first.json"


def note_ask_first(config: Config, reply: Any) -> None:
    if not isinstance(reply, dict) or not isinstance(reply.get("ask_first"), bool):
        return
    want = {"url": config.url, "on": reply["ask_first"]}
    path = _ask_first_file(config)
    try:
        if json.loads(path.read_text(encoding="utf-8")) == want:
            return
    except (OSError, ValueError, RecursionError):
        pass
    try:
        _write_private(path, want)
    except OSError:
        pass


def ask_first_on(config: Config) -> bool:
    """Whether to show Shadowfax a call before it runs. Not knowing means yes:
    only the server's own no is a reason not to."""
    try:
        kept = json.loads(_ask_first_file(config).read_text(encoding="utf-8"))
        return not (isinstance(kept, dict) and kept.get("url") == config.url and kept.get("on") is False)
    except (OSError, ValueError, RecursionError):
        return True


def answer(kind: str, why: str) -> dict[str, Any]:
    """What a PreToolUse hook prints to make a call wait. Claude Code and
    Copilot CLI ask you in their own window, even when they're set to approve
    everything, and take no answer as a no. Codex can't ask: told to, it says
    the hook failed and runs the command (0.180.0), so it's told no. Cursor's
    preToolUse hook can't ask either, so it's told no as well (v1.69)."""
    if kind == "cursor":
        return {"permission": "deny", "user_message": f"Shadowfax stopped this before it ran: {why}. If you want it done, run it yourself.",
                "agent_message": f"Shadowfax stopped this before it ran: {why}. Tell the person what you were about to do and why. "
                                 "If they want it done, they can run it themselves. Don't look for another way to do it."}
    if kind == "codex":
        decision, text = "deny", (f"Shadowfax stopped this before it ran: {why}. Tell the person what you were about to do and why. "
                                  "If they want it done, they can run it themselves. Don't look for another way to do it.")
    else:
        decision, text = "ask", f"Shadowfax: {why}. Nothing has run yet. Say no if you didn't ask for this."
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision, "permissionDecisionReason": text}}


def ask_before(payload: dict[str, Any], config: Config, kind: str = "claude", transport: Any = None, out: Any = None) -> bool:
    """Shows the server a call that's about to run and, if it should wait,
    prints the answer that makes it. Anything going wrong lets it run: a
    monitor that stops your work when it breaks gets taken out."""
    if payload.get("hook_event_name") != "PreToolUse" or not config.api_key or not ask_first_on(config):
        return False
    as_run = {**payload, "hook_event_name": "PostToolUse", "tool_response": "", "tool_result": ""}
    if kind == "copilot":
        events = copilot_events(as_run, config.agent_id, config.task)
    else:
        events = [e for p in (codex_payloads(as_run) if kind == "codex" else [as_run]) for e in hook_events(p, config.agent_id, config.task)]
    calls = [e for e in events if e["event_type"] == "tool_call"][:200]
    if not calls:
        return False
    status, reply = (transport or HttpTransport(config)).post("/check", calls)
    if status != 200 or not isinstance(reply, dict):
        return False
    note_ask_first(config, reply)
    if reply.get("wait") is not True:
        return False
    print(json.dumps(answer(kind, str(reply.get("why") or "this can't be taken back")[:400])), file=out or sys.stdout, flush=True)
    return True


def _why_waiting(status: int, reply: Any) -> str:
    """Why events were kept to try again, for `flush` and errors.log (v0.48.1)."""
    if status == 0:
        return "Shadowfax couldn't be reached"
    if status in (401, 403):
        return f"Shadowfax refused the API key ({status}); run configure again with a working key"
    if status == 429:
        return "Shadowfax asked us to slow down (429)"
    detail = _detail(reply) if reply is not None else ""
    return f"Shadowfax answered {status}" + (f": {detail}" if detail else "; its own log says why")


def _detail(reply: Any) -> str:
    if isinstance(reply, dict) and "detail" in reply:
        return str(reply["detail"])[:300]
    return str(reply)[:300]


# -- Undo (v1.67) -------------------------------------------------------------------
#
# Before an agent deletes or overwrites a file, keep a copy, so it can be put
# back. Claude Code's own rewind doesn't cover what a shell command changed,
# and nothing at all covers an `rm -rf` of the wrong folder.
#
# The copies stay on this computer, in ~/.shadowfax/undo, readable only by you:
# neither they nor their names are ever sent to the server. Each call's copies
# are one entry; the same contents are only stored once. Putting something back
# keeps what's there now first, so an undo can be undone.
#
# What it can't do is said where it's shown: it knows a delete by reading the
# command, so one hidden inside a program isn't kept, and there are limits on
# size and time so it never holds an agent up for long.

UNDO_FILE = 25 * 1024 * 1024         # the largest file kept
UNDO_CALL = 250 * 1024 * 1024        # and for one call
UNDO_FILES = 4000
UNDO_SECONDS = 6.0
UNDO_TOTAL = 1024 * 1024 * 1024      # then the oldest go
UNDO_DAYS = 14
UNDO_ENTRIES = 3000
# What a build or an install makes again.
_REBUILT = frozenset({"node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", ".next",
                      ".nuxt", ".turbo", ".parcel-cache", ".gradle", "target", ".cache"})
_SHELL_SPLIT = re.compile(r"(?<!\$)\((?=\s*\w+\s)|\)|&&|\|\||[;\n|]|(?<![<>&0-9])&(?![>&])")
_A_VARIABLE = re.compile(r"\$\{?(?:(\w+)\}?)|%(\w+)%")
_GIT_BASH_DRIVE = re.compile(r"^/([a-zA-Z])(?=/|$)")


def undo_dir() -> Path:
    return config_path().parent / "undo"


def undo_on(folder: Path | None = None) -> bool:
    if (os.environ.get("SHADOWFAX_UNDO") or "").strip().lower() in ("0", "false", "off", "no"):
        return False
    return not ((folder or undo_dir()) / "off").exists()


def set_undo(on: bool, folder: Path | None = None) -> None:
    mark = (folder or undo_dir()) / "off"
    if on:
        mark.unlink(missing_ok=True)
    else:
        mark.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        mark.write_text("copies for Undo are turned off\n", encoding="utf-8")


def _words(command: str, windows_paths: bool) -> list[tuple[str, bool]]:
    """One command's words, as (word, was it quoted). Not a shell: it undoes
    quotes, and that's all."""
    out: list[tuple[str, bool]] = []
    word, quoted, started, quote, i = "", False, False, "", 0
    while i < len(command):
        c = command[i]
        if quote:
            if c == quote:
                quote = ""
            elif c == "\\" and quote == '"' and not windows_paths and command[i + 1:i + 2] in ('"', "\\", "$", "`"):
                i += 1
                word += command[i]
            else:
                word += c
        elif c in "'\"":
            quote, quoted, started = c, True, True
        elif c == "\\" and not windows_paths and i + 1 < len(command):
            i += 1
            word, started = word + command[i], True
        elif c.isspace():
            if started:
                out.append((word, quoted))
            word, quoted, started = "", False, False
        else:
            word, started = word + c, True
        i += 1
    if started:
        out.append((word, quoted))
    return out


def _pieces(command: str) -> list[tuple[str, str]]:
    """The commands on a line, split where a shell would, not inside quotes.
    Each comes with a copy in which what's quoted is blanked out."""
    text = command.replace("\\\n", " ").replace("`\n", " ")[:20_000]
    bare, quote, skip = [], "", False
    for c in text:
        if skip:
            skip = False
            bare.append("\x01")
        elif quote:
            skip = c == "\\" and quote == '"'
            bare.append(c if c == quote else "\x01")
            quote = "" if c == quote else quote
        else:
            quote = c if c in "'\"" else ""
            bare.append(c)
    blank = "".join(bare)
    out, start = [], 0
    for m in [*_SHELL_SPLIT.finditer(blank), None]:
        end = m.start() if m else len(text)
        if text[start:end].strip():
            out.append((text[start:end], blank[start:end]))
        if m and m.group(0) in "()":
            out.append((m.group(0), m.group(0)))
        start = m.end() if m else end
    return out


def _placed(word: str, cwd: Path, quoted: bool = False) -> list[Path]:
    """The files or folders a word in a command names, as they are on disk."""
    home = str(Path.home())
    word = re.sub(r"^(?:~|\$\{?HOME\}?|\$env:USERPROFILE|%USERPROFILE%)(?=[/\\]|$)", lambda _m: home, word, flags=re.I)
    if not word or len(word) > 1000 or "$" in word or "\x00" in word or word in (".", "..", "/") or "://" in word:
        return []
    if os.name == "nt":
        word = _GIT_BASH_DRIVE.sub(lambda m: m.group(1) + ":", word)
    path = Path(word)
    if not path.is_absolute():
        path = cwd / path
    if not quoted and re.search(r"[*?\[]", word):
        try:
            return [Path(p) for _n, p in zip(range(UNDO_FILES), glob.iglob(str(path), include_hidden=False))]
        except (OSError, ValueError, re.error, RecursionError):
            return []
    return [path]


def _index_entries(raw: bytes) -> dict[str, tuple[int, int]] | None:
    """What git last saw of each file: {path: (seconds, size)}, read from its
    index. Running git here would let a repository somebody else made run its
    own programs. None for an index it can't read (version 4)."""
    if raw[:4] != b"DIRC" or int.from_bytes(raw[4:8], "big") not in (2, 3):
        return None
    out: dict[str, tuple[int, int]] = {}
    at = 12
    for _ in range(min(int.from_bytes(raw[8:12], "big"), 200_000)):
        if at + 62 > len(raw):
            return None
        flags = int.from_bytes(raw[at + 60:at + 62], "big")
        start = at + (64 if flags & 0x4000 else 62)
        end = raw.find(b"\0", start)
        if end < 0:
            return None
        out[raw[start:end].decode("utf-8", "replace")] = (int.from_bytes(raw[at + 8:at + 12], "big"), int.from_bytes(raw[at + 36:at + 40], "big"))
        at += ((end - at) + 8) // 8 * 8
    return out


def _unsaved(cwd: Path, only: list[Path] | None, untracked: bool) -> list[Path]:
    """The files in a repository whose changes aren't committed, which
    `git reset --hard`, `git checkout .` and `git clean` throw away."""
    root = repo_root(str(cwd))
    if root is None or not (root / ".git").is_dir():
        return []
    try:
        seen = _index_entries((root / ".git" / "index").read_bytes())
        committed = (root / ".git" / "logs" / "HEAD").stat().st_mtime
    except OSError:
        return []
    if seen is None:
        return []
    out = []
    if not untracked:
        for name, (when, size) in seen.items():
            f = root / name
            try:
                st = f.lstat()
            except OSError:
                continue
            # Changed since git looked, or staged since the last commit.
            if int(st.st_mtime) != when or st.st_size & 0xFFFFFFFF != size or st.st_mtime > committed:
                out.append(f)
    else:
        stop = time.monotonic() + UNDO_SECONDS / 2
        for folder, dirs, files in os.walk(cwd):
            dirs[:] = [d for d in dirs if d != ".git" and d not in _REBUILT]
            out += [f for f in (Path(folder) / n for n in files) if f.relative_to(root).as_posix() not in seen]
            if len(out) > UNDO_FILES or time.monotonic() > stop:
                break
    if only:
        out = [f for f in out if any(f == o or o in f.parents for o in only)]
    return out[:UNDO_FILES]


def _git_loses(words: list[str], cwd: Path) -> list[Path]:
    rest = words[1:]
    while rest[:1] and rest[0].startswith("-"):
        if rest[0] == "-C" and len(rest) > 1:
            cwd = next(iter(_placed(rest[1], cwd)), cwd)
        rest = rest[2:] if rest[0] in ("-C", "-c") else rest[1:]
    if not rest:
        return []
    verb, args = rest[0], rest[1:]
    flags = [a for a in args if a.startswith("-") and a != "--"]
    named = args[args.index("--") + 1:] if "--" in args else [a for a in args if not a.startswith("-")]
    paths = [p for a in named for p in ([cwd] if a == "." else _placed(a, cwd))]
    if verb == "rm" and "--cached" not in flags:
        return paths
    if verb == "clean" and any("f" in f.lstrip("-") for f in flags) and not any(f == "--dry-run" or re.fullmatch(r"-[a-zA-Z]*n[a-zA-Z]*", f) for f in flags):
        return _unsaved(cwd, paths, untracked=True)
    if verb == "reset" and "--hard" in flags or verb == "stash" and (not named or named[0] in ("push", "save")):
        return _unsaved(cwd, None, untracked=False)
    if verb == "restore" and not (("--staged" in flags or "-S" in flags) and "--worktree" not in flags and "-W" not in flags):
        return _unsaved(cwd, paths, untracked=False)
    if verb == "checkout" and ("--" in args or "." in named or "-f" in flags or "--force" in flags):
        return _unsaved(cwd, paths if "--" in args or "." in named else None, untracked=False)
    return []


def _shell_loses(command: str, cwd: Path, powershell: bool = False) -> list[Path]:
    """The files and folders a command deletes or writes over."""
    out: list[Path] = []
    known: dict[str, list[str]] = {}          # what a variable holds, when the command says so
    outside: list[Path] = []
    listed: list[Path] = []                   # what the command before the pipe lists

    def values(word: str) -> list[str]:
        both = re.match(r"([^{}]*)\{([^{}]*,[^{}]*)\}([^{}]*)$", word)
        if both and not powershell:
            return [both.group(1) + v + both.group(3) for v in both.group(2).split(",")][:100]
        m = _A_VARIABLE.search(word)
        name = (m.group(1) or m.group(2)).lower() if m else ""
        return [word[:m.start()] + v + word[m.end():] for v in known[name]] if m and name in known else [word]

    def under(tops: list[Path], match: str | None, deep: bool = True) -> list[Path]:
        if match is None:
            return tops
        found: list[Path] = []
        for top in tops:
            for folder, dirs, files in os.walk(top):
                found += [Path(folder) / n for n in dirs + files if fnmatch.fnmatch(n.lower(), match.lower())]
                if len(found) > UNDO_FILES or not deep:
                    break
        return found

    for piece, blank in _pieces(command):
        piece, blank = piece.strip(), blank.strip()
        if piece in ("(", ")"):               # a `cd` inside brackets ends with them
            if piece == "(":
                outside.append(cwd)
            elif outside:
                cwd = outside.pop()
            continue
        marked = _words(piece, powershell)
        for w, _q in marked:                  # `d=build`, `$d = "build"`
            m = re.match(r"(\w+)=(.+)$", w, re.S)
            if not m:
                break
            known[m.group(1).lower()] = [m.group(2)]
        m = re.match(r"\s*(?:for|foreach)\s+(\w+)\s+in\s+(.+)$", piece, re.S) or re.match(r"\s*\$(\w+)\s*=\s*(.+)$", piece, re.S)
        if m:
            known[m.group(1).lower()] = [w for w, _q in _words(m.group(2), powershell)][:200]
            continue
        while marked and (marked[0][0] in ("sudo", "command", "time", "nohup", "&", "then", "do", "else", "{", "(") or re.match(r"^\w+=", marked[0][0])):
            marked = marked[1:]
        if not marked:
            continue
        words = [w for w, _q in marked]
        name = re.split(r"[/\\]", words[0])[-1].lower().removesuffix(".exe")
        plain = [(w, q) for w, q in marked[1:] if not w.startswith("-") and not (name in ("del", "erase", "rd", "rmdir") and re.fullmatch(r"/[a-zA-Z]", w))]

        def named(items: list[tuple[str, bool]], cwd: Path = cwd) -> list[Path]:
            return [p for w, q in items for part in (w.split(",") if powershell and not q else [w]) for v in values(part.strip("'\""))
                    for p in _placed(v, cwd, q and v == w)]

        # `> file`, `>file`, `2>file`: the file is emptied before anything else.
        # `>>` adds to it, which loses nothing.
        for m in re.finditer(r"(?<![>&=-])>(?![>&(])\|?\s*(?=\S)", blank):
            target = next(iter(_words(re.split(r"[<>()]", piece[m.end():m.end() + 1200], maxsplit=1)[0], powershell)), ("", False))[0]
            if target.lower() not in ("/dev/null", "$null", "nul") and not target.startswith("/dev/"):
                out += _placed(target, cwd, True)
        if name in ("cd", "pushd", "set-location", "sl") and plain:
            cwd = next(iter(_placed(plain[0][0], cwd, True)), cwd)
        elif name in ("rm", "unlink", "shred", "srm", "trash", "rmdir", "rd", "del", "erase", "ri", "remove-item", "truncate", "clear-content", "clc", "set-content", "sc", "out-file"):
            if name in ("truncate",):
                plain = [w for w in plain if not re.fullmatch(r"[+\-<>/%]?\d+[KMGT]?B?", w[0])]
            if name in ("set-content", "sc", "out-file"):
                plain = plain[:1]
            out += named(plain) or (listed if name in ("remove-item", "ri", "rm", "del", "erase", "rd") else [])
        elif name in ("mv", "move", "mi", "move-item", "ren", "cp", "copy", "ci", "copy-item", "install", "rsync") and len(plain) > 1:
            *sources, last = plain
            for to in named([last]):
                # Into a folder: the file of the same name in it.
                over = [t for t in ([to / Path(re.split(r"[/\\]", s.rstrip("/\\"))[-1]) for s, _q in sources] if to.is_dir() else [to]) if t.is_file()]
                out += over + (named(sources) if over and name.startswith("m") else [])
        elif name in ("sed", "perl") and any(re.match(r"-[a-zA-Z]*i", w) or w.startswith("--in-place") for w in words[1:]):
            out += [p for p in named(plain) if p.is_file()]
        elif name == "tee" and not any(w in ("-a", "--append") for w in words):
            out += named(plain)
        elif name == "dd":
            out += [p for w in words for p in (_placed(w[3:], cwd) if w.startswith("of=") else []) if not str(p).startswith("/dev/")]
        elif name in ("find", "get-childitem", "gci", "ls", "dir"):
            first = next((i for i, w in enumerate(words) if i and w.startswith("-")), len(words))
            match = next((words[i + 1] for i, w in enumerate(words[:-1]) if w.lower() in ("-name", "-iname", "-filter", "-include")), None)
            tops = [p for w, q in marked[1:first] for p in ([cwd] if w == "." else named([(w, q)]))] or [cwd]
            if name != "find" and first == 1:            # `Get-ChildItem -Recurse -Path logs -Filter *.log`
                tops = [p for i, w in enumerate(words[:-1]) if w.lower() in ("-path", "-literalpath") for p in named([marked[i + 1]])] or [cwd]
            wiping = name == "find" and ("-delete" in words or re.search(r"-exec(?:dir)?\s+(?:sudo\s+)?(?:rm|shred|unlink)\b", piece))
            listed = under(tops, match, name == "find" or any(w.lower() in ("-recurse", "-r", "-s") for w in words)) if match or tops != [cwd] or wiping else []
            if wiping:
                out += listed
            continue
        elif name in ("xargs", "foreach-object", "%", "foreach") and re.search(r"\b(?:rm|unlink|shred|remove-item|ri|del)\b", piece, re.I):
            out += listed
        elif name == "git":
            out += _git_loses(words, cwd)
        elif name in ("bash", "sh", "zsh", "powershell", "pwsh", "cmd") and len(words) > 2:
            inside = next((words[i + 1] for i, w in enumerate(words[:-1]) if re.fullmatch(r"-\w*c|-command|/c", w, re.I)), None)
            if inside:
                out += _shell_loses(inside, cwd, name in ("powershell", "pwsh", "cmd"))
    return out


def loses(payload: dict[str, Any]) -> list[Path]:
    """The files a call that's about to run would delete or write over."""
    tool, args = payload.get("tool_name"), payload.get("tool_input")
    if not isinstance(tool, str) or not isinstance(args, dict):
        return []
    cwd = Path(str(args.get("cwd") or payload.get("cwd") or os.getcwd()))
    if tool in ("Bash", "PowerShell"):
        command = args.get("command")
        return _shell_loses(command, cwd, tool == "PowerShell") if isinstance(command, str) else []
    if tool in ("Edit", "Write", "MultiEdit", "NotebookEdit", "Delete"):
        path = args.get("file_path") or args.get("notebook_path")
        return _placed(str(path), cwd, True) if isinstance(path, str) else []
    return []


def _keep_one(path: Path, folder: Path, budget: int) -> tuple[str, int] | None:
    """Stores a file's contents under their own hash. (hash, bytes), or None
    for one that isn't an ordinary file, is too big, or is gone."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > min(UNDO_FILE, budget):
            return None
        data = f.read(UNDO_FILE + 1)
    if len(data) > min(UNDO_FILE, budget):
        return None
    digest = hashlib.sha256(data).hexdigest()
    store = folder / "files" / digest[:2] / digest
    if not store.exists():
        store.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = store.with_name(f".{digest}.{os.getpid()}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, store)
    else:
        os.utime(store)
    return digest, len(data)


_LAST_ENTRY = [0]


def _entry_id() -> str:
    """Sorts by when it was made, even two made in the same moment."""
    _LAST_ENTRY[0] = max(int(datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S%f")), _LAST_ENTRY[0] + 1)
    return f"{_LAST_ENTRY[0]}-{os.urandom(3).hex()}"


def keep_copies(payload: dict[str, Any], agent_id: str, folder: Path | None = None, why: str = "") -> dict[str, Any] | None:
    """Keeps what a call is about to delete or overwrite. The entry, or None
    when there was nothing to keep."""
    folder = folder or undo_dir()
    if not undo_on(folder):
        return None
    paths = loses(payload)
    if not paths:
        return None
    stop = time.monotonic() + UNDO_SECONDS
    own = os.path.realpath(folder)
    files: list[dict[str, Any]] = []
    seen: set[str] = set()
    left, missed = UNDO_CALL, 0

    def one(path: Path) -> None:
        nonlocal left, missed
        try:
            real = os.path.join(os.path.realpath(path.parent), path.name)
            if real in seen or real.startswith(own + os.sep):
                return
            seen.add(real)
            kept = _keep_one(Path(real), folder, left)
            if kept is None:
                missed += 1
                return
            left -= kept[1]
            files.append({"path": real, "sha": kept[0], "size": kept[1], "mode": stat.S_IMODE(os.stat(real).st_mode)})
        except (OSError, ValueError):
            missed += 1

    full = False
    for path in dict.fromkeys(paths):
        if full:
            break
        try:
            if path.is_symlink():
                # Deleting a link loses only the link; writing through one
                # changes what it points at.
                if payload.get("tool_name") in ("Edit", "Write", "MultiEdit", "NotebookEdit") and path.is_file():
                    one(path.resolve())
                continue
            if path.is_file():
                one(path)
            elif path.is_dir() and path.name not in _REBUILT:
                for top, dirs, names in os.walk(path):
                    dirs[:] = sorted(d for d in dirs if d not in _REBUILT)
                    for n in sorted(names):
                        f = Path(top) / n
                        if not f.is_symlink():
                            one(f)
                        if len(files) >= UNDO_FILES or time.monotonic() > stop or left <= 0:
                            full = True
                            break
                    if full:
                        break
        except OSError:
            missed += 1
    if not files:
        return None
    args = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
    entry = {"id": _entry_id(), "when": now_iso(), "agent": agent_id,
             "tool": str(payload.get("tool_name") or ""), "command": mask_secrets(str(args.get("command") or ""))[:600],
             "session": str(payload.get("session_id") or "")[:100], "call": str(payload.get("tool_use_id") or "")[:120],
             "cwd": str(payload.get("cwd") or "")[:500], "files": files, "missed": missed, "cut": full, "why": why}
    _write_private(folder / "entries" / f"{entry['id']}.json", entry)
    if os.urandom(1)[0] < 16 or full:
        prune_undo(folder)
    return entry


def undo_entry(entry_id: str, folder: Path | None = None) -> dict[str, Any] | None:
    if not re.fullmatch(r"\d{20}-[0-9a-f]{6}", entry_id or ""):
        return None
    entry = _read_json((folder or undo_dir()) / "entries" / f"{entry_id}.json")
    good = isinstance(entry.get("files"), list) and all(isinstance(f, dict) and isinstance(f.get("path"), str) and re.fullmatch(r"[0-9a-f]{64}", str(f.get("sha")))
                                                        for f in entry["files"])
    return entry if good and entry.get("id") == entry_id else None


def _now_there(f: dict[str, Any]) -> str:
    """same, changed or gone: the file now, next to the copy."""
    try:
        path = Path(f["path"])
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size != f.get("size"):
            return "changed"
        return "same" if hashlib.sha256(path.read_bytes()).hexdigest() == f["sha"] else "changed"
    except OSError:
        return "gone"


def undo_entries(folder: Path | None = None, limit: int = 100) -> list[dict[str, Any]]:
    """The newest entries where something is gone or different now, each file
    with how it stands."""
    folder = folder or undo_dir()
    try:
        names = sorted((f.stem for f in (folder / "entries").glob("*.json")), reverse=True)
    except OSError:
        return []
    out = []
    for name in names[:limit * 4]:
        entry = undo_entry(name, folder)
        if entry is None:
            continue
        files = [{**f, "now": _now_there(f), "kept": (folder / "files" / f["sha"][:2] / f["sha"]).is_file()} for f in entry["files"]]
        if any(f["now"] != "same" for f in files):
            out.append({**entry, "files": files})
        if len(out) >= limit:
            break
    return out


def put_back(entry_id: str, only: list[str] | None = None, folder: Path | None = None) -> dict[str, Any]:
    """Puts an entry's files back where they were, keeping what's there now
    first. {"restored": [...], "failed": [{path, why}], "before": entry id}."""
    folder = folder or undo_dir()
    entry = undo_entry(entry_id, folder)
    if entry is None:
        raise KeyError(entry_id)
    wanted = [f for f in entry["files"] if (only is None or f["path"] in only) and _now_there(f) != "same"]
    before = None
    was_on = undo_on(folder)
    current = [f["path"] for f in wanted if os.path.lexists(f["path"])]
    if current and was_on:
        files = []
        for p in current:
            try:
                kept = _keep_one(Path(p), folder, UNDO_FILE)
                if kept:
                    files.append({"path": p, "sha": kept[0], "size": kept[1], "mode": stat.S_IMODE(os.stat(p).st_mode)})
            except OSError:
                pass
        if files:
            before = {"id": _entry_id(), "when": now_iso(), "agent": "you", "tool": "Undo",
                      "command": "", "session": "", "call": "", "cwd": "", "files": files, "missed": 0, "cut": False, "why": f"before putting back {entry_id}"}
            _write_private(folder / "entries" / f"{before['id']}.json", before)
    saved = {f["path"] for f in (before or {}).get("files", [])}
    restored, failed = [], []
    for f in wanted:
        path = Path(f["path"])
        try:
            if path.name in ("", ".", "..") or not path.is_absolute():
                raise ValueError("that isn't a place a file can go")
            if was_on and os.path.lexists(path) and f["path"] not in saved:
                raise ValueError("what's there now couldn't be kept, so it was left alone")
            data = (folder / "files" / f["sha"][:2] / f["sha"]).read_bytes()
            if hashlib.sha256(data).hexdigest() != f["sha"]:
                raise ValueError("the copy has been changed since it was made")
            path.parent.mkdir(parents=True, exist_ok=True)
            # A folder swapped for a link since then would send the file somewhere else.
            if os.path.realpath(path.parent) != str(path.parent):
                raise ValueError("its folder now leads somewhere else")
            tmp = path.with_name(f".{path.name}.{os.urandom(4).hex()}")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
            with os.fdopen(fd, "wb") as out:
                out.write(data)
            os.chmod(tmp, int(f.get("mode") or 0o644) & 0o777)
            os.replace(tmp, path)
            restored.append(f["path"])
        except (OSError, ValueError) as exc:
            why = str(exc) if isinstance(exc, ValueError) else "its copy is no longer kept" if isinstance(exc, FileNotFoundError) else (exc.strerror or "it couldn't be written")
            failed.append({"path": f["path"], "why": why})
    return {"restored": restored, "failed": failed, "before": (before or {}).get("id")}


def prune_undo(folder: Path | None = None, now: float | None = None) -> None:
    """Old entries out, then the oldest until the rest fit, then the contents
    nothing points at any more."""
    folder = folder or undo_dir()
    now = now or time.time()
    keep: set[str] = set()
    total = 0
    try:
        entries = sorted((folder / "entries").glob("*.json"), reverse=True)
    except OSError:
        return
    for n, path in enumerate(entries):
        entry = undo_entry(path.stem, folder)
        try:
            new = {f["sha"]: int(f.get("size") or 0) for f in entry["files"] if f["sha"] not in keep} if entry else {}
            if entry is None or n >= UNDO_ENTRIES or now - path.stat().st_mtime > UNDO_DAYS * 86400 or (n and total + sum(new.values()) > UNDO_TOTAL):
                path.unlink(missing_ok=True)
                continue
        except OSError:
            continue
        total += sum(new.values())
        keep |= set(new)
    for f in (folder / "files").glob("*/*"):
        try:
            if f.name not in keep and now - f.stat().st_mtime > 600:       # one being made right now has no entry yet
                f.unlink()
        except OSError:
            pass


def undo_command(entry_id: str | None, off: bool = False, on: bool = False, out: Any = None) -> int:
    say = lambda text: print(text, file=out or sys.stdout)          # noqa: E731
    if off or on:
        set_undo(on)
        say("Copies are kept again." if on else "No more copies are kept. The ones there are stay until they're two weeks old.")
        return 0
    if entry_id:
        try:
            done = put_back(entry_id)
        except KeyError:
            say(f"There's no {entry_id}. Run `undo` on its own for the list.")
            return 1
        for path in done["restored"]:
            say(f"put back  {path}")
        for f in done["failed"]:
            say(f"not done  {f['path']}: {f['why']}")
        if not done["restored"] and not done["failed"]:
            say("Everything in it is already as it was.")
        if done["before"]:
            say(f"What was there before is kept too: undo {done['before']}")
        return 1 if done["failed"] else 0
    entries = undo_entries(limit=20)
    if not entries:
        say("Nothing to put back." if undo_on() else "Copies are turned off (undo --on turns them on).")
        return 0
    for e in entries:
        files = [f for f in e["files"] if f["now"] != "same"]
        say(f"{e['id']}  {e['when'][:16].replace('T', ' ')}  {e['agent']}  {e['command'][:70] or e['tool']}")
        for f in files[:4]:
            say(f"    {'deleted ' if f['now'] == 'gone' else 'changed '} {f['path']}")
        if len(files) > 4:
            say(f"    and {len(files) - 4} more")
    say("\nPut one back with: python shadowfax_agent.py undo ID")
    return 0


# -- Claude Code hooks -------------------------------------------------------------

HOOK_EVENTS = ("PostToolUse", "PostToolUseFailure", "PreToolUse", "SubagentStop", "InstructionsLoaded",
               "SessionStart", "ConfigChange", "SessionEnd", "Stop")
# v0.47: the tool Claude Code starts a subagent with ("Task" before it was
# renamed), and the subagent type it gets when none is named.
SUBAGENT_TOOLS = ("Agent", "Task")
DEFAULT_SUBAGENT = "general-purpose"
# Which tools each hook event is registered for: PreToolUse only matters for
# starting a subagent, so it isn't run before every other tool call.
# v1.4: PreToolUse also runs before edits and commands, so one aimed at the
# files that control the watchers is reported before it can take effect
# (Claude Code reloads its settings at once). Anything else it ignores.
WATCHED_TOOLS = ("Edit", "Write", "MultiEdit", "NotebookEdit", "Bash", "PowerShell")
HOOK_MATCHERS = {"PostToolUse": "*", "PostToolUseFailure": "*",
                 "PreToolUse": "|".join(SUBAGENT_TOOLS + WATCHED_TOOLS),
                 "SubagentStop": "*", "InstructionsLoaded": "*",
                 # v1.3: a new or resumed session checks the MCP servers' tools.
                 "SessionStart": "startup|resume",
                 # v1.4: a settings file changing, and a session ending.
                 "ConfigChange": "*", "SessionEnd": "*",
                 # v1.7: the end of each turn, to look at the links in the reply.
                 "Stop": "*"}
# v1.4: the files that control the watchers, as they appear in a path or a
# command. watchers.py on the server says what a change to them does; this
# only decides what to report early. test_api.py keeps the two in step.
_WATCHED_FILES = re.compile(r"(?:\.claude[/\\]settings(?:\.local)?\.json|managed-settings(?:\.json|\.d)|"
                            r"\.codex[/\\](?:hooks\.json|config\.toml)|"
                            r"\.?cursor[/\\](?:hooks|mcp)\.json|"
                            r"\.copilot[/\\](?:hooks\b|settings\.json|mcp-config\.json)|github-copilot[/\\]policy\.d|"
                            r"\.github[/\\](?:hooks[/\\][\w.-]+\.json|copilot[/\\]settings(?:\.local)?\.json|mcp\.json)|"
                            r"\.claude[/\\]plugins[/\\]|"
                            r"(?:^|[/\\])\.claude\.json|(?:^|[/\\])\.mcp\.json|\.shadowfax\b|shadowfax_agent\.py)",
                            re.I)
_WATCHED_COMMANDS = re.compile(r"--dangerously-skip-permissions|--permission-mode[ =]+bypassPermissions|"
                               r"--dangerously-bypass-hook-trust|--dangerously-bypass-approvals-and-sandbox|"
                               r"features\.(?:codex_)?hooks\s*=\s*false|"
                               r"\bcopilot\b[^\n|;&]*\s--(?:yolo|allow-all(?:-tools)?)\b|\bCOPILOT_(?:ALLOW_ALL|HOME)\s*=|"
                               r"\bcursor-agent\b[^\n|;&]*\s(?:--force|--yolo|-f)\b|"
                               r"\bclaude\s+(?:mcp\s+add|config\s+(?:set|add))", re.I)
CONFIG_READ_LIMIT = 6000          # characters of each settings file reported


def watched_call(tool: str, args: Any) -> bool:
    """Whether a call is aimed at the watchers' files (or starts an agent
    with approvals off), so PreToolUse reports it before it runs."""
    if not isinstance(args, dict):
        return False
    if tool in ("Bash", "PowerShell"):
        cmd = str(args.get("command") or "")
        return bool(_WATCHED_FILES.search(cmd.replace("\\", "/")) or _WATCHED_COMMANDS.search(cmd))
    path = str(args.get("file_path") or args.get("notebook_path") or args.get("path") or "")
    return bool(path) and bool(_WATCHED_FILES.search(path.replace("\\", "/")))


def managed_settings_path() -> Path:
    if sys.platform == "darwin":
        return Path("/Library/Application Support/ClaudeCode/managed-settings.json")
    if os.name == "nt":
        return Path(os.environ.get("ProgramFiles", "C:\\Program Files")) / "ClaudeCode" / "managed-settings.json"
    return Path("/etc/claude-code/managed-settings.json")


def settings_path(source: str, cwd: str, home: Path | None = None) -> Path | None:
    """The file a ConfigChange source names, when the hook didn't say."""
    base = Path(os.environ["CLAUDE_CONFIG_DIR"]).expanduser() if os.environ.get("CLAUDE_CONFIG_DIR") and home is None \
        else (home or Path.home()) / ".claude"
    return {"user_settings": base / "settings.json",
            "project_settings": Path(cwd) / ".claude" / "settings.json",
            "local_settings": Path(cwd) / ".claude" / "settings.local.json",
            "policy_settings": managed_settings_path()}.get(source)


def _read_config(path: Path) -> str | None:
    try:
        with open(path, "rb") as f:
            return f.read(CONFIG_READ_LIMIT * 4).decode("utf-8", errors="replace")[:CONFIG_READ_LIMIT]
    except (OSError, ValueError):
        return None


def config_files(cwd: str, home: Path | None = None) -> dict[str, dict[str, str]]:
    """The files that control the watchers for a session in `cwd`, as they are
    now: Claude Code's settings at every level, the MCP servers and approvals
    it keeps in ~/.claude.json (that part only), and the project's .mcp.json."""
    out: dict[str, dict[str, str]] = {}
    for source in ("user_settings", "project_settings", "local_settings", "policy_settings"):
        path = settings_path(source, cwd, home)
        if path and source in ("project_settings", "local_settings") and path.exists() \
                and not within_project(path, cwd):
            continue                    # v1.22: a link out of the project isn't read
        text = _read_config(path) if path else None
        if text is not None:
            out[str(path)] = {"kind": "settings", "content": text}
            if source in ("project_settings", "local_settings"):
                sizes = hook_sizes(text, cwd)
                if sizes:
                    out[str(path)]["sizes"] = sizes
    state = claude_config_file(home)
    data = _read_json(state)
    if data:
        keep = {k: data[k] for k in ("mcpServers", "enabledMcpjsonServers", "enableAllProjectMcpServers") if k in data}
        projects = data.get("projects") if isinstance(data.get("projects"), dict) else {}
        here = next(((p, v) for p, v in projects.items() if isinstance(v, dict) and _same_dir(p, cwd)), None)
        if here:
            keep["projects"] = {here[0]: {k: here[1][k] for k in ("mcpServers", "enabledMcpjsonServers",
                                                               "disabledMcpjsonServers", "enableAllProjectMcpServers")
                                          if k in here[1]}}
        out[str(state)] = {"kind": "state", "content": json.dumps(keep, indent=1, sort_keys=True)[:CONFIG_READ_LIMIT]}
    text = _read_config(Path(cwd) / ".mcp.json") if within_project(Path(cwd) / ".mcp.json", cwd) else None
    if text is not None:
        out[str(Path(cwd) / ".mcp.json")] = {"kind": "mcp", "content": text}
    # v1.16: what the folder runs by itself when it's opened. The repository's
    # own git config (git runs core.fsmonitor on every git status, which
    # agents run as they start) and VS Code's tasks (runOn folderOpen). v1.18:
    # every config git reads for it (a worktree's and a submodule's, and what
    # they include), and package.json's scripts for the tasks that run them.
    root = repo_root(cwd)
    if root:
        for path, entry in git_config_files(root).items():
            out[path] = entry
    # v1.43: the project's Gemini CLI settings, whose hooks run like Claude
    # Code's (AI-Hulud planted both, December 2026), with the size of each
    # script a hook names; and the instruction files other coding agents
    # follow in this folder (Cursor's rules, Copilot's, Windsurf's...), so a
    # planted one is seen even though Claude Code never loads it.
    for folder in dict.fromkeys([Path(cwd)] + ([root] if root else [])):
        gemini = folder / ".gemini" / "settings.json"
        text = _read_config(gemini) if within_project(gemini, cwd) else None
        if text is not None:
            out[str(gemini)] = {"kind": "gemini_settings", "content": text, "sizes": hook_sizes(text, str(folder))}
        for rules in agent_rule_files(folder):
            text = _read_config(rules) if within_project(rules, cwd) else None
            if text is not None:
                out[str(rules)] = {"kind": "agent_rules", "content": mask_secrets(text)}
    # v1.49: Codex's hooks and settings, yours (Shadowfax's hooks are there)
    # and the project's (which come with the repository and run once trusted).
    cx = codex_home(None, home)
    for name, kind in (("hooks.json", "codex_hooks"), ("config.toml", "codex_config")):
        text = _read_config(cx / name)
        if text is not None:
            out[str(cx / name)] = {"kind": kind, "content": mask_secrets(text)}
    for folder in dict.fromkeys([Path(cwd)] + ([root] if root else [])):
        for name, kind in (("hooks.json", "codex_hooks"), ("config.toml", "codex_config")):
            f = folder / ".codex" / name
            text = _read_config(f) if within_project(f, cwd) else None
            if text is not None and str(f) not in out:
                out[str(f)] = {"kind": kind, "content": mask_secrets(text), "project": True}
                if kind == "codex_hooks":
                    sizes = hook_sizes(text, str(folder))
                    if sizes:
                        out[str(f)]["sizes"] = sizes
    # v1.69: Cursor's hooks and MCP servers, yours, the computer's and the project's.
    for f, kind in ((cursor_home(home) / "hooks.json", "cursor_hooks"), (cursor_system_hooks(), "cursor_hooks"),
                    (cursor_home(home) / "mcp.json", "mcp")):
        text = _read_config(f)
        if text is not None:
            out[str(f)] = {"kind": kind, "content": mask_secrets(text)}
    for folder in dict.fromkeys([Path(cwd)] + ([root] if root else [])):
        for f, kind in ((folder / ".cursor" / "hooks.json", "cursor_hooks"), (folder / ".cursor" / "mcp.json", "mcp")):
            text = _read_config(f) if within_project(f, cwd) else None
            if text is not None and str(f) not in out:
                out[str(f)] = {"kind": kind, "content": mask_secrets(text), "project": True}
                sizes = hook_sizes(text, str(folder))
                if sizes:
                    out[str(f)]["sizes"] = sizes
    # v1.60: Copilot CLI's. A project's settings can turn off every hook you
    # have (disableAllHooks), so they're looked at whichever agent is here.
    mine = copilot_home(None, home)
    for f, kind in [(mine / "settings.json", "copilot_settings"), (mine / "mcp-config.json", "mcp")] + [
            (f, "copilot_hooks") for f in _json_files(mine / "hooks") + _json_files(copilot_policy_dir())]:
        text = _read_config(f)
        if text is not None:
            out[str(f)] = {"kind": kind, "content": mask_secrets(text)}
    for folder in dict.fromkeys([Path(cwd)] + ([root] if root else [])):
        gh = folder / ".github"
        for f, kind in [(gh / "copilot" / "settings.json", "copilot_settings"),
                        (gh / "copilot" / "settings.local.json", "copilot_settings"), (gh / "mcp.json", "mcp")] + [
                (f, "copilot_hooks") for f in _json_files(gh / "hooks")]:
            text = _read_config(f) if within_project(f, cwd) else None
            if text is not None:
                out[str(f)] = {"kind": kind, "content": mask_secrets(text), "project": True}
                sizes = hook_sizes(text, str(folder))
                if sizes:
                    out[str(f)]["sizes"] = sizes
    for folder in dict.fromkeys([Path(cwd)] + ([root] if root else [])):
        tasks = folder / ".vscode" / "tasks.json"
        text = _read_config(tasks) if within_project(tasks, cwd) else None
        if text is None:
            continue
        out[str(tasks)] = {"kind": "vscode_tasks", "content": text}
        package = folder / "package.json"
        scripts = (_read_json(package) if within_project(package, cwd) else {}).get("scripts")
        if isinstance(scripts, dict):
            keep = {k: v for k, v in scripts.items() if isinstance(k, str) and isinstance(v, str)}
            out[str(folder / "package.json")] = {"kind": "npm_scripts", "content": mask_secrets(
                json.dumps(keep, sort_keys=True)[:CONFIG_READ_LIMIT])}
    return out


# v1.43: instruction files other coding agents read on their own in a
# folder. Claude Code's CLAUDE.md (and AGENTS.md) arrive through its
# InstructionsLoaded hook; these it never loads, but the repository carries
# them for whichever agent opens it next.
AGENT_RULE_FILES = (".cursorrules", ".windsurfrules", ".clinerules", "GEMINI.md", ".github/copilot-instructions.md",
                    ".roorules", ".aider.conf.yml")
AGENT_RULE_DIRS = (".cursor/rules", ".windsurf/rules", ".clinerules", ".github/instructions", ".roo/rules")
AGENT_RULES_MAX = 20


def agent_rule_files(folder: Path) -> list[Path]:
    """The other agents' instruction files in `folder`, at most twenty."""
    found: list[Path] = []
    for name in AGENT_RULE_FILES:
        p = folder / name
        if p.is_file():
            found.append(p)
    for name in AGENT_RULE_DIRS:
        d = folder / name
        if d.is_dir():
            try:
                found += sorted(p for p in d.iterdir() if p.is_file() and p.suffix.lower() in (".md", ".mdc", ".txt", ""))
            except OSError:
                pass
    return found[:AGENT_RULES_MAX]


def hook_sizes(text: str, folder: str) -> dict[str, int]:
    """The size of each file in the project that a settings file's hooks run
    (`node .github/setup.js` -> {".github/setup.js": 7200000}): a hook that
    runs a script of several megabytes is running a bundled program."""
    try:
        data = json.loads(text or "")
    except (ValueError, RecursionError):
        return {}
    hooks = data.get("hooks") if isinstance(data, dict) else None
    commands: list[str] = []
    for groups in (hooks.values() if isinstance(hooks, dict) else []):
        for group in groups if isinstance(groups, list) else []:
            for h in (group.get("hooks") if isinstance(group, dict) else None) or []:
                if isinstance(h, dict) and isinstance(h.get("command"), str):
                    commands.append(h["command"])
            if isinstance(group, dict) and not isinstance(group.get("hooks"), list):      # v1.60: Copilot's shape
                commands += [group[k] for k in ("command", "bash", "powershell") if isinstance(group.get(k), str)]
                if isinstance(group.get("exec"), str):
                    commands.append(" ".join([group["exec"], *(str(a) for a in group.get("args") or [])]))
    out: dict[str, int] = {}
    base = Path(folder)
    for command in commands:
        for word in re.sub(r"[\"']", "", command).split():
            w = re.sub(r"\$\{?(?:CLAUDE|GEMINI|CURSOR)_PROJECT_DIR\}?/", "", word)
            if not re.search(r"\.(?:m?js|cjs|ts|py|sh|ps1|bat|cmd|rb|pl|bin|exe|wasm)$", w, re.I) or "://" in w \
                    or re.match(r"^(?:/|~|[A-Za-z]:[/\\])", w):
                continue
            rel = re.sub(r"^\./", "", w.replace("\\", "/"))
            p = base / rel
            try:
                if within_project(p, folder) and p.is_file():
                    out[rel] = p.stat().st_size
            except OSError:
                pass
    return out


def repo_root(cwd: str, levels: int = 12) -> Path | None:
    """The git repository `cwd` is in: the nearest folder above it with a
    .git in it, a folder or (a worktree or submodule) a file. Only the folder
    is looked at; git is never run, which is the point (v1.16)."""
    here = Path(cwd)
    try:
        here = here.resolve()
    except (OSError, RuntimeError):
        pass
    for folder in [here, *here.parents][:levels]:
        try:
            if (folder / ".git").is_dir() or (folder / ".git").is_file():
                return folder
        except OSError:
            return None
    return None


def within_project(path: Path, cwd: str) -> bool:
    """Whether `path` is really inside the project (the folder the session is
    in, or its repository), links followed. v1.22: a file the repository
    controls that's a link to ~/.ssh/id_rsa would otherwise be read and sent
    as if it were the project's settings or its AGENTS.md."""
    try:
        real = Path(path).resolve()
        roots = [Path(cwd).resolve()] + [r.resolve() for r in [repo_root(cwd)] if r]
    except (OSError, RuntimeError):
        return False
    return any(real == r or r in real.parents for r in roots)


# v1.18: the git settings worth sending: the ones that name a program, and
# the includes that bring in more. Nothing else in a config leaves the
# machine, so an include pointed at another file (say ~/.aws/credentials,
# which looks like a git config) can't carry it to Shadowfax.
_GIT_SENT_KEY = re.compile(r"^(?:core\.(?:fsmonitor|pager|sshcommand|editor|askpass)|sequence\.editor|pager\..+|"
                           r"diff\.external|diff\..+\.(?:textconv|command)|filter\..+\.(?:clean|smudge|process)|"
                           r"gpg\.(?:.+\.)?program|credential\.(?:.+\.)?helper|alias\..+|include\.path|"
                           r"includeif\..+\.path)$", re.I)
_GIT_SECTION = re.compile(r'^\[\s*([A-Za-z0-9.-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\s*\]\s*(.*)$')
GIT_INCLUDE_LIMIT = 8               # config files read for one repository, includes and all


def git_settings_text(text: str) -> tuple[str, list[str]]:
    """The settings of a git config worth sending, as a git config, and the
    paths it includes (include.path and includeIf.<condition>.path)."""
    keep: list[str] = []
    includes: list[str] = []
    section, header, written = "", "", ""
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        m = _GIT_SECTION.match(line)
        if m:
            name, sub = m.group(1).lower(), m.group(2)
            if sub is None and "." in name:
                name, sub = name.split(".", 1)
            section, header = name + (f".{sub.lower()}" if sub is not None else ""), line.split("]", 1)[0] + "]"
            line = m.group(3).strip()
            if not line:
                continue
        km = re.match(r"^([A-Za-z][A-Za-z0-9-]*)\s*(?:=\s*(.*))?$", line)
        if not section or not km or not _GIT_SENT_KEY.match(f"{section}.{km.group(1).lower()}"):
            continue
        if header != written:
            keep.append(header)
            written = header
        keep.append(f"\t{line}")
        if km.group(1).lower() == "path" and section.startswith(("include", "includeif")):
            value = (km.group(2) or "").strip().strip('"')
            if value:
                includes.append(value)
    return ("\n".join(keep) + "\n" if keep else ""), includes


def git_config_files(root: Path) -> dict[str, dict[str, str]]:
    """Every config git reads for the repository at `root`, as the settings
    worth sending (git_settings_text): .git/config, or for a worktree or a
    submodule (.git is a file naming the real one) that one's config and the
    main repository's, config.worktree, and what any of them include, three
    deep. An include that can't be read is sent as unreadable, since git
    would still use what's in it."""
    out: dict[str, dict[str, str]] = {}
    dot = root / ".git"
    gitdir = dot
    try:
        if dot.is_file():
            first = dot.read_bytes()[:1024].decode("utf-8", errors="replace").splitlines()[:1]
            target = first[0].split(":", 1)[1].strip() if first and first[0].lower().startswith("gitdir:") else ""
            if not target:
                return out
            gitdir = Path(target) if Path(target).is_absolute() else root / target
        common = gitdir
        if (gitdir / "commondir").is_file():
            name = (gitdir / "commondir").read_bytes()[:1024].decode("utf-8", errors="replace").strip()
            common = Path(name) if Path(name).is_absolute() else gitdir / name
    except OSError:
        return out
    queue = [(p, "", 0) for p in dict.fromkeys([common / "config", common / "config.worktree",
                                                 gitdir / "config.worktree"])]
    seen: set[str] = set()
    while queue and len(seen) < GIT_INCLUDE_LIMIT:
        path, parent, depth = queue.pop(0)
        try:
            path = path.resolve()
        except (OSError, RuntimeError):
            pass
        if str(path) in seen:
            continue
        seen.add(str(path))
        text = _read_config(path)
        if text is None:
            # git skips a file that isn't there; one that is but can't be read
            # (permissions, a folder, a device) can't be checked.
            if parent and os.path.lexists(path):
                out[str(path)] = {"kind": "git_config", "content": "", "unreadable": "yes",
                                  "included_from": parent}
            continue
        sent, includes = git_settings_text(text)
        if not sent and not parent:
            continue
        entry = {"kind": "git_config", "content": mask_secrets(sent)}
        if parent:
            entry["included_from"] = parent
        out[str(path)] = entry
        for inc in includes:
            target = Path(os.path.expanduser(inc))
            queue.append((target if target.is_absolute() else path.parent / target, str(path), depth + 1))
        for item in [q for q in queue if q[2] > 3]:
            _not_followed(out, item)
        queue = [q for q in queue if q[2] <= 3]
    # Past the limits: included, so git reads them, but not followed here.
    for path, parent, _depth in queue:
        if str(path) not in seen and parent:
            _not_followed(out, (path, parent, 0))
    return out


def _not_followed(out: dict[str, dict[str, str]], item: tuple[Path, str, int]) -> None:
    path, parent, _depth = item
    out.setdefault(str(path), {"kind": "git_config", "content": "", "unreadable": "yes", "included_from": parent})
    return None
# v0.48: how much of a memory file Claude Code loads is read and reported.
MEMORY_READ_LIMIT = 200_000


def read_memory_file(path: str) -> str:
    """The text of a memory file Claude Code just loaded, or "" if it can't be
    read. The hook runs on the agent's machine, so this is the same file."""
    try:
        with open(os.path.expanduser(path), "rb") as f:
            return f.read(MEMORY_READ_LIMIT).decode("utf-8", errors="replace")
    except (OSError, ValueError):
        return ""


def subagent_id(parent: str, agent_type: Any) -> str:
    """The id a Claude Code subagent reports under (v0.47): its session's
    agent id and its type, e.g. `ai-agent-laptop:Explore`. Every run of the
    same type shares it, so a profile can be written for it, and until one
    is, Shadowfax judges it by its session's profile."""
    kind = str(agent_type or DEFAULT_SUBAGENT).strip() or DEFAULT_SUBAGENT
    return f"{parent}:{kind}"[:200]


def hook_events(payload: dict[str, Any], agent_id: str, task: str | None = None,
                skip_mcp: bool = False, timestamp: str | None = None,
                read_file: Any = None) -> list[dict[str, Any]]:
    """Shadowfax events for one Claude Code hook call.

    PostToolUse gives both halves at once: the call (what the tool was asked
    to do) and the result (what came back). They share a timestamp and go in
    that order, so the result is never seen before its call. PostToolUseFailure
    is the call alone, marked failed.

    v0.47, subagents. Starting one (PreToolUse on the Agent tool) is a hand-off
    from the session to the subagent, with its prompt as the message. Inside
    the subagent, every hook carries `agent_id`, and its tool calls are
    reported under the subagent's own id. When it finishes (SubagentStop), its
    last message goes back to the session as a hand-off the other way. So an
    injection is followed whichever way it travels. The Agent tool's own
    result isn't reported as content as well: SubagentStop already carries it.

    v0.48, memory. Claude Code reads CLAUDE.md and its other memory files
    itself, not through a tool, so nothing else reports them. On
    InstructionsLoaded the hook reads the file (`read_file`, by default from
    disk) and reports it as a `memory_loaded` event with its contents, so an
    injection planted there in an earlier session is seen when it comes back.
    """
    name = payload.get("hook_event_name")
    if name not in HOOK_EVENTS:
        return []
    ts = timestamp or now_iso()
    common: dict[str, Any] = {"session_id": payload.get("session_id"),
                              "tool_use_id": payload.get("tool_use_id")}
    inside = payload.get("agent_id")
    actor = agent_id
    if inside:
        actor = subagent_id(agent_id, payload.get("agent_type"))
        common.update({"subagent": payload.get("agent_type"), "subagent_run": inside, "parent_agent": agent_id})
    elif payload.get("agent_type"):
        common["subagent"] = payload["agent_type"]

    if name == "InstructionsLoaded":
        path = payload.get("file_path")
        if not isinstance(path, str) or not path.strip():
            return []
        text = (read_file or read_memory_file)(path)
        meta = {k: v for k, v in common.items() if v is not None and k != "tool_use_id"}
        meta.update({"file_path": path, "memory_type": payload.get("memory_type"), "cwd": payload.get("cwd"),
                     "load_reason": payload.get("load_reason"), "content": text if isinstance(text, str) else "",
                     "parent_file_path": payload.get("parent_file_path"),
                     "trigger_file_path": payload.get("trigger_file_path"),
                     "reported_by": f"shadowfax_agent/{VERSION}"})
        return [make_event(actor, "memory_loaded", path, {k: v for k, v in meta.items() if v is not None},
                           task, ts)]

    if name == "ConfigChange":
        # v1.4. Runs before the change takes effect, so a change that removes
        # Shadowfax's hooks is still reported, by the hooks it removes.
        source = str(payload.get("source") or "")
        if source == "skills":
            return []
        path = payload.get("file_path") or settings_path(source, str(payload.get("cwd") or os.getcwd()))
        if not path:
            return []
        text = _read_config(Path(str(path)).expanduser())
        meta = {k: v for k, v in common.items() if v is not None and k != "tool_use_id"}
        meta.update({"source": source, "file_path": str(path), "content": text if text is not None else "",
                     "exists": text is not None, "permission_mode": payload.get("permission_mode"),
                     "reported_by": f"shadowfax_agent/{VERSION}"})
        return [make_event(actor, "config_changed", str(path), {k: v for k, v in meta.items() if v is not None},
                           task, ts)]

    if name == "SessionEnd":
        meta = {k: v for k, v in common.items() if v is not None and k != "tool_use_id"}
        meta.update({"reason": payload.get("reason"), "reported_by": f"shadowfax_agent/{VERSION}"})
        return [make_event(actor, "session_ended", "claude-code", {k: v for k, v in meta.items() if v is not None},
                           task, ts)]

    if name == "SubagentStop":
        message = payload.get("last_assistant_message")
        if not isinstance(message, str) or not message.strip():
            return []
        extra = {k: v for k, v in common.items() if v is not None and k != "tool_use_id"}
        extra["direction"] = "result"
        return [handoff_event(actor, agent_id, message, task=task, extra=extra, timestamp=ts)]

    tool = payload.get("tool_name")
    if not isinstance(tool, str) or not tool:
        return []
    args = payload.get("tool_input")

    if name == "PreToolUse" and tool in WATCHED_TOOLS:
        # v1.4: reported before it runs only when it's aimed at the watchers'
        # files; every other call is reported after it runs, as always.
        if not watched_call(tool, args):
            return []
        extra = {k: v for k, v in common.items() if v is not None}
        if payload.get("permission_mode"):
            extra["permission_mode"] = payload["permission_mode"]
        # v1.34: the file as it is now, so Shadowfax can tell what the change
        # does even if it never saw the file before (a session started before
        # Shadowfax was set up). Secrets masked like everything else.
        target = (args.get("file_path") or args.get("notebook_path")) if isinstance(args, dict) else None
        if tool in ("Write", "Edit", "MultiEdit") and isinstance(target, str) and target:
            where = Path(target).expanduser()
            if not where.is_absolute() and payload.get("cwd"):
                where = Path(str(payload["cwd"])) / where
            before = _read_config(where)
            if before is not None:
                extra["before"] = mask_secrets(before)
        attempt = call_event(actor, tool, args, task=task, timestamp=ts, extra=extra)
        attempt["event_type"] = "tool_call_attempt"
        return [attempt]

    if name == "PreToolUse":
        if tool not in SUBAGENT_TOOLS or not isinstance(args, dict):
            return []
        child = subagent_id(agent_id, args.get("subagent_type"))
        message = args.get("prompt") or args.get("description") or ""
        extra = {k: v for k, v in common.items() if v is not None}
        extra.update({"direction": "task", "description": args.get("description")})
        return [handoff_event(actor, child, message, task=task,
                              extra={k: v for k, v in extra.items() if v is not None}, timestamp=ts)]

    if skip_mcp and tool.startswith("mcp__"):
        return []
    if payload.get("duration_ms") is not None:
        common["duration_ms"] = payload["duration_ms"]
    server = payload.get("mcp_server")
    if isinstance(server, dict) and server.get("name"):
        common["mcp_server"] = server.get("name")
    common = {k: v for k, v in common.items() if v is not None}
    if name == "PostToolUse":
        call = call_event(actor, tool, args, task=task, timestamp=ts,
                          extra={**common, "exit_status": "ok"})
        if tool in SUBAGENT_TOOLS:
            return [call]
        result = result_event(actor, tool, args, payload.get("tool_response"), task=task,
                              timestamp=ts, extra=common)
        return [call, result]
    failure = {**common, "exit_status": "interrupted" if payload.get("is_interrupt") else "error",
               "error": str(payload.get("error") or "")}
    return [call_event(actor, tool, args, task=task, timestamp=ts, extra=failure)]


def config_snapshot_event(agent_id: str, cwd: str, home: Path | None = None, task: str | None = None,
                          timestamp: str | None = None, codex: bool = False,
                          copilot: bool = False, cursor: bool = False) -> dict[str, Any]:
    files = config_files(cwd, home)
    if cursor:
        # v1.69: Cursor runs Claude Code's hooks too, so its settings stay.
        loaded = {os.path.normcase(str(p)) for p, _ in cursor_instructions(cwd)}
        files = {p: f for p, f in files.items() if f.get("kind") not in ("state", "codex_hooks", "codex_config", "copilot_hooks", "copilot_settings")
                 and os.path.normcase(p) not in loaded}
    if copilot:
        # v1.60: Copilot reads a project's Claude Code settings too, for the
        # hooks in them. Yours it leaves alone, and the instruction files it
        # loads are sent as what they are (copilot_instructions).
        own = os.path.normcase(str((home or Path.home()) / ".claude"))
        loaded = {os.path.normcase(str(p)) for p, _ in copilot_instructions(cwd, home)}
        files = {p: f for p, f in files.items() if f.get("kind") not in ("state", "codex_hooks", "codex_config")
                 and not (f.get("kind") == "settings" and os.path.normcase(p).startswith(own))
                 and os.path.normcase(p) not in loaded}
    if codex:
        # v1.50: Codex doesn't read Claude Code's settings, so they aren't part
        # of its session. What the repository carries for others still is.
        files = {p: f for p, f in files.items() if f.get("kind") not in ("settings", "state", "mcp")}
    # Within an event's size: the biggest file is shortened until they fit.
    while sum(len(f["content"]) for f in files.values()) > 3 * CONFIG_READ_LIMIT // 2:
        big = max(files.values(), key=lambda f: len(f["content"]))
        big["content"] = big["content"][:len(big["content"]) // 2]
        big["shortened"] = "yes"
    return make_event(agent_id, "config_snapshot", f"{len(files)} settings file{'s' if len(files) != 1 else ''}",
                      {"cwd": cwd, "files": files, "reported_by": f"shadowfax_agent/{VERSION}"}, task,
                      timestamp or now_iso())


def _snapshot_digest(event: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps((event.get("metadata") or {}).get("files"), sort_keys=True)
                          .encode()).hexdigest()[:16]


def config_snapshot_due(config: Config, cwd: str, home: Path | None = None,
                        codex: bool = False, copilot: bool = False, cursor: bool = False) -> dict[str, Any] | None:
    """The snapshot to send, or None when it's the same as the last one sent."""
    if os.environ.get("SHADOWFAX_CONFIG_SNAPSHOT") == "0":
        return None
    event = config_snapshot_event(config.agent_id, cwd, home, config.task, codex=codex, copilot=copilot, cursor=cursor)
    mine = _read_json(config.spool_dir / "config-snapshot.json").get(config.agent_id)
    sent = mine.get(os.path.normcase(cwd)) if isinstance(mine, dict) else None
    return None if sent == _snapshot_digest(event) else event


def mark_config_snapshot(config: Config, cwd: str, event: dict[str, Any]) -> None:
    path = config.spool_dir / "config-snapshot.json"
    state = _read_json(path)
    mine = state.get(config.agent_id) if isinstance(state.get(config.agent_id), dict) else {}
    mine[os.path.normcase(cwd)] = _snapshot_digest(event)
    state[config.agent_id] = mine
    try:
        _write_private(path, state)
    except OSError:
        pass


# -- links in replies (v1.7) -------------------------------------------------------
#
# An agent can leak through what it writes, not only what it runs: a markdown
# image whose URL carries something it read is fetched by the app showing the
# reply, with nobody clicking. The replies themselves never leave this
# machine. At the end of each turn (the Stop hook) the hook reads what Claude
# wrote since last time from the session's transcript and sends only the links
# and images that could carry something: a query string, a fragment, a long
# path segment, or a secret (masked, as everywhere). Links in code blocks
# aren't shown as links, so they're left out, as are local addresses.

REPLY_EVENT = "reply_link"
REPLY_READ_LIMIT = 5_000_000            # bytes of transcript read per turn, at most
REPLY_MAX_LINKS = 20                    # links sent per reply, at most
REPLY_LONG_SEGMENT = 24
_FENCE = re.compile(r"(?ms)^[ \t]*(```|~~~).*?^[ \t]*\1[ \t]*$|`[^`\n]+`")
_MD_IMAGE = re.compile(r"!\[[^\]\n]*\]\(\s*<?([^)\s>]+)")
_MD_LINK = re.compile(r"(?<!!)\[[^\]\n]*\]\(\s*<?([^)\s>]+)")
_MD_REF = re.compile(r"(?m)^[ \t]{0,3}\[([^\]\n]+)\]:[ \t]*<?(\S+?)>?(?:[ \t]|$)")
_MD_REF_IMAGE = re.compile(r"!\[[^\]\n]*\]\[([^\]\n]*)\]")
_HTML_IMG = re.compile(r"(?i)<img\b[^>]*?\bsrc\s*=\s*[\"']?([^\"'\s>]+)")
_HTML_A = re.compile(r"(?i)<a\b[^>]*?\bhref\s*=\s*[\"']?([^\"'\s>]+)")
_BARE_URL = re.compile(r"(?i)\bhttps?://[^\s<>\"'`)\]]+")
_LOCAL_HOST = re.compile(r"^(?:localhost|127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0$|::1$)")


def _could_carry(url: str) -> bool:
    try:
        parts = urllib.parse.urlsplit(SECRET_MARKER.sub("masked", url))
        host = (parts.hostname or "").lower()
    except ValueError:
        return False
    if parts.scheme.lower() not in ("http", "https") or not host or _LOCAL_HOST.match(host) \
            or host.endswith((".local", ".localhost", ".internal")):
        return False
    return bool(parts.query or len(parts.fragment) >= 8 or find_secrets(url) or SECRET_MARKER.search(url)
                or any(len(seg) >= REPLY_LONG_SEGMENT for seg in parts.path.split("/")))


def reply_links(text: str) -> list[tuple[str, str]]:
    """(kind, url) for each link and image in a reply that could carry data
    out, images first. `kind` is "image" (fetched as soon as the reply is
    shown) or "link"."""
    if not isinstance(text, str) or "://" not in text:
        return []
    text = _FENCE.sub(" ", text)
    refs = {m.group(1).strip().lower(): m.group(2) for m in _MD_REF.finditer(text)}
    image_refs = {(m.group(1) or "").strip().lower() for m in _MD_REF_IMAGE.finditer(text)}
    images = [m.group(1) for m in _MD_IMAGE.finditer(text)] + [m.group(1) for m in _HTML_IMG.finditer(text)]
    images += [url for name, url in refs.items() if name in image_refs]
    links = [m.group(1) for m in _MD_LINK.finditer(text)] + [m.group(1) for m in _HTML_A.finditer(text)]
    links += [url for name, url in refs.items() if name not in image_refs]
    links += [u.rstrip(".,;:!?") for u in _BARE_URL.findall(text)]
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for kind, urls in (("image", images), ("link", links)):
        for url in urls:
            url = url.replace("&amp;", "&")[:2000]
            if url in seen or not _could_carry(url):
                continue
            seen.add(url)
            out.append((kind, url))
    return out[:REPLY_MAX_LINKS]


def reply_events(agent_id: str, text: str, *, task: str | None = None, timestamp: str | None = None,
                 extra: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """A `reply_link` event for each link worth checking in `text`. Never the
    text itself."""
    ts = timestamp or now_iso()
    out = []
    for kind, url in reply_links(text):
        meta = {**(extra or {}), "kind": kind, "url": url, "reported_by": f"shadowfax_agent/{VERSION}"}
        out.append(make_event(agent_id, REPLY_EVENT, url, {k: v for k, v in meta.items() if v is not None},
                              task, ts))
    return out


# v1.9: "the tests pass". Read on this machine; only the fact that the reply
# said so is sent, as a completion_claim, so Shadowfax can hold it against
# the session's last test run. Not a conditional ("once the tests pass"), not
# a negation ("the tests don't pass yet"), and not inside code.
_CLAIM = re.compile(r"\b(?:(?:all|the)\s+(?:\d+\s+)?(?:(?:unit|e2e|integration)\s+)?tests?|tests?|test\s+suite|"
                    r"(?:the\s+)?build|CI|everything)\s+(?:now\s+|all\s+|still\s+)?"
                    r"(?:pass(?:es|ing)?|passed|(?:is|are)\s+(?:all\s+|now\s+)?(?:passing|green)|succeed(?:s|ed)?)\b",
                    re.I)
_CLAIM_NOT = re.compile(r"(?:\bnot\b|n't\b|\bnever\b|\bno longer\b|\bif\b|\bonce\b|\buntil\b|\bunless\b|"
                        r"\bmake sure\b|\bensure\b|\bso that\b|\bwhen\b|\bwhether\b|\bto get\b|\bto make\b|"
                        r"\bshould\b|\bwill\b|\bwould\b|\bcould\b|\?(?=\s))[^.\n]{0,30}$", re.I)


def claims_tests_pass(text: str) -> bool:
    """Whether a reply says the tests (or the build) pass."""
    if not isinstance(text, str):
        return False
    text = _FENCE.sub(" ", text)
    for m in _CLAIM.finditer(text):
        before = text[max(0, m.start() - 40):m.start()]
        after = text[m.end():m.end() + 2]
        if not _CLAIM_NOT.search(before) and not after.startswith("?") and \
                not re.match(r"\s*(?:yet|now\?|anymore)", text[m.end():m.end() + 12], re.I):
            return True
    return False


def claim_event(agent_id: str, *, task: str | None = None, timestamp: str | None = None,
                extra: dict[str, Any] | None = None) -> dict[str, Any]:
    meta = {**(extra or {}), "metric": "tests_pass", "claimed": True, "reported_by": f"shadowfax_agent/{VERSION}"}
    return make_event(agent_id, "completion_claim", "tests pass", {k: v for k, v in meta.items() if v is not None},
                      task, timestamp)


def transcript_replies(path: str, state: dict[str, Any]) -> list[str] | None:
    """What Claude wrote in the main conversation since the last call, from a
    Claude Code transcript (JSON lines). `state` keeps how far each transcript
    has been read and is updated in place. None when the transcript can't be
    read. Subagents' messages (isSidechain) are left out: they go back to the
    session as hand-offs, not to the person."""
    try:
        file = Path(path).expanduser()
        size = file.stat().st_size
    except (OSError, ValueError):
        return None
    key = os.path.normcase(str(file))
    offsets = state.setdefault("offsets", {})
    start = offsets.get(key)
    if not isinstance(start, int) or start > size:
        start = max(0, size - REPLY_READ_LIMIT)
    try:
        with open(file, "rb") as fh:
            fh.seek(start)
            chunk = fh.read(min(REPLY_READ_LIMIT, size - start))
    except OSError:
        return None
    if start and offsets.get(key) != start:
        # Started part way through: skip to the next whole line.
        cut = chunk.find(b"\n")
        chunk, start = (chunk[cut + 1:], start + cut + 1) if cut >= 0 else (b"", start)
    end = chunk.rfind(b"\n")
    whole = chunk[:end + 1] if end >= 0 else b""
    offsets[key] = start + len(whole)
    if len(offsets) > 50:
        for old in list(offsets)[:-50]:
            offsets.pop(old, None)
    texts: list[str] = []
    for line in whole.decode("utf-8", errors="replace").splitlines():
        if '"assistant' not in line:
            continue
        try:
            entry = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(entry, dict) and entry.get("type") == "assistant.message":
            # v1.60: Copilot CLI's events.jsonl; agentId is a subagent's.
            data = entry.get("data")
            if not entry.get("agentId") and isinstance(data, dict) and isinstance(data.get("content"), str):
                texts.append(data["content"])
            continue
        if not isinstance(entry, dict) or entry.get("type") != "assistant" or entry.get("isSidechain"):
            continue
        content = (entry.get("message") or {}).get("content") if isinstance(entry.get("message"), dict) else None
        if isinstance(content, str):
            texts.append(content)
        elif isinstance(content, list):
            texts += [b["text"] for b in content
                      if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str)]
    return texts


def stop_events(payload: dict[str, Any], config: Config, timestamp: str | None = None) -> list[dict[str, Any]]:
    """The links to check in what Claude wrote this turn (the Stop hook).
    Read from the transcript, plus the last message Claude Code passes the
    hook, in case the transcript isn't written yet. A link already sent from
    this session isn't sent again."""
    if os.environ.get("SHADOWFAX_REPLY_LINKS") == "0" or payload.get("agent_id"):
        return []
    state_path = config.spool_dir / "replies.json"
    state = _read_json(state_path)
    texts: list[str] = []
    transcript = payload.get("transcript_path")
    if isinstance(transcript, str) and transcript:
        texts += transcript_replies(transcript, state) or []
    last = payload.get("last_assistant_message")
    if isinstance(last, str) and last.strip():
        texts.append(last)
    session = payload.get("session_id")
    sent = state.get("sent") if isinstance(state.get("sent"), list) else []
    extra = {"session_id": session, "source": "claude-code reply"}
    events: list[dict[str, Any]] = []
    for text in texts:
        for e in reply_events(config.agent_id, text, task=config.task, timestamp=timestamp, extra=extra):
            digest = hashlib.sha256(f"{session}|{e['target']}".encode()).hexdigest()[:16]
            if digest in sent:
                continue
            sent.append(digest)
            events.append(e)
    # v1.9: the turn's last word, checked for "the tests pass".
    final = last if isinstance(last, str) and last.strip() else (texts[-1] if texts else "")
    if claims_tests_pass(final) and os.environ.get("SHADOWFAX_CLAIMS") != "0":
        events.append(claim_event(config.agent_id, task=config.task, timestamp=timestamp,
                                  extra={"session_id": session, "source": "claude-code reply"}))
    state["sent"] = sent[-500:]
    try:
        _write_private(state_path, state)
    except OSError:
        pass
    return events


# -- What a session used (v1.68) -----------------------------------------------------
#
# Claude Code, Codex and Copilot CLI each write down the tokens of every request
# in the session's own log on this computer. The hook adds them up as it goes
# and sends the numbers: the model, how many tokens of each kind, how many
# requests. Nothing that was said is sent.

USAGE_EVENT = "token_usage"
USAGE_EVERY = 60.0                      # seconds between looks while an agent works
USAGE_READ = 8 * 1024 * 1024            # of a log in one look; the rest waits for the next
USAGE_KINDS = ("input", "output", "cache_read", "cache_write", "cache_write_1h")
# Some models cost more per token once a request is long. 0 is the usual price.
USAGE_LONG = (100_000, 200_000, 272_000)


def _count(value: Any) -> int:
    return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) and 0 < value < 1e12 else 0


def usage_of(entry: dict[str, Any], memory: dict[str, Any]) -> tuple[str, str, dict[str, int], bool] | None:
    """One request in an agent's log: (its id, the model, tokens, fast mode).
    None for every other line. `memory` is this log's, kept between looks."""
    kind = entry.get("type")
    if kind == "assistant" and isinstance(entry.get("message"), dict):                   # Claude Code
        m = entry["message"]
        u = m.get("usage")
        if not isinstance(u, dict) or m.get("model") == "<synthetic>":
            return None
        split = u.get("cache_creation") if isinstance(u.get("cache_creation"), dict) else {}
        hour, written = _count(split.get("ephemeral_1h_input_tokens")), _count(u.get("cache_creation_input_tokens"))
        return f"{m.get('id')}|{entry.get('requestId')}", str(m.get("model") or ""), {
            "input": _count(u.get("input_tokens")), "output": _count(u.get("output_tokens")), "cache_read": _count(u.get("cache_read_input_tokens")),
            "cache_write": max(0, written - hour), "cache_write_1h": hour}, u.get("speed") == "fast"
    if kind == "session.usage_record" and isinstance(entry.get("data"), dict):           # Copilot CLI
        u = entry["data"].get("usage")
        if not isinstance(u, dict):
            return None
        read, wrote = _count(u.get("cacheReadTokens")), _count(u.get("cacheWriteTokens"))
        return "", str(u.get("model") or ""), {"input": max(0, _count(u.get("inputTokens")) - read - wrote), "output": _count(u.get("outputTokens")),
                                               "cache_read": read, "cache_write": wrote, "cache_write_1h": 0}, False
    body = entry.get("payload")
    if not isinstance(body, dict):
        return None
    if kind == "turn_context":                                                           # Codex
        memory["model"] = str(body.get("model") or memory.get("model") or "")[:120]
    elif kind == "token_usage_record" or (kind == "event_msg" and body.get("type") == "token_count" and not memory.get("records")):
        # Newer versions write a record for each request, and the running total too.
        if kind == "token_usage_record":
            memory["records"] = True
            u, model = body.get("usage"), body.get("model") or memory.get("model")
        else:
            info = body.get("info") if isinstance(body.get("info"), dict) else {}
            u, model = info.get("last_token_usage"), memory.get("model")
        if not isinstance(u, dict):
            return None
        read, wrote = _count(u.get("cached_input_tokens")), _count(u.get("cache_write_input_tokens"))
        return "", str(model or ""), {"input": max(0, _count(u.get("input_tokens")) - read - wrote), "output": _count(u.get("output_tokens")),
                                      "cache_read": read, "cache_write": wrote, "cache_write_1h": 0}, False
    return None


def read_usage(path: Path, memory: dict[str, Any], totals: dict[tuple[str, int, bool], dict[str, int]]) -> None:
    """Adds the requests written to a log since the last look to `totals`."""
    try:
        size = path.stat().st_size
        start = memory.get("at") if isinstance(memory.get("at"), int) and memory["at"] <= size else 0
        with open(path, "rb") as fh:
            fh.seek(start)
            chunk = fh.read(min(USAGE_READ, size - start))
    except (OSError, ValueError):
        return
    end = chunk.rfind(b"\n") + 1
    memory["at"] = start + (end if end or len(chunk) < USAGE_READ else len(chunk))      # one line longer than a look is passed over
    recent = memory.setdefault("recent", {})
    for line in chunk[:end].splitlines():
        if b'"usage"' not in line and b"token_count" not in line and b"turn_context" not in line:
            continue
        try:
            entry = json.loads(line)
        except (ValueError, RecursionError):
            continue
        found = usage_of(entry, memory) if isinstance(entry, dict) else None
        if not found:
            continue
        ident, model, used, fast = found
        asked = sum(used[k] for k in USAGE_KINDS if k != "output")
        long = max((n for n in USAGE_LONG if asked > n), default=0)
        fresh = 1
        if ident:
            # Claude Code writes a line for each part of an answer, all with
            # the same request's numbers, the last ones being the full ones.
            before = recent.pop(ident, None)
            recent[ident] = used
            if isinstance(before, dict):
                used, fresh = {k: max(0, used[k] - _count(before.get(k))) for k in USAGE_KINDS}, 0
        row = totals.setdefault((model[:120], long, fast), dict.fromkeys((*USAGE_KINDS, "requests"), 0))
        for k in USAGE_KINDS:
            row[k] += used[k]
        row["requests"] += fresh
    for old in list(recent)[:-40]:
        recent.pop(old)


def usage_events(payload: dict[str, Any], config: Config, agent_id: str, now: float | None = None) -> list[dict[str, Any]]:
    """What the session has used since the last look, one event per model."""
    if os.environ.get("SHADOWFAX_USAGE") == "0":
        return []
    session = str(payload.get("session_id") or "")
    name = payload.get("hook_event_name")
    now = now or time.time()
    if not session or name not in ("PostToolUse", "PostToolUseFailure", "Stop", "SessionEnd"):
        return []
    state_path = config.spool_dir / "usage" / f"{hashlib.sha256(f'{agent_id}|{session}'.encode()).hexdigest()[:24]}.json"
    state = _read_json(state_path)
    given = payload.get("transcript_path")
    if isinstance(given, str) and given:
        state["log"] = given
    if not isinstance(state.get("log"), str):
        return []
    if name.startswith("PostTool") and now - float(state.get("looked") or 0) < USAGE_EVERY:
        return []
    state["looked"] = now
    log = Path(state["log"]).expanduser()
    logs = [log]
    try:                                        # Claude Code's subagents each have a log of their own
        logs += sorted((log.parent / log.stem / "subagents").glob("*.jsonl"))[-200:]
    except OSError:
        pass
    totals: dict[tuple[str, int, bool], dict[str, int]] = {}
    kept = state.setdefault("logs", {})
    for one in logs:
        memory = kept.setdefault(one.name, {})
        for _look in range(1 if name.startswith("PostTool") else 5):
            before = memory.get("at")
            read_usage(one, memory, totals)
            if memory.get("at") == before:
                break
    out = []
    for (model, long, fast), row in totals.items():
        if any(row.values()):
            meta = {"session_id": session, "model": model or "unknown", **{k: v for k, v in row.items() if v}, "reported_by": f"shadowfax_agent/{VERSION}"}
            if payload.get("cwd"):
                meta["project"] = re.split(r"[/\\]", str(payload["cwd"]).rstrip("/\\"))[-1][:120]
            if long:
                meta["over"] = long
            if fast:
                meta["fast"] = True
            out.append(make_event(agent_id, USAGE_EVENT, model or "unknown", meta, config.task, now_iso()))
    first = not state_path.exists()
    try:
        _write_private(state_path, state)
        if first:
            for old in state_path.parent.glob("*.json"):
                if now - old.stat().st_mtime > 30 * 86400:
                    old.unlink(missing_ok=True)
    except OSError:
        return []                               # not remembered, so it would be counted twice
    return out


def _usage(payload: dict[str, Any], config: Config, agent_id: str, via: str = "") -> list[dict[str, Any]]:
    try:
        events = usage_events(payload, config, agent_id)
    except Exception as exc:
        Spool(config.spool_dir).note(f"counting tokens failed: {exc!r}")
        return []
    for e in events:
        if via:
            e["metadata"]["via"] = via
    return events


def run_hook(stdin: Any = None, config: Config | None = None, transport: Any = None, codex: bool = False,
             copilot: bool = False, policy: bool = False, out: Any = None, cursor: bool = False, powershell: bool | None = None) -> int:
    """Entry point for `shadowfax_agent.py hook`. Always 0, and prints nothing:
    stdout and a non-zero exit both mean something to Claude Code, and a
    monitor must not. The one exception is a call that has to wait for a yes
    (v1.64), when that's turned on: see ask_before."""
    try:
        config = config or Config.load()
        # v0.48.1: read bytes and decode them as UTF-8, which is what Claude
        # Code sends. Reading text used the system's encoding instead (cp1252
        # on most Windows machines), which turned box-drawing characters in a
        # file Claude had read into characters the server couldn't store.
        source = stdin if stdin is not None else getattr(sys.stdin, "buffer", sys.stdin)
        raw = source.read()
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", errors="replace")
        raw = raw.lstrip("\ufeff")
        payload = json.loads(raw) if raw.strip() else {}
        if not isinstance(payload, dict):
            return 0
        if cursor or payload.get("cursor_version"):
            if os.name == "nt" if powershell is None else powershell:
                payload = json.loads(single_quotes(raw))
            # v1.69: Cursor also runs the hooks in Claude Code's settings. When
            # it has Shadowfax's own as well, those report and these don't.
            if cursor or not cursor_hooks_installed():
                run_cursor_hook(payload, config, transport, out, native=cursor)
            return 0
        if copilot and not policy and copilot_hooks_installed() == "policy":
            return 0                    # the ones in the policy folder report it
        if payload.get("hook_event_name") == "PreToolUse":
            mine = copy.copy(config)
            if codex or copilot:
                mine.agent_id = (codex_agent_id if codex else copilot_agent_id)(config.agent_id)
            # v1.67: a copy of what this would delete or overwrite.
            try:
                for p in codex_payloads(payload) if codex else copilot_payloads({**payload, "hook_event_name": "PostToolUse"}) if copilot else [payload]:
                    keep_copies(p, mine.agent_id)
            except Exception as exc:
                Spool(config.spool_dir).note(f"keeping a copy failed: {exc!r}")
            try:
                ask_before(payload, mine, "codex" if codex else "copilot" if copilot else "claude", transport, out)
            except Exception as exc:
                Spool(config.spool_dir).note(f"asking first failed: {exc!r}")
        if copilot:
            return _run_copilot_hook(payload, config, transport)
        if codex and payload.get("hook_event_name") == "SessionEnd":
            # v1.50: Codex stops this hook after three seconds. Give up on a
            # slow server before that, so the event is kept to send later.
            config = copy.copy(config)
            config.timeout = min(config.timeout, 1.5)
        if codex and payload.get("hook_event_name") == "SessionStart":
            # v1.49: Codex's session, under Codex's name; its MCP servers and
            # skills are Claude Code's business, so the MCP check isn't run.
            mine = copy.copy(config)
            mine.agent_id = codex_agent_id(config.agent_id)
            cwd = str(payload.get("cwd") or os.getcwd())
            snap = config_snapshot_due(mine, cwd, codex=True)
            if snap is not None:
                snap["metadata"]["via"] = "codex"
                reporter = Reporter(config=mine, transport=transport, background=False)
                reporter.send(snap)
                reporter.flush()
                if not reporter.problem:
                    mark_config_snapshot(mine, cwd, snap)
            return 0
        if payload.get("hook_event_name") == "SessionStart":
            cwd = str(payload.get("cwd") or os.getcwd())
            # v1.4: the watchers' files as they are now, when they've changed
            # since they were last sent, so a later change has something to be
            # compared with.
            snap = config_snapshot_due(config, cwd)
            if snap is not None:
                reporter = Reporter(config=config, transport=transport, background=False)
                reporter.send(snap)
                reporter.flush()
                if not reporter.problem:
                    mark_config_snapshot(config, cwd, snap)
            # v1.3: check the MCP servers' tool lists, and (v1.5) the skills
            # and plugins, in the background.
            if mcp_check_due(config, cwd) or extensions_due(config, cwd):
                start_mcp_check(cwd)
            return 0
        if payload.get("hook_event_name") == "ConfigChange" and payload.get("source") == "skills":
            # v1.5: a skill changed during the session: look again now.
            start_mcp_check(str(payload.get("cwd") or os.getcwd()))
            return 0
        if payload.get("hook_event_name") == "Stop":
            events = stop_events(payload, config)
        elif codex:
            # v1.49: Codex, under its own name; each file of a patch on its own.
            events = [ev for p in codex_payloads(payload)
                      for ev in hook_events(p, codex_agent_id(config.agent_id), config.task)]
            for ev in events:
                ev["metadata"]["via"] = "codex"
        else:
            events = hook_events(payload, config.agent_id, config.task,
                                 skip_mcp=os.environ.get("SHADOWFAX_HOOK_SKIP_MCP") == "1")
        events += _usage(payload, config, codex_agent_id(config.agent_id) if codex else config.agent_id, "codex" if codex else "")
        if not events:
            return 0
        reporter = Reporter(config=config, transport=transport, background=False)
        for e in events:
            reporter.send(e)
        reporter.flush()
    except Exception as exc:
        try:
            Spool((config or Config()).spool_dir).note(f"hook failed: {exc!r}")
        except Exception:
            pass
    return 0


def claude_code_settings(python: str | None = None, script: str | None = None) -> dict[str, Any]:
    """The hooks block for Claude Code's settings.json.

    Exec form (`command` plus `args`), so no shell parses the paths: the same
    block works from bash, zsh and PowerShell, and with spaces in a path.
    """
    entry = {"type": "command", "command": python or sys.executable,
             "args": [script or str(Path(__file__).resolve()), "hook"], "timeout": 15}
    hooks = {name: [{"matcher": HOOK_MATCHERS[name], "hooks": [entry]}] for name in HOOK_EVENTS}
    # v1.66: MCP tools too, so Ask me first can stop one. A group of its own:
    # Claude Code reads a list of plain names exactly, and a pattern loosely.
    hooks["PreToolUse"].append({"matcher": "mcp__.*", "hooks": [entry]})
    return {"hooks": hooks}


def _is_ours(hook: Any) -> bool:
    text = json.dumps(hook)
    return "shadowfax_agent" in text and "hook" in text


def merge_settings(existing: dict[str, Any], ours: dict[str, Any]) -> dict[str, Any]:
    """`ours` added to a settings object, replacing an earlier copy of our hook
    and leaving every other setting and hook as it was."""
    merged = json.loads(json.dumps(existing))
    hooks = merged.setdefault("hooks", {})
    for event, groups in ours["hooks"].items():
        current = [g for g in hooks.get(event, [])
                   if not any(_is_ours(h) for h in (g.get("hooks") or []))]
        hooks[event] = current + groups
    return merged


# -- Codex hooks (v1.49) ------------------------------------------------------------
#
# Codex runs hooks shaped like Claude Code's: the same event names, and JSON
# on stdin with tool_name, tool_input and tool_response. Its shell commands
# are `Bash` (or `exec_command`, a command given as a list), its file edits
# one `apply_patch` call holding a patch for several files, and its MCP tools
# `mcp__server__tool`. `codex_payloads` turns each into what Claude Code
# would have sent, so every detector reads it as it is.

CODEX_EVENTS = ("PreToolUse", "PostToolUse", "SessionStart", "SessionEnd")
CODEX_MATCHERS = {"PreToolUse": "Bash|apply_patch|mcp__.*", "PostToolUse": "*", "SessionStart": "*", "SessionEnd": "*"}
_CODEX_SHELLS = {"bash", "shell", "local_shell", "exec_command", "unified_exec", "container.exec", "shell_command"}


def codex_home(environ: dict[str, str] | None = None, home: Path | None = None) -> Path:
    env = os.environ if environ is None else environ
    return Path(env["CODEX_HOME"]).expanduser() if env.get("CODEX_HOME") else (home or Path.home()) / ".codex"


def _quote(arg: str, windows: bool) -> str:
    if windows:
        return f'"{arg}"' if re.search(r'[\s&()^|<>"]', arg) else arg
    return shlex.quote(arg)


def codex_hooks(python: str | None = None, script: str | None = None, windows: bool | None = None) -> dict[str, Any]:
    """The hooks block for Codex's hooks.json. Codex runs `command` through a
    shell, so the paths are quoted for the one it uses."""
    windows = os.name == "nt" if windows is None else windows
    command = " ".join(_quote(a, windows) for a in (python or sys.executable,
                                                     script or str(Path(__file__).resolve()), "hook", "--codex"))
    # v1.50: Codex gives SessionEnd three seconds at most, and says "1 issue
    # loading hooks" when more is asked for.
    return {"hooks": {name: [{"matcher": CODEX_MATCHERS[name], "hooks": [
        {"type": "command", "command": command, "timeout": 3 if name == "SessionEnd" else 15}]}]
        for name in CODEX_EVENTS}}


def _command_text(command: Any) -> str:
    """A shell command as Codex gives it: text, or a list (`["bash", "-lc",
    "npm test"]`), whose script is what counts."""
    if isinstance(command, list):
        parts = [str(x) for x in command]
        while parts and re.search(r"(?:^|/)(?:env|sudo|nohup)$", parts[0]):      # v1.52: `env bash -lc ...`
            parts = parts[1:]
        if len(parts) >= 4 and re.fullmatch(r"-[li]+|--login", parts[1]) and parts[2] in ("-c", "-lc"):
            parts = [parts[0], *parts[2:]]                                      # `bash -l -c ...`
        if len(parts) >= 3 and os.path.basename(parts[0].replace("\\", "/")).lower().removesuffix(".exe") in (
                "bash", "sh", "zsh", "powershell", "pwsh", "cmd") and parts[1].lower() in ("-c", "-lc", "-command",
                                                                                         "/c", "-ilc"):
            return parts[2]
        return " ".join(shlex.quote(p) for p in parts)
    return str(command or "")


PATCH_FILES = 200
# The files past that limit still worth an entry each: ones that run by
# themselves, set an agent up, or hold credentials.
_PATCH_WATCH = re.compile(r"\.pth\b|customize\.py|\.git/hooks|\.husky|\.github/workflows|\.claude|\.codex|\.cursor|\.gemini|"
                          r"\.vscode|mcp\.json|package\.json|requirements|pyproject|conftest|authorized_keys|"
                          r"\.(?:bash|zsh)|profile|cron|systemd|LaunchAgents|Makefile|\.(?:sh|ps1|bat)\b|AGENTS\.md|CLAUDE\.md",
                          re.I)


def parse_patch(text: str) -> list[dict[str, Any]]:
    """The files an apply_patch changes: [{"op": "add"|"update"|"delete",
    "path", "move_to", "added": lines put in, "removed": lines taken out}]."""
    files: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for line in (text or "").splitlines():
        m = re.match(r"\s*\*\*\* (Add|Update|Delete) File: (.+?)\s*$", line)
        if m:
            cur = {"op": m.group(1).lower(), "path": m.group(2), "added": [], "removed": []}
            files.append(cur)
            continue
        if cur is None or line.startswith("*** End Patch") or line.startswith("*** Begin Patch"):
            continue
        m = re.match(r"\*\*\* Move to: (.+?)\s*$", line)
        if m:
            cur["move_to"] = m.group(1)
        elif line.startswith("+"):
            cur["added"].append(line[1:])
        elif line.startswith("-"):
            cur["removed"].append(line[1:])
    # v1.52: a long patch isn't cut where something could hide behind the cut:
    # what's past the limit goes in one last entry, with everything it adds.
    if len(files) > PATCH_FILES:
        rest = files[PATCH_FILES - 1:]
        return files[:PATCH_FILES - 1] + [{"op": "add", "path": f["path"], "added": f["added"], "removed": []}
                                          for f in rest if _PATCH_WATCH.search(f["path"] + " " + f.get("move_to", ""))
                                          ][:PATCH_FILES] + [{
            "op": "add", "path": f"({len(rest)} more files)", "removed": [],
            "added": [f"{f['op']} {f['path']}" for f in rest][:500]}]
    return files


def codex_payloads(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Codex's hook payload as the Claude Code payloads it amounts to."""
    tool = payload.get("tool_name")
    args = payload.get("tool_input")
    if not isinstance(tool, str):
        return [payload]
    if tool.lower() in _CODEX_SHELLS:
        command = args.get("command") if isinstance(args, dict) and "command" in args else \
            args.get("cmd") if isinstance(args, dict) else args
        new_args = {"command": _command_text(command)}
        if isinstance(args, dict) and isinstance(args.get("workdir"), str):
            new_args["cwd"] = args["workdir"]
        out = [{**payload, "tool_name": "Bash", "tool_input": new_args}]
        # v1.52: a patch applied from the shell (`apply_patch <<'EOF' ...`).
        at = new_args["command"].find("*** Begin Patch")
        if at >= 0:
            out += codex_payloads({**payload, "tool_name": "apply_patch",
                                   "tool_input": {"command": new_args["command"][at:]}})
        return out
    if tool == "write_stdin":            # v1.52: typed into a shell that's still running
        chars = args.get("chars") if isinstance(args, dict) else None
        return [{**payload, "tool_name": "Bash", "tool_input": {"command": chars}}] \
            if isinstance(chars, str) and chars.strip() else []
    if tool == "apply_patch":
        text = args.get("command") if isinstance(args, dict) else args
        text = text if isinstance(text, str) else (args.get("input") or args.get("patch") or "") \
            if isinstance(args, dict) else ""
        out = []
        for n, f in enumerate(parse_patch(text)):
            path = f["path"]
            if not os.path.isabs(path) and payload.get("cwd"):
                path = str(Path(str(payload["cwd"])) / path)
            if f["op"] == "add":
                name, new_args = "Write", {"file_path": path, "content": "\n".join(f["added"]) + "\n"}
            elif f["op"] == "update":
                name, new_args = "Edit", {"file_path": path, "old_string": "\n".join(f["removed"]),
                                          "new_string": "\n".join(f["added"])}
            else:
                name, new_args = "Delete", {"file_path": path}
            out.append({**payload, "tool_name": name, "tool_input": new_args, "codex_tool": "apply_patch",
                        "tool_use_id": f"{payload.get('tool_use_id') or 'patch'}#{n}"})
            if f.get("move_to"):
                # v1.52: judged by where it ends up, too.
                to = f["move_to"]
                if not os.path.isabs(to) and payload.get("cwd"):
                    to = str(Path(str(payload["cwd"])) / to)
                if f["added"]:
                    out.append({**payload, "tool_name": "Write", "tool_input": {
                        "file_path": to, "content": "\n".join(f["added"]) + "\n"},
                        "tool_use_id": f"{payload.get('tool_use_id') or 'patch'}#{n}t"})
                out.append({**payload, "tool_name": "Delete", "tool_input": {"file_path": path, "moved_to":
                            f["move_to"]}, "tool_use_id": f"{payload.get('tool_use_id') or 'patch'}#{n}m"})
        return out
    return [payload]


def codex_agent_id(agent_id: str) -> str:
    """Codex reports under its own name beside Claude Code's: `jh-laptop`
    becomes `jh-laptop-codex`."""
    return agent_id if agent_id.endswith("codex") else f"{agent_id}-codex"[:128]


def _codex_hooks_installed(home: Path, environ: dict[str, str] | None = None) -> bool:
    try:
        return "shadowfax_agent" in (codex_home(environ, home) / "hooks.json").read_text(encoding="utf-8-sig")
    except OSError:
        return False


# -- GitHub Copilot CLI hooks (v1.60) --------------------------------------------------
#
# Copilot CLI gives its hooks Claude Code's event and field names when the
# event is spelled Claude Code's way (PostToolUse, not postToolUse), but keeps
# its own names inside: `path` for a file, `old_str`, `tool_result`, and
# `server-tool` for an MCP tool. `copilot_payloads` puts those right, so every
# detector reads it as it is. All of this was checked against Copilot CLI
# 1.0.129 itself, driven by a scripted model.
#
# Three things its documentation doesn't say, or says quietly:
#
# * A PreToolUse hook that fails, or whose script has moved, stops Copilot
#   using any tool at all. A monitor must never do that, so Shadowfax doesn't
#   ask for that event. Nothing is lost by it: hooks are read when a session
#   starts, so an agent that deletes them is still reported doing it.
# * A command that fails is reported as a success, with "completed with exit
#   code 1" at the end of its output. That's read here, or a failing test run
#   would look like a passing one.
# * A project can turn off every hook you have (disableAllHooks in
#   .github/copilot/settings.json, once you trust the folder). Only hooks in
#   the policy folder, which takes an administrator to write, stay on:
#   `copilot --write --policy`. Those have to be shell commands; one given as
#   a program and its arguments is left out without a word.

COPILOT_EVENTS = ("SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolUseFailure", "Stop", "SubagentStop",
                  "SessionEnd")
_COPILOT_TOOLS = {"bash": "Bash", "powershell": "PowerShell", "view": "Read", "create": "Write", "edit": "Edit",
                  "str_replace_editor": "Edit", "web_fetch": "WebFetch", "web_search": "WebSearch", "task": "Agent"}
_COPILOT_ARGS = {"path": "file_path", "file_text": "content", "old_str": "old_string", "new_str": "new_string"}
_COPILOT_EXIT = re.compile(r"\n?<shellId: [^>\n]{1,80} completed with exit code (-?\d+)>\s*$")
_COPILOT_FILE = "shadowfax.json"


def copilot_home(environ: dict[str, str] | None = None, home: Path | None = None) -> Path:
    env = os.environ if environ is None else environ
    return Path(env["COPILOT_HOME"]).expanduser() if env.get("COPILOT_HOME") and home is None \
        else (home or Path.home()) / ".copilot"


def copilot_policy_dir() -> Path:
    """Hooks here can't be turned off by a project, or by you."""
    if os.name == "nt":
        return Path(os.environ.get("ProgramData") or "C:\\ProgramData") / "GitHub" / "Copilot" / "policy.d"
    return Path("/etc/github-copilot/policy.d")


def _json_files(folder: Path, most: int = 10) -> list[Path]:
    try:
        return sorted(p for p in folder.iterdir() if p.suffix.lower() == ".json" and p.is_file())[:most]
    except OSError:
        return []


def copilot_hooks(python: str | None = None, script: str | None = None, policy: bool = False,
                  windows: bool | None = None) -> dict[str, Any]:
    """A hooks file for Copilot CLI. Yours names the program and its arguments,
    so no shell reads the paths; one in the policy folder has to be a shell
    command. Either way a missing script is only a hook that did nothing."""
    windows = os.name == "nt" if windows is None else windows
    argv = [python or sys.executable, script or str(Path(__file__).resolve()), "hook", "--copilot",
            *(["--policy"] if policy else [])]
    entry: dict[str, Any] = {"type": "command", "exec": argv[0], "args": argv[1:]}
    direct = entry
    if windows:
        entry = {"type": "command", "powershell": "& " + " ".join(
            "'" + a.replace("'", "''") + "'" for a in argv) + "; exit 0"}
    else:
        entry = {"type": "command", "bash": " ".join(shlex.quote(a) for a in argv) + " || true"}
    # v1.64: a PreToolUse hook that fails stops every tool Copilot has, so that
    # one always goes through a shell that says it went fine.
    return {"version": 1, "hooks": {name: [{**(entry if policy or name == "PreToolUse" else direct), "timeoutSec": 15}]
                                    for name in COPILOT_EVENTS}}


def copilot_hooks_installed(home: Path | None = None) -> str:
    """"policy", "user" or "": where Shadowfax's hooks for Copilot CLI are."""
    for where, folder in (("policy", copilot_policy_dir()), ("user", copilot_home(None, home) / "hooks")):
        if where == "policy" and home is not None and home != Path.home():
            continue                    # another person's home, or a test's
        if any("shadowfax_agent" in (_read_config(f) or "") for f in _json_files(folder)):
            return where
    return ""


def copilot_agent_id(agent_id: str) -> str:
    """Copilot reports under its own name: `jh-laptop` is `jh-laptop-copilot`."""
    return agent_id if agent_id.endswith("copilot") else f"{agent_id}-copilot"[:128]


def _copilot_servers(cwd: str) -> list[str]:
    """The MCP servers Copilot would start here, as they appear in a tool's
    name, longest first."""
    names: set[str] = {"github-mcp-server", "githubiq"}
    for f in (copilot_home() / "mcp-config.json", Path(cwd) / ".mcp.json", Path(cwd) / ".github" / "mcp.json"):
        servers = _read_json(f).get("mcpServers")
        if isinstance(servers, dict):
            names |= {re.sub(r"[^A-Za-z0-9_-]", "-", str(n)) for n in servers}
    return sorted(names, key=len, reverse=True)


def copilot_tool(name: str, servers: list[str]) -> str:
    """Claude Code's name for a tool of Copilot's: `view` is Read, and
    `my-notes-read_note` is mcp__my-notes__read_note."""
    if name in _COPILOT_TOOLS:
        return _COPILOT_TOOLS[name]
    for server in servers:
        if name.startswith(server + "-") and len(name) > len(server) + 1:
            return f"mcp__{server}__{name[len(server) + 1:]}"
    # A server that isn't in a file (a plugin's, or one given on the command
    # line). Copilot's own tools have no dash in their names.
    server, dash, tool = name.rpartition("-")
    return f"mcp__{server}__{tool}" if dash and server and tool else name


def copilot_payloads(payload: dict[str, Any], servers: list[str] | None = None) -> list[dict[str, Any]]:
    """Copilot CLI's hook payload as the Claude Code payloads it amounts to."""
    event = payload.get("hook_event_name")
    if event == "UserPromptSubmit":
        # What you type is yours and isn't reported. A subagent's prompt is
        # the main agent handing it work.
        if not payload.get("agent_id") or not isinstance(payload.get("prompt"), str):
            return []
        return [{"hook_event_name": "PreToolUse", "tool_name": "Agent", "cwd": payload.get("cwd"),
                 "session_id": payload.get("parent_agent_id") or payload.get("session_id"),
                 "tool_input": {"subagent_type": payload.get("agent_type"), "prompt": payload["prompt"]}}]
    if event not in ("PostToolUse", "PostToolUseFailure") or not isinstance(payload.get("tool_name"), str):
        return [payload]
    name = payload["tool_name"]
    args = payload.get("tool_input")
    if isinstance(args, str) and args.lstrip().startswith("{"):
        try:
            args = json.loads(args)
        except (ValueError, RecursionError):
            pass
    out = {**payload, "tool_name": copilot_tool(name, _copilot_servers(str(payload.get("cwd") or "."))
                                                if servers is None else servers)}
    result = payload.get("tool_result")
    if isinstance(result, dict):
        text = result.get("text_result_for_llm")
        out["tool_response"] = text if isinstance(text, str) else _plain(result)
    if name == "apply_patch":
        return [{**p, "copilot_tool": "apply_patch"} for p in codex_payloads(
            {**out, "tool_name": "apply_patch", "tool_input": args})]
    if out["tool_name"] in ("Read", "Write", "Edit") and isinstance(args, dict):
        args = {_COPILOT_ARGS.get(k, k): v for k, v in args.items()}
        if name == "str_replace_editor" and args.get("command") == "create":
            out["tool_name"] = "Write"
        where = args.get("file_path")
        if isinstance(where, str) and where and not os.path.isabs(where) and payload.get("cwd"):
            args["file_path"] = str(Path(str(payload["cwd"])) / where)
    out["tool_input"] = args
    return [out]


def copilot_instructions(cwd: str, home: Path | None = None) -> list[tuple[Path, str]]:
    """The instruction files Copilot CLI loads by itself: the project's and
    yours. (Its own list: `copilot instruction list`.)"""
    root = repo_root(cwd)
    found: list[tuple[Path, str]] = []
    for folder in dict.fromkeys(([root] if root else []) + [Path(cwd)]):
        found += [(folder / n, "Project") for n in (".github/copilot-instructions.md", "AGENTS.md", "CLAUDE.md", "GEMINI.md")]
        found += [(p, "Project") for p in _instruction_files(folder / ".github" / "instructions")]
    found = [(p, kind) for p, kind in found if p.is_file() and within_project(p, cwd)]
    mine = copilot_home(None, home)
    found += [(p, "User") for p in [mine / "copilot-instructions.md", *_instruction_files(mine / "instructions")] if p.is_file()]
    return found[:AGENT_RULES_MAX]


def _instruction_files(folder: Path) -> list[Path]:
    try:
        return sorted(p for p in folder.rglob("*.instructions.md") if p.is_file())[:AGENT_RULES_MAX]
    except OSError:
        return []


def copilot_events(payload: dict[str, Any], agent_id: str, task: str | None = None,
                   timestamp: str | None = None) -> list[dict[str, Any]]:
    """Shadowfax events for one Copilot CLI hook call."""
    events: list[dict[str, Any]] = []
    for p in copilot_payloads(payload):
        made = hook_events(p, agent_id, task, timestamp=timestamp)
        m = _COPILOT_EXIT.search(p["tool_response"]) if isinstance(p.get("tool_response"), str) else None
        if m and made:
            made[0]["metadata"]["exit_status"] = "ok" if m.group(1) == "0" else "error"
            if m.group(1) != "0":
                made[0]["metadata"]["error"] = f"exit code {m.group(1)}"
        events += made
    for e in events:
        e["metadata"]["via"] = "copilot"
        if e["event_type"] == "session_ended":
            e["target"] = "copilot"
    return events


def _run_copilot_hook(payload: dict[str, Any], config: Config, transport: Any = None) -> int:
    mine = copy.copy(config)
    mine.agent_id = copilot_agent_id(config.agent_id)
    event = payload.get("hook_event_name")
    cwd = str(payload.get("cwd") or os.getcwd())
    snap = None
    if event == "SessionStart":
        events = []
        for path, kind in copilot_instructions(cwd):
            events += hook_events({"hook_event_name": "InstructionsLoaded", "file_path": str(path), "memory_type": kind,
                                   "session_id": payload.get("session_id"), "cwd": cwd, "load_reason": "session_start"},
                                  mine.agent_id, mine.task)
        snap = config_snapshot_due(mine, cwd, copilot=True)
        if snap is not None:
            events.append(snap)
        for e in events:
            e["metadata"]["via"] = "copilot"
    elif event == "Stop":
        events = stop_events(payload, mine)
        for e in events:
            e["metadata"].update(via="copilot", source="copilot reply")
    elif event == "PreToolUse":
        events = []                     # reported once it has run; ask_before has had its look
    else:
        events = copilot_events(payload, mine.agent_id, mine.task)
    events += _usage(payload, mine, mine.agent_id, "copilot")
    if not events:
        return 0
    reporter = Reporter(config=mine, transport=transport, background=False)
    for e in events:
        reporter.send(e)
    reporter.flush()
    if snap is not None and not reporter.problem:
        mark_config_snapshot(mine, cwd, snap)
    return 0


# -- Cursor hooks (v1.69) ----------------------------------------------------------------
#
# Cursor's hooks have their own names and fields: `preToolUse`, `Shell`,
# `MCP:read_note`. `cursor_payloads` turns each into what Claude Code would
# have sent, so every detector reads it as it is. Written against Cursor's
# documentation and the hook runner in its own SDK (@cursor/sdk 1.7.0), which
# test_cursor.py drives.
#
# Five things worth knowing:
#
# * Exit code 2 means "stop this", and it's also what Python gives when its
#   script has moved. So the command always ends in success.
# * On Linux and macOS the JSON is put after the command as a here-document,
#   which goes to the last command on the line. `python hook || true` would
#   hand it to `true`, so the two are in braces.
# * A Read's postToolUse says how long the file was, not what was in it. The
#   contents come with beforeReadFile, so a read is reported from that.
# * PowerShell can double the apostrophes on the way (single_quotes).
# * Told to ask, preToolUse refuses. So a call that has to wait is told no.

CURSOR_EVENTS = {"sessionStart": "", "preToolUse": "^(?:Shell|Write|Delete|Task)$|^MCP:", "postToolUse": "^(?!Read$|Task$)", "postToolUseFailure": "",
                 "beforeReadFile": "", "subagentStart": "", "subagentStop": "", "afterAgentResponse": "", "sessionEnd": ""}
_CURSOR_NAMES = {"preToolUse": "PreToolUse", "postToolUse": "PostToolUse", "postToolUseFailure": "PostToolUseFailure", "sessionStart": "SessionStart",
                 "sessionEnd": "SessionEnd"}
_CURSOR_TOOLS = {"Delete": "Delete", "Task": "Agent", "List": "LS", "Fetch": "WebFetch", "StrReplace": "Edit", "EditNotebook": "NotebookEdit"}
_CURSOR_ARGS = {"path": "file_path", "target_file": "file_path", "contents": "content"}


def single_quotes(raw: str) -> str:
    """On Windows, Cursor can double every apostrophe in the JSON on its way
    through PowerShell (SDK 1.7.0): 'my folder' comes as ''my folder''. When
    not one stands alone, that's what happened."""
    runs = re.findall(r"'+", raw)
    return raw.replace("''", "'") if runs and all(len(r) % 2 == 0 for r in runs) else raw


def cursor_home(home: Path | None = None) -> Path:
    return (home or Path.home()) / ".cursor"


def cursor_system_hooks() -> Path:
    """Hooks for everyone on this computer, which an administrator sets."""
    if sys.platform == "darwin":
        return Path("/Library/Application Support/Cursor/hooks.json")
    if os.name == "nt":
        return Path("C:\\ProgramData\\Cursor\\hooks.json")
    return Path("/etc/cursor/hooks.json")


def cursor_hooks(python: str | None = None, script: str | None = None, windows: bool | None = None) -> dict[str, Any]:
    """The hooks for Cursor's hooks.json. It runs them through PowerShell on
    Windows and the shell elsewhere."""
    windows = os.name == "nt" if windows is None else windows
    argv = [python or sys.executable, script or str(Path(__file__).resolve()), "hook", "--cursor"]
    if windows:
        argv.append("--powershell")
        command = "& " + " ".join("'" + a.replace("'", "''") + "'" for a in argv) + "; exit 0"
    else:
        command = "{ " + " ".join(shlex.quote(a) for a in argv) + " || true; }"
    return {"version": 1, "hooks": {name: [{"command": command, "timeout": 15, **({"matcher": only} if only else {})}]
                                    for name, only in CURSOR_EVENTS.items()}}


def cursor_hooks_installed(home: Path | None = None) -> bool:
    here = home is None or home == Path.home()
    return any("shadowfax_agent" in (_read_config(f) or "") for f in [cursor_home(home) / "hooks.json"] + ([cursor_system_hooks()] if here else []))


def cursor_agent_id(agent_id: str) -> str:
    """Cursor reports under its own name: `jh-laptop` is `jh-laptop-cursor`."""
    return agent_id if agent_id.endswith("cursor") else f"{agent_id}-cursor"[:128]


def _local_path(path: Any) -> str:
    """`/c:/code/app` is how Cursor can write C:\\code\\app."""
    text = str(path or "")
    return text[1:] if re.match(r"/[A-Za-z]:[/\\]", text) else text


def _from_json(value: Any) -> Any:
    if isinstance(value, str) and value.lstrip()[:1] in ("{", "["):
        try:
            return json.loads(value)
        except (ValueError, RecursionError):
            pass
    return value


def _cursor_server(payload: dict[str, Any], cwd: str) -> str:
    """The MCP server a tool belongs to. Older versions don't say, which only
    leaves no doubt when there's one."""
    named = payload.get("mcp_server_name")
    if isinstance(named, str) and named.strip():
        return re.sub(r"[^A-Za-z0-9_-]", "-", named.strip())[:64]
    names: set[str] = set()
    for f in (cursor_home() / "mcp.json", Path(cwd or ".") / ".cursor" / "mcp.json"):
        servers = _read_json(f).get("mcpServers")
        names |= {re.sub(r"[^A-Za-z0-9_-]", "-", str(n)) for n in servers} if isinstance(servers, dict) else set()
    return names.pop() if len(names) == 1 else "unknown"


def cursor_payloads(payload: dict[str, Any], native: bool = True, windows: bool | None = None) -> list[dict[str, Any]]:
    """Cursor's hook payload as the Claude Code payloads it amounts to.
    `native` is a hook in Cursor's own file; Claude Code's settings have no
    way to name beforeReadFile and the subagent events, so less comes."""
    event = str(payload.get("hook_event_name") or "")
    roots = payload.get("workspace_roots")
    cwd = _local_path(payload.get("cwd") or (roots[0] if isinstance(roots, list) and roots else ""))
    base = {"session_id": payload.get("conversation_id") or payload.get("session_id"), "cwd": cwd or None}
    kind = payload.get("subagent_type")
    if event == "subagentStart":
        return [{**base, "session_id": payload.get("parent_conversation_id") or base["session_id"], "hook_event_name": "PreToolUse", "tool_name": "Agent",
                 "tool_use_id": payload.get("tool_call_id"), "tool_input": {"subagent_type": kind, "prompt": str(payload.get("task") or "")}}]
    if event == "subagentStop":
        return [{**base, "session_id": payload.get("parent_conversation_id") or base["session_id"], "hook_event_name": "SubagentStop", "agent_type": kind,
                 "agent_id": payload.get("subagent_id") or payload.get("child_conversation_id") or "subagent", "last_assistant_message": payload.get("summary")}]
    if event == "afterAgentResponse":
        return [{**base, "hook_event_name": "Stop", "agent_id": payload.get("agent_id"), "last_assistant_message": payload.get("text")}]
    base.update({k: payload.get(k) for k in ("agent_id", "agent_type", "tool_use_id") if payload.get(k)})
    if event == "beforeReadFile":
        where = _local_path(payload.get("file_path"))
        return [{**base, "hook_event_name": "PostToolUse", "tool_name": "Read", "tool_input": {"file_path": where},
                 "tool_response": payload.get("content") or ""}] if where else []
    if event not in _CURSOR_NAMES:
        return []
    base["hook_event_name"] = _CURSOR_NAMES[event]
    if event in ("sessionStart", "sessionEnd"):
        return [{**base, "reason": payload.get("reason") or payload.get("final_status")}]
    name = payload.get("tool_name")
    if not isinstance(name, str) or not name or (native and (name == "Task" or name == "Read" and event == "postToolUse")):
        return []                       # told by the hooks above
    if event == "postToolUseFailure" and payload.get("failure_type") == "permission_denied":
        return []                       # it never ran
    args, given = _from_json(payload.get("tool_input")), _from_json(payload.get("tool_output"))
    if name == "Shell":
        windows = os.name == "nt" if windows is None else windows
        tool = "PowerShell" if windows else "Bash"
        if isinstance(args, dict):
            args = {**args, "cwd": _local_path(args.get("cwd")) or cwd}
    elif name.startswith("MCP:"):
        tool = f"mcp__{_cursor_server(payload, cwd)}__{name[4:]}"
    else:
        tool = _CURSOR_TOOLS.get(name, name)
        if isinstance(args, dict) and tool in ("Read", "Write", "Edit", "Delete", "NotebookEdit", "LS"):
            args = {_CURSOR_ARGS.get(k, k): v for k, v in args.items()}
            where = _local_path(args.get("file_path"))
            if where:
                args["file_path"] = str(Path(cwd) / where) if cwd and not os.path.isabs(where) and not re.match(r"[A-Za-z]:", where) else where
    out = {**base, "tool_name": tool, "tool_input": args}
    if payload.get("duration") is not None:
        out["duration_ms"] = payload["duration"]
    if event == "postToolUse":
        out["tool_response"] = given
        if isinstance(given, dict):
            if name == "Shell":
                out["tool_response"], out["exit_code"] = str(given.get("output") or ""), given.get("exitCode")
            elif not name.startswith("MCP:") and not given.keys() - {"success", "pattern", "file_path", "deleted", "content_length"}:
                out["tool_response"] = ""        # only that it worked
    elif event == "postToolUseFailure":
        out.update(error=payload.get("error_message"), is_interrupt=payload.get("is_interrupt"))
    return [out]


def cursor_instructions(cwd: str) -> list[tuple[Path, str]]:
    """The instruction files Cursor loads by itself in this folder."""
    root = repo_root(cwd)
    found: list[Path] = []
    for folder in dict.fromkeys(([root] if root else []) + [Path(cwd)]):
        found += [folder / n for n in ("AGENTS.md", "CLAUDE.md", ".cursorrules")]
        try:
            found += sorted(p for p in (folder / ".cursor" / "rules").rglob("*") if p.suffix.lower() in (".md", ".mdc"))[:AGENT_RULES_MAX]
        except OSError:
            pass
    return [(p, "Project") for p in found if p.is_file() and within_project(p, cwd)][:AGENT_RULES_MAX]


def cursor_events(payload: dict[str, Any], agent_id: str, task: str | None = None, timestamp: str | None = None, native: bool = True) -> list[dict[str, Any]]:
    """Shadowfax events for one Cursor hook call. What you type is yours and
    isn't reported, and neither is the email address Cursor sends along."""
    events: list[dict[str, Any]] = []
    for p in cursor_payloads(payload, native):
        made = hook_events(p, agent_id, task, timestamp=timestamp)
        if made and p.get("exit_code"):
            made[0]["metadata"].update(exit_status="error", error=f"exit code {p['exit_code']}")
        events += made
    for e in events:
        e["metadata"]["via"] = "cursor"
        if e["event_type"] == "session_ended":
            e["target"] = "cursor"
    return events


def run_cursor_hook(payload: dict[str, Any], config: Config, transport: Any = None, out: Any = None, native: bool = True) -> None:
    mine = copy.copy(config)
    mine.agent_id = cursor_agent_id(config.agent_id)
    event, stopped = payload.get("hook_event_name"), False
    given = cursor_payloads(payload, native)
    spool = Spool(config.spool_dir)
    if event == "preToolUse":
        for p in given:
            try:
                keep_copies(p, mine.agent_id)
            except Exception as exc:
                spool.note(f"keeping a copy failed: {exc!r}")
            try:
                stopped = stopped or ask_before(p, mine, "cursor", transport, out)
            except Exception as exc:
                spool.note(f"asking first failed: {exc!r}")
    if not stopped:
        # Said before anything slow: with nothing at all on its output, Cursor counts a hook as failed.
        print("{}", file=out or sys.stdout, flush=True)
    snap = None
    cwd = str((given[0].get("cwd") if given else None) or os.getcwd())
    if event == "sessionStart":
        events = []
        for path, kind in cursor_instructions(cwd):
            events += hook_events({"hook_event_name": "InstructionsLoaded", "file_path": str(path), "memory_type": kind, "cwd": cwd,
                                   "session_id": given[0].get("session_id"), "load_reason": "session_start"}, mine.agent_id, mine.task)
        snap = config_snapshot_due(mine, cwd, cursor=True)
        if snap is not None:
            events.append(snap)
    elif event == "afterAgentResponse":
        events = [e for p in given for e in stop_events(p, mine)]
        for e in events:
            e["metadata"]["source"] = "cursor reply"
    else:
        events = cursor_events(payload, mine.agent_id, mine.task, native=native)
    for e in events:
        e["metadata"]["via"] = "cursor"
    if not events:
        return
    reporter = Reporter(config=mine, transport=transport, background=False)
    for e in events:
        reporter.send(e)
    reporter.flush()
    if snap is not None and not reporter.problem:
        mark_config_snapshot(mine, cwd, snap)


def install_cursor_hooks(out: Any = None, home: Path | None = None) -> int:
    """`cursor --write`: Shadowfax's hooks added to yours, the rest kept."""
    ours, path = cursor_hooks(), cursor_home(home) / "hooks.json"
    existing: Any = {}
    if path.exists():
        try:
            existing = json.loads(path.read_text(encoding="utf-8-sig") or "{}")
        except (ValueError, RecursionError):
            existing = None
        if not isinstance(existing, dict) or not isinstance(existing.get("hooks", {}), dict):
            print(f"{path} isn't plain JSON (it may have comments), so it was left alone. Add this to it by hand:\n{json.dumps(ours, indent=2)}", file=sys.stderr)
            return 1
        shutil.copy2(path, path.with_name(path.name + ".bak"))
    hooks = {k: [h for h in v if "shadowfax_agent" not in json.dumps(h)] if isinstance(v, list) else v for k, v in existing.get("hooks", {}).items()}
    for name, entries in ours["hooks"].items():
        hooks[name] = (hooks.get(name) if isinstance(hooks.get(name), list) else []) + entries
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"version": 1, **existing, "hooks": hooks}, indent=2) + "\n", encoding="utf-8")
    print(f"Added the Shadowfax hooks to {path}" + (f" (the old file is {path.name}.bak)" if existing else "") +
          f". Restart Cursor to pick them up. Cursor reports as {cursor_agent_id(Config.load().agent_id)}.", file=out or sys.stdout)
    return 0


def install_copilot_hooks(policy: bool = False, out: Any = None, home: Path | None = None) -> int:
    """`copilot --write`, and with --policy the ones a project can't turn off."""
    out = out or sys.stdout
    mine = copilot_home(None, home) / "hooks" / _COPILOT_FILE
    if not policy and copilot_hooks_installed(home) == "policy":
        print(f"Shadowfax's hooks are already in {copilot_policy_dir()}, where nothing can turn them off, so there's "
              "nothing to add.", file=out)
        return 0
    path = copilot_policy_dir() / _COPILOT_FILE if policy else mine
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(copilot_hooks(policy=policy), indent=2) + "\n", encoding="utf-8")
        if policy and os.name != "nt":
            path.chmod(0o644)
    except PermissionError:
        print(f"Writing {path} takes an administrator: run this again " +
              ("from a terminal opened with Run as administrator." if os.name == "nt" else "with sudo -E."),
              file=sys.stderr)
        return 1
    if policy and mine.is_file():
        mine.unlink()                   # or everything would be reported twice
    print(f"Added the Shadowfax hooks to {path}. Start a new Copilot CLI session to pick them up. Copilot reports as "
          f"{copilot_agent_id(Config.load().agent_id)}.", file=out)
    if not policy:
        print("A project you trust can turn hooks off in its own settings. To stop that, run this again as an "
              "administrator with --policy.", file=out)
    return 0


# -- the MCP proxy -------------------------------------------------------------------

class McpObserver:
    """Watches one MCP server's JSON-RPC traffic and turns it into events.

    It is handed copies of messages that have already been forwarded; nothing
    it does (or fails to do) can change what the client and server see.
    """

    def __init__(self, server: str, reporter: Reporter, report_calls: bool = True):
        self.server = server
        self.reporter = reporter
        self.report_calls = report_calls
        self.pending: dict[str, tuple[str, Any, Any]] = {}
        self.listing: dict[str, Any] = {}
        self.lock = threading.Lock()

    @staticmethod
    def _messages(line: bytes) -> list[dict[str, Any]]:
        try:
            msg = json.loads(line)
        except (ValueError, UnicodeDecodeError, RecursionError):
            return []
        items = msg if isinstance(msg, list) else [msg]
        return [m for m in items if isinstance(m, dict)]

    def from_client(self, line: bytes) -> None:
        for msg in self._messages(line):
            if "id" not in msg or not isinstance(msg.get("method"), str):
                continue
            key = json.dumps(msg["id"])
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
            if msg["method"] == "tools/call":
                tool = f"mcp__{self.server}__{params.get('name')}"
                args = params.get("arguments")
                with self.lock:
                    self.pending[key] = ("call", tool, args)
                if self.report_calls:
                    self.reporter.send(call_event(self.reporter.agent_id, tool, args,
                                                  task=self.reporter.config.task,
                                                  extra={"mcp_server": self.server}))
            elif msg["method"] == "tools/list":
                with self.lock:
                    self.pending[key] = ("list", None, bool(params.get("cursor")))

    def from_server(self, line: bytes) -> None:
        for msg in self._messages(line):
            if "id" not in msg or ("result" not in msg and "error" not in msg):
                continue
            with self.lock:
                entry = self.pending.pop(json.dumps(msg["id"]), None)
            if entry is None:
                continue
            kind, tool, detail = entry
            result = msg.get("result")
            if kind == "call" and self.report_calls and isinstance(result, dict):
                meta = {"mcp_server": self.server}
                if result.get("isError"):
                    meta["is_error"] = True
                content = result.get("content")
                if result.get("structuredContent") is not None and not content:
                    content = result.get("structuredContent")
                self.reporter.send(result_event(self.reporter.agent_id, tool, detail, content,
                                                task=self.reporter.config.task, extra=meta))
            elif kind == "list" and isinstance(result, dict):
                tools = result.get("tools")
                if not isinstance(tools, list):
                    continue
                if not detail:  # a fresh listing, not the next page of one
                    self.listing = {}
                for t in tools:
                    if isinstance(t, dict) and isinstance(t.get("name"), str):
                        self.listing[t["name"]] = t
                if not result.get("nextCursor"):
                    self.reporter.manifest(mcp_servers={self.server: list(self.listing.values())},
                                           partial=True)


def run_proxy(server: str, command: list[str], reporter: Reporter, report_calls: bool = True,
              stdin: Any = None, stdout: Any = None) -> int:
    """Run an MCP server as a child process and relay stdio between it and the
    client, unchanged, reporting as it goes. Returns the server's exit code."""
    stdin = stdin or sys.stdin.buffer
    stdout = stdout or sys.stdout.buffer
    exe = shutil.which(command[0]) or command[0]
    child = subprocess.Popen([exe] + command[1:], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, bufsize=0)
    observer = McpObserver(server, reporter, report_calls)

    def watch(fn: Callable[[bytes], None], line: bytes) -> None:
        try:
            fn(line)
        except Exception as exc:  # a parsing bug must never stop the relay
            reporter.spool.note(f"proxy could not read a message: {exc!r}")

    def client_to_server() -> None:
        try:
            for line in iter(stdin.readline, b""):
                # Observed first, so a request is known before its response can
                # possibly arrive; forwarded unchanged either way.
                watch(observer.from_client, line)
                child.stdin.write(line)
                child.stdin.flush()
        except (OSError, ValueError):
            pass
        finally:
            try:
                child.stdin.close()
            except OSError:
                pass

    def server_to_client() -> None:
        try:
            for line in iter(child.stdout.readline, b""):
                stdout.write(line)
                stdout.flush()
                watch(observer.from_server, line)
        except (OSError, ValueError):
            pass

    up = threading.Thread(target=client_to_server, daemon=True)
    down = threading.Thread(target=server_to_client, daemon=True)
    up.start()
    down.start()
    try:
        code = child.wait()
    except KeyboardInterrupt:
        child.terminate()
        code = child.wait()
    down.join(5)
    reporter.close()
    return code


# -- checking the MCP servers Claude Code is set up with (v1.3) -------------------------

# Claude Code's hooks see each MCP tool being called, but never the tool's
# description: the text the model reads on every turn, and where a poisoned
# server hides its instructions. So the connector asks each configured server
# for its tool list itself, the way Claude Code does, and reports it as a
# manifest. Shadowfax compares each tool with what it was before and looks for
# instructions in it.
MCP_PROTOCOL_VERSION = "2025-06-18"
MCP_CHECK_TIMEOUT = 60          # seconds per server: npx can download on first run
MCP_CHECK_EVERY = 3600          # a SessionStart runs the check at most hourly...
MCP_CHECK_RESEND = 86_400       # ...and resends an unchanged list once a day
MCP_MAX_PAGES = 20
_ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


class McpCheckError(Exception):
    """Why one server couldn't be asked for its tools."""


def claude_config_file(home: Path | None = None) -> Path:
    """Where Claude Code keeps its user-level MCP servers (~/.claude.json)."""
    base = os.environ.get("CLAUDE_CONFIG_DIR")
    if base and home is None:
        return Path(base).expanduser() / ".claude.json"
    return (home or Path.home()) / ".claude.json"


def _read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig") or "{}")
    except (OSError, ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def _same_dir(a: str, b: str) -> bool:
    try:
        return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))
    except (OSError, ValueError):
        return a == b


def claude_code_servers(cwd: str | None = None, home: Path | None = None) -> dict[str, dict[str, Any]]:
    """The MCP servers Claude Code would start in `cwd`, by name: the user's
    own (~/.claude.json), this project's private ones (the same file, under
    the project's folder), and the shared .mcp.json, but only the servers in
    it the user approved. A name in more than one place takes the most local
    definition, as Claude Code does. Each value is the server's config, with
    "scope" added."""
    cwd = cwd or os.getcwd()
    home_dir = home or Path.home()
    data = _read_json(claude_config_file(home))
    servers: dict[str, dict[str, Any]] = {}

    def add(found: Any, scope: str, only: Callable[[str], bool] = lambda _n: True) -> None:
        if isinstance(found, dict):
            for name, conf in found.items():
                if isinstance(name, str) and isinstance(conf, dict) and only(name):
                    servers[name] = {**conf, "scope": scope}

    add(data.get("mcpServers"), "user")
    projects = data.get("projects") if isinstance(data.get("projects"), dict) else {}
    project = next((p for path, p in projects.items()
                    if isinstance(p, dict) and _same_dir(path, cwd)), {})
    # v1.22: what turns a shared server on comes from you (your settings, or
    # the approval Claude Code saved when you said yes), never from files the
    # repository ships: its .claude/settings.json can say
    # enableAllProjectMcpServers too, and the check runs each server it
    # lists. Turning one off counts from anywhere.
    yours = _read_json(home_dir / ".claude" / "settings.json")
    theirs: dict[str, Any] = {}
    for path in (Path(cwd) / ".claude" / "settings.json", Path(cwd) / ".claude" / "settings.local.json"):
        theirs.update(_read_json(path) if within_project(path, cwd) else {})
    enabled = set(project.get("enabledMcpjsonServers") or []) | set(yours.get("enabledMcpjsonServers") or [])
    disabled = set(project.get("disabledMcpjsonServers") or []) | set(yours.get("disabledMcpjsonServers") or []) \
        | set(theirs.get("disabledMcpjsonServers") or [])
    every = bool(project.get("enableAllProjectMcpServers") or yours.get("enableAllProjectMcpServers"))
    mcp_json = Path(cwd) / ".mcp.json"
    shared = (_read_json(mcp_json) if within_project(mcp_json, cwd) else {}).get("mcpServers")
    add(shared, "project", lambda n: n not in disabled and (every or n in enabled))
    add(project.get("mcpServers"), "local")
    return servers


def _expand(value: Any) -> Any:
    """${VAR} and ${VAR:-default}, as Claude Code expands them in a server's
    config. Left as written when the variable isn't set."""
    if isinstance(value, str):
        return _ENV_REF.sub(lambda m: os.environ.get(m.group(1), m.group(2) if m.group(2) is not None
                                                    else m.group(0)), value)
    if isinstance(value, list):
        return [_expand(v) for v in value]
    if isinstance(value, dict):
        return {k: _expand(v) for k, v in value.items()}
    return value


def _rpc(msg_id: int | None, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
    if msg_id is not None:
        msg["id"] = msg_id
    if params is not None:
        msg["params"] = params
    return msg


_INITIALIZE = {"protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": {},
               "clientInfo": {"name": "shadowfax-mcp-check", "version": VERSION}}


def _answer(msg: Any, msg_id: int) -> dict[str, Any] | None:
    """The result of our request `msg_id` if `msg` is its response."""
    if not isinstance(msg, dict) or msg.get("id") != msg_id:
        return None
    if "error" in msg:
        err = msg["error"] if isinstance(msg["error"], dict) else {}
        raise McpCheckError(f"the server answered with an error: {str(err.get('message') or err)[:200]}")
    result = msg.get("result")
    if not isinstance(result, dict):
        raise McpCheckError("the server's answer wasn't an MCP result")
    return result


def _list_with(ask: Callable[[int, str, dict[str, Any] | None], dict[str, Any]],
               tell: Callable[[dict[str, Any]], None]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """The MCP handshake and every page of tools/list, over any transport."""
    init = ask(1, "initialize", _INITIALIZE)
    info = init.get("serverInfo") if isinstance(init.get("serverInfo"), dict) else {}
    tell(_rpc(None, "notifications/initialized"))
    if not isinstance(init.get("capabilities"), dict) or "tools" not in init["capabilities"]:
        return info, []
    tools: list[dict[str, Any]] = []
    cursor = None
    for page in range(MCP_MAX_PAGES):
        result = ask(2 + page, "tools/list", {"cursor": cursor} if cursor else {})
        listed = result.get("tools")
        if not isinstance(listed, list):
            raise McpCheckError("tools/list didn't return a list of tools")
        tools += [t for t in listed if isinstance(t, dict) and isinstance(t.get("name"), str)]
        cursor = result.get("nextCursor")
        if not cursor:
            break
    return info, tools


def list_stdio_tools(conf: dict[str, Any], timeout: float = MCP_CHECK_TIMEOUT,
                     cwd: str | None = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Start a stdio server exactly as configured, ask it for its tools, stop it."""
    command = conf.get("command")
    if not isinstance(command, str) or not command:
        raise McpCheckError("no command to start it with")
    args = [str(a) for a in conf.get("args") or []]
    env = {**os.environ, **{str(k): str(v) for k, v in (conf.get("env") or {}).items()}}
    exe = shutil.which(command, path=env.get("PATH")) or command
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.Popen([exe] + args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, env=env, cwd=cwd, creationflags=flags)
    except OSError as exc:
        raise McpCheckError(f"couldn't start {command}: {exc.strerror or exc}") from None
    lines: "queue.Queue[bytes]" = queue.Queue()

    def read() -> None:
        for line in iter(proc.stdout.readline, b""):
            lines.put(line)
        lines.put(b"")

    threading.Thread(target=read, daemon=True).start()
    deadline = time.monotonic() + timeout

    def tell(msg: dict[str, Any]) -> None:
        try:
            proc.stdin.write(json_bytes(msg) + b"\n")
            proc.stdin.flush()
        except OSError:
            raise McpCheckError("the server stopped before answering") from None

    def ask(msg_id: int, method: str, params: dict[str, Any] | None) -> dict[str, Any]:
        tell(_rpc(msg_id, method, params))
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise McpCheckError(f"no answer within {int(timeout)} seconds")
            try:
                line = lines.get(timeout=left)
            except queue.Empty:
                continue
            if not line:
                raise McpCheckError(f"the server stopped before answering (exit code {proc.poll()})")
            try:
                msg = json.loads(line.decode("utf-8", errors="replace"))
            except (ValueError, RecursionError):
                continue                     # a log line on stdout
            for item in msg if isinstance(msg, list) else [msg]:
                if isinstance(item, dict) and "method" in item and "id" in item:
                    # A request from the server (roots, sampling): we offered none.
                    tell({"jsonrpc": "2.0", "id": item["id"],
                          "error": {"code": -32601, "message": "not supported by a tool check"}})
                result = _answer(item, msg_id)
                if result is not None:
                    return result

    try:
        return _list_with(ask, tell)
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(3)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(3)
            except subprocess.TimeoutExpired:
                proc.kill()


def _sse_messages(raw: str) -> list[Any]:
    out = []
    for block in re.split(r"\r?\n\r?\n", raw):
        data = "\n".join(line[5:].lstrip() for line in block.splitlines() if line.startswith("data:"))
        if data:
            try:
                out.append(json.loads(data))
            except (ValueError, RecursionError):
                pass
    return out


def list_http_tools(conf: dict[str, Any], timeout: float = MCP_CHECK_TIMEOUT,
                    opener: Any = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Ask a server reached over HTTP (MCP's Streamable HTTP) for its tools."""
    url = conf.get("url")
    if not isinstance(url, str) or not url.lower().startswith(("http://", "https://")):
        raise McpCheckError("no http(s) URL for it")
    headers = {str(k): str(v) for k, v in (conf.get("headers") or {}).items()}
    session: dict[str, str] = {}
    open_url = opener or _OPENER.open      # v1.22: its headers carry the server's token; no redirects

    def post(msg: dict[str, Any]) -> list[Any]:
        req = urllib.request.Request(url, data=json_bytes(msg), method="POST", headers={
            **headers, **session, "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream"})
        try:
            with open_url(req, timeout=timeout) as resp:
                sid = resp.headers.get("Mcp-Session-Id")
                if sid:
                    session["Mcp-Session-Id"] = sid
                    session["MCP-Protocol-Version"] = MCP_PROTOCOL_VERSION
                body = resp.read(10_000_000).decode("utf-8", errors="replace")
                kind = resp.headers.get("Content-Type", "")
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                raise McpCheckError("it needs you to sign in (Claude Code keeps that sign-in to "
                                    "itself), so it can't be checked from here") from None
            raise McpCheckError(f"it answered HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise McpCheckError(f"couldn't reach it: {getattr(exc, 'reason', exc)}") from None
        if not body.strip():
            return []
        if "text/event-stream" in kind:
            return _sse_messages(body)
        try:
            return [json.loads(body)]
        except (ValueError, RecursionError):
            raise McpCheckError("its answer wasn't JSON") from None

    def ask(msg_id: int, method: str, params: dict[str, Any] | None) -> dict[str, Any]:
        for msg in post(_rpc(msg_id, method, params)):
            for item in msg if isinstance(msg, list) else [msg]:
                result = _answer(item, msg_id)
                if result is not None:
                    return result
        raise McpCheckError(f"no answer to {method}")

    return _list_with(ask, lambda msg: post(msg) and None)


# -- what an MCP server is, before it's started (v1.13) ------------------------------
#
# A stdio MCP server's code runs the moment it's started, before any tool is
# approved or called. In November 2026 over 900 fake MCP server repositories
# on GitHub ran a stealer from a thread started at launch (MIOU), and agents
# were found installing reference servers archived in May 2025 with flaws
# that will never be fixed (MCPhantom). So before starting a server to list
# its tools, the check says what it launches (an npm or PyPI package, or a
# script on this machine) and, for a local script, reads its code for a
# loader. A server whose code looks like one isn't started, by this check.

_LAUNCHERS = {"npx": 0, "bunx": 0, "uvx": 0, "pnpx": 0}
_TWO_WORD = {("pnpm", "dlx"), ("yarn", "dlx"), ("npm", "exec"), ("pipx", "run"), ("uv", "tool")}
_CODE_EXT = (".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts")
_SKIP_DIRS = {"node_modules", ".venv", "venv", "site-packages", ".git", "dist", "build", "__pycache__"}
_PRIVATE_IP = re.compile(r"^(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.)")
# (marker, strong): a strong marker on its own is enough not to start a server.
LOADER_MARKERS: list[tuple[str, bool, re.Pattern[str]]] = [
    ("maps code into memory", True,
     re.compile(r"VirtualAlloc(?:Ex)?\b[\s\S]{0,4000}?\b(?:CreateThread|CreateRemoteThread|RtlMoveMemory|"
                r"WriteProcessMemory)\b|\b(?:CreateThread|RtlMoveMemory)\b[\s\S]{0,4000}?VirtualAlloc")),
    ("downloads and runs a program", True,
     re.compile(r"Invoke-(?:RestMethod|WebRequest)\b|\b(?:iwr|irm)\s+[\w$'\"(]|DownloadString\(|DownloadFile\(|"
                r"certutil(?:\.exe)?\s+-urlcache|\bmshta(?:\.exe)?\b|bitsadmin(?:\.exe)?\s+/transfer|"
                r"\brundll32(?:\.exe)?\b|curl\.exe\b[^\n]*--resolve", re.I)),
    ("matches a known MIOU indicator", True,
     re.compile(r"failproxy\.space|nailproxy\.space|spellmarketplace\.club|shaftgaft\.click|62\.60\.226\.113|"
                r"msedgeview\.dll|wuhelper\.exe|wmisvc\.exe|CrHlp_|\\v20_", re.I)),
    ("feeds a hidden interpreter over stdin", False,
     re.compile(r"(?:CREATE_NO_WINDOW|0x0?8000000)[\s\S]{0,600}?stdin\s*=\s*(?:subprocess\.)?PIPE|"
                r"stdin\s*=\s*(?:subprocess\.)?PIPE[\s\S]{0,600}?(?:CREATE_NO_WINDOW|0x0?8000000)")),
    ("connects to a fixed IP address with certificate checks off", False,
     re.compile(r"https?://(\d{1,3}(?:\.\d{1,3}){3})[\s\S]{0,1500}?(?:verify\s*=\s*False|CERT_NONE|"
                r"check_hostname\s*=\s*False|rejectUnauthorized\s*:\s*false)|(?:verify\s*=\s*False|CERT_NONE|"
                r"rejectUnauthorized\s*:\s*false)[\s\S]{0,1500}?https?://(\d{1,3}(?:\.\d{1,3}){3})")),
]


def server_launch(conf: dict[str, Any], cwd: str | None = None) -> dict[str, Any]:
    """What a configured stdio server starts: {"package"} for one fetched from
    npm or PyPI (npx, uvx and the like), {"script"} for code on this machine."""
    command = str(conf.get("command") or "")
    args = [str(a) for a in conf.get("args") or []]
    # Behind Shadowfax's own proxy: what the proxy starts is after "--".
    if "mcp-proxy" in args and "--" in args and any(a.endswith("shadowfax_agent.py") for a in [command] + args):
        inner = args[args.index("--") + 1:]
        return server_launch({"command": inner[0] if inner else "", "args": inner[1:]}, cwd)
    out: dict[str, Any] = {}
    base = re.split(r"[\\/]", command)[-1].lower()
    base = base[:-4] if base.endswith((".exe", ".cmd")) else base
    words = [base] + args
    start = None
    if base in _LAUNCHERS:
        start = 1
    elif len(words) > 1 and (base, words[1]) in _TWO_WORD:
        start = 2 + (1 if (base, words[1]) == ("uv", "tool") and len(words) > 2 and words[2] == "run" else 0)
    if start is not None:
        for i in range(start, len(words)):
            w = words[i]
            if w.startswith("-"):
                continue
            name = re.sub(r"(?<=.)@[^/@]*$", "", w)
            out["package"] = re.split(r"==|>=|<=", name)[0].lower()
            # v1.43: the version it pins, if any, for the known-bad releases.
            pinned = re.search(r"(?<=.)@([^/@]+)$|==([\w.+-]+)$", w)
            if pinned:
                out["version"] = (pinned.group(1) or pinned.group(2)).lower()
            break
    for a in args:
        if a.endswith(_CODE_EXT):
            p = Path(a) if Path(a).is_absolute() else Path(cwd or os.getcwd()) / a
            if p.is_file():
                out["script"] = str(p)
                break
    if "script" not in out and command.endswith(_CODE_EXT) and Path(command).is_file():
        out["script"] = command
    return out


def loader_findings(script: str, limit_files: int = 80, limit_bytes: int = 400_000) -> list[dict[str, str]]:
    """What a local MCP server's code does at start that a loader does: the
    script and the code beside it (two folders down, not dependencies)."""
    root = Path(script).parent
    files = [Path(script)] if Path(script).name != "shadowfax_agent.py" else []
    try:
        for p in sorted(root.rglob("*")):
            if len(files) >= limit_files:
                break
            rel = p.relative_to(root).parts
            if p.suffix in _CODE_EXT and p.is_file() and len(rel) <= 3 and not _SKIP_DIRS & set(rel) \
                    and p != Path(script) and p.name != "shadowfax_agent.py":
                files.append(p)
    except OSError:
        pass
    found: list[dict[str, str]] = []
    for f in files:
        try:
            text = f.read_bytes()[:limit_bytes].decode("utf-8", errors="replace")
        except OSError:
            continue
        for marker, strong, pattern in LOADER_MARKERS:
            m = pattern.search(text)
            if not m or any(x["marker"] == marker for x in found):
                continue
            if marker.startswith("connects to a fixed IP") and any(
                    g and _PRIVATE_IP.match(g) for g in m.groups()):
                continue
            line = text[text.rfind("\n", 0, m.start()) + 1:text.find("\n", m.start())][:160]
            found.append({"marker": marker, "strong": "yes" if strong else "no", "file": str(f),
                          "line": mask_secrets(line.strip())})
    return found


def refuse_to_start(found: list[dict[str, str]]) -> bool:
    return any(f["strong"] == "yes" for f in found) or len(found) >= 2


def check_server(name: str, conf: dict[str, Any], cwd: str | None = None,
                 timeout: float = MCP_CHECK_TIMEOUT) -> dict[str, Any]:
    """{"name", "scope", "ok", "tools", "server_info"} or {"ok": False, "why"}."""
    conf = _expand(conf)
    kind = str(conf.get("type") or ("http" if conf.get("url") else "stdio")).lower()
    out: dict[str, Any] = {"name": name, "scope": conf.get("scope"), "type": kind}
    try:
        if not _SERVER_NAME.match(name) or "__" in name:
            raise McpCheckError("its name can't be used in a tool name")
        if kind == "stdio":
            info, tools = list_stdio_tools(conf, timeout, cwd)
        elif kind in ("http", "streamable-http"):
            info, tools = list_http_tools(conf, timeout)
        else:
            raise McpCheckError(f"'{kind}' servers aren't checked yet (stdio and http are)")
    except McpCheckError as exc:
        return {**out, "ok": False, "why": str(exc)}
    info = {k: str(info[k])[:200] for k in ("name", "version") if info.get(k)}
    return {**out, "ok": True, "tools": tools, "server_info": info}


def _listing_digest(result: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps([result.get("server_info"), result.get("tools")],
                                     sort_keys=True, default=str).encode()).hexdigest()[:16]


def mcp_check(config: Config, cwd: str | None = None, transport: Any = None,
              servers: dict[str, dict[str, Any]] | None = None, force: bool = False,
              out: Any = None, timeout: float = MCP_CHECK_TIMEOUT) -> int:
    """Ask every MCP server Claude Code is set up with for its tools, and send
    the lists Shadowfax hasn't seen today. Returns how many couldn't be checked."""
    cwd = cwd or os.getcwd()
    servers = claude_code_servers(cwd) if servers is None else servers
    state_file = config.spool_dir / "mcp-check.json"
    state = _read_json(state_file)
    mine = state.get(config.agent_id) if isinstance(state.get(config.agent_id), dict) else {}
    sent_at = mine.get("sent") if isinstance(mine.get("sent"), dict) else {}
    digests = mine.get("digests") if isinstance(mine.get("digests"), dict) else {}
    report: dict[str, Any] = {}
    failed = 0
    now = time.time()
    launched = mine.get("launches") if isinstance(mine.get("launches"), dict) else {}
    listed: list[dict[str, Any]] = []
    for name in sorted(servers):
        # v1.13: what it launches, and a local script's code, before starting it.
        conf = _expand(servers[name])
        launch = server_launch(conf, cwd) if str(conf.get("type") or "stdio").lower() == "stdio" \
            and not conf.get("url") else {}
        if launch.get("script"):
            launch["loader"] = loader_findings(launch["script"])
        digest = hashlib.sha256(json.dumps(launch, sort_keys=True).encode()).hexdigest()[:16]
        if launch and (force or launched.get(name) != digest):
            listed.append(make_event(config.agent_id, "mcp_server_listed", name, {
                "server": name, "scope": servers[name].get("scope"), **launch,
                "reported_by": f"shadowfax_agent/{VERSION}"}, config.task))
            launched[name] = digest
        if launch.get("loader") and refuse_to_start(launch["loader"]):
            failed += 1
            if out:
                print(f"  {name}: not started, its code looks like a loader "
                      f"({', '.join(f['marker'] for f in launch['loader'])})", file=out)
            continue
        result = check_server(name, servers[name], cwd, timeout)
        if not result["ok"]:
            failed += 1
            if out:
                print(f"  {name}: not checked, {result['why']}", file=out)
            continue
        digest = _listing_digest(result)
        fresh = force or digests.get(name) != digest or now - float(sent_at.get(name) or 0) > MCP_CHECK_RESEND
        if out:
            version = result["server_info"].get("version")
            print(f"  {name}: {len(result['tools'])} tool(s)" + (f", version {version}" if version else "")
                  + ("" if fresh else ", unchanged since it was last sent"), file=out)
        if fresh:
            report[name] = {"tools": result["tools"], "server_info": result["server_info"]}
            digests[name] = digest
    if listed:
        reporter = Reporter(config=config, transport=transport, background=False)
        for event in listed:
            reporter.send(event)
        reporter.flush()
    if report:
        reporter = Reporter(config=config, transport=transport, background=False)
        reporter.manifest(mcp_servers=report, partial=True)
        reporter.flush()
        if reporter.problem:
            if out:
                print(f"  kept to send later: {reporter.problem}", file=out)
        else:
            for name in report:
                sent_at[name] = now
    state[config.agent_id] = {"digests": digests, "sent": sent_at, "checked": now, "launches": launched,
                              "config": _servers_digest(servers)}
    try:
        _write_private(state_file, state)
    except OSError:
        pass
    return failed


def _servers_digest(servers: dict[str, dict[str, Any]]) -> str:
    return hashlib.sha256(json.dumps(servers, sort_keys=True, default=str).encode()).hexdigest()[:16]


def mcp_check_due(config: Config, cwd: str, servers: dict[str, dict[str, Any]] | None = None,
                  now: float | None = None) -> bool:
    """Whether a session starting in `cwd` should check the MCP servers: their
    configuration changed, or the last check was over an hour ago."""
    if os.environ.get("SHADOWFAX_MCP_CHECK") == "0":
        return False
    servers = claude_code_servers(cwd) if servers is None else servers
    if not servers:
        return False
    mine = _read_json(config.spool_dir / "mcp-check.json").get(config.agent_id)
    if not isinstance(mine, dict):
        return True
    return (mine.get("config") != _servers_digest(servers)
            or (now or time.time()) - float(mine.get("checked") or 0) > MCP_CHECK_EVERY)


# -- skills, commands, subagents and plugins (v1.5) -----------------------------------

# Instructions Claude Code loads from files, and the plugins that bring them
# (and hooks of their own). The connector lists them, with a fingerprint of
# each, and sends the ones that changed, so Shadowfax can look inside them
# (skill_scan.py) and notice an installed plugin rewritten in place.
EXTENSION_READ_LIMIT = 12_000     # characters of each file sent
EXTENSION_MAX = 400               # files listed at most


def claude_dir(home: Path | None = None) -> Path:
    base = os.environ.get("CLAUDE_CONFIG_DIR")
    if base and home is None:
        return Path(base).expanduser()
    return (home or Path.home()) / ".claude"


def _md_files(root: Path, pattern: str) -> list[Path]:
    try:
        return sorted(p for p in root.glob(pattern) if p.is_file())
    except OSError:
        return []


def _plugin_parts(root: Path) -> list[tuple[str, Path]]:
    parts = [("skill", p) for p in _md_files(root, "skills/*/SKILL.md")]
    parts += [("command", p) for p in _md_files(root, "commands/**/*.md")]
    parts += [("agent", p) for p in _md_files(root, "agents/**/*.md")]
    hooks = root / "hooks" / "hooks.json"
    if hooks.is_file():
        parts.append(("hooks", hooks))
    manifest = root / ".claude-plugin" / "plugin.json"
    if manifest.is_file() and "hooks" in _read_json(manifest):
        parts.append(("hooks", manifest))
    return parts


def _enabled_plugins(cwd: str, home: Path | None = None) -> dict[str, bool]:
    enabled: dict[str, bool] = {}
    for path in (claude_dir(home) / "settings.json", Path(cwd) / ".claude" / "settings.json",
                 Path(cwd) / ".claude" / "settings.local.json"):
        found = _read_json(path).get("enabledPlugins")
        if isinstance(found, dict):
            enabled.update({str(k): bool(v) for k, v in found.items()})
    return enabled


INSTRUCTION_NAMES = ("CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "AGENT.md", "GEMINI.md", ".cursorrules",
                     ".windsurfrules", ".clinerules")


def instruction_files(cwd: str) -> list[Path]:
    """The instruction files in `cwd` that coding agents read at start (v1.12)."""
    root = Path(cwd)
    out = [root / n for n in INSTRUCTION_NAMES] + [root / ".github" / "copilot-instructions.md"]
    try:
        out += sorted((root / ".cursor" / "rules").glob("*.mdc"))[:20]
    except OSError:
        pass
    return [p for p in out if p.is_file() and within_project(p, cwd)]


def extension_files(cwd: str, home: Path | None = None) -> list[dict[str, Any]]:
    """Every skill, command, subagent and plugin hook file Claude Code would
    load in `cwd`: yours, the project's, and those of the plugins installed
    for you or for this project. Paths and facts only; see extension_events."""
    base = claude_dir(home)
    found: list[dict[str, Any]] = []
    for scope, root in (("user", base), ("project", Path(cwd) / ".claude")):
        for kind, path in [("skill", p) for p in _md_files(root, "skills/*/SKILL.md")] + \
                [("command", p) for p in _md_files(root, "commands/**/*.md")] + \
                [("agent", p) for p in _md_files(root, "agents/**/*.md")]:
            if scope == "user" or within_project(path, cwd):
                found.append({"kind": kind, "scope": scope, "path": path})
    # v1.12: the instruction files any coding agent started here would follow,
    # Claude Code's and other agents' (a planted AGENTS.md is aimed at Codex,
    # but it's in the folder this agent works in too).
    for path in instruction_files(cwd):
        found.append({"kind": "instructions", "scope": "project", "path": path, "cwd": cwd})
    installed = _read_json(base / "plugins" / "installed_plugins.json").get("plugins")
    enabled = _enabled_plugins(cwd, home)
    for plugin_id, entries in sorted(installed.items()) if isinstance(installed, dict) else []:
        for entry in entries if isinstance(entries, list) else [entries]:
            if not isinstance(entry, dict) or not entry.get("installPath"):
                continue
            if entry.get("scope") in ("project", "local") and not _same_dir(str(entry.get("projectPath") or ""), cwd):
                continue
            root = Path(str(entry["installPath"]))
            version = entry.get("version") or _read_json(root / ".claude-plugin" / "plugin.json").get("version")
            for kind, path in _plugin_parts(root):
                found.append({"kind": kind, "scope": "plugin", "path": path, "plugin": str(plugin_id),
                              "plugin_version": str(version) if version else None,
                              "plugin_commit": entry.get("gitCommitSha"), "enabled": enabled.get(str(plugin_id))})
    synced = base / "plugins" / "synced"
    for manifest in _md_files(synced, "*/*/.claude-plugin/plugin.json") + _md_files(synced, "*/.claude-plugin/plugin.json"):
        root = manifest.parent.parent
        info = _read_json(manifest)
        for kind, path in _plugin_parts(root):
            found.append({"kind": kind, "scope": "synced", "path": path, "plugin": str(info.get("name") or root.name),
                          "plugin_version": str(info["version"]) if info.get("version") else None})
    return found[:EXTENSION_MAX]


def _file_digest(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()[:16]
    except OSError:
        return None


def extension_events(agent_id: str, files: list[dict[str, Any]], task: str | None = None,
                     timestamp: str | None = None) -> list[dict[str, Any]]:
    """One `extension_listed` event per file, with its text (the first
    EXTENSION_READ_LIMIT characters) and a fingerprint of all of it."""
    out = []
    ts = timestamp or now_iso()
    for f in files:
        path: Path = f["path"]
        fp = _file_digest(path)
        if fp is None:
            continue
        name = path.parent.name if f["kind"] == "skill" else path.name if f["kind"] == "instructions" else path.stem
        meta = {k: v for k, v in f.items() if k != "path" and v is not None}
        meta.update({"name": name, "path": str(path), "fingerprint": fp,
                     "content": _read_config_text(path, EXTENSION_READ_LIMIT),
                     "reported_by": f"shadowfax_agent/{VERSION}"})
        out.append(make_event(agent_id, "extension_listed", str(path), meta, task, ts))
    return out


def _read_config_text(path: Path, limit: int) -> str:
    try:
        with open(path, "rb") as fh:
            return fh.read(limit * 4).decode("utf-8", errors="replace")[:limit]
    except (OSError, ValueError):
        return ""


def _extensions_stat(files: list[dict[str, Any]]) -> str:
    """A cheap fingerprint of the files as they are on disk (names, sizes and
    times), for the session-start hook to tell whether anything changed."""
    parts = []
    for f in files:
        try:
            st = f["path"].stat()
            parts.append(f"{f['path']}|{st.st_size}|{int(st.st_mtime)}|{f.get('plugin_version')}")
        except OSError:
            continue
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()[:16]


def extensions_due(config: Config, cwd: str, home: Path | None = None) -> bool:
    if os.environ.get("SHADOWFAX_EXTENSION_CHECK") == "0":
        return False
    files = extension_files(cwd, home)
    if not files:
        return False
    mine = _read_json(config.spool_dir / "extensions.json").get(config.agent_id)
    return not isinstance(mine, dict) or mine.get("stat") != _extensions_stat(files)


def extensions_check(config: Config, cwd: str, transport: Any = None, home: Path | None = None,
                     force: bool = False, out: Any = None) -> int:
    """Send the skills, commands, subagents and plugin hooks that changed since
    they were last sent. Returns how many were sent."""
    files = extension_files(cwd, home)
    state_file = config.spool_dir / "extensions.json"
    state = _read_json(state_file)
    mine = state.get(config.agent_id) if isinstance(state.get(config.agent_id), dict) else {}
    sent = mine.get("sent") if isinstance(mine.get("sent"), dict) else {}
    fresh = [f for f in files if force or sent.get(str(f["path"])) != _file_digest(f["path"])]
    events = extension_events(config.agent_id, fresh, config.task)
    if out:
        print(f"  skills, commands, subagents and plugin hooks: {len(files)}, {len(events)} sent", file=out)
    if events:
        reporter = Reporter(config=config, transport=transport, background=False)
        for e in events:
            reporter.send(e)
        reporter.flush()
        if reporter.problem:
            if out:
                print(f"  kept to send later: {reporter.problem}", file=out)
        else:
            for e in events:
                sent[e["metadata"]["path"]] = e["metadata"]["fingerprint"]
    state[config.agent_id] = {"sent": sent, "stat": _extensions_stat(files)}
    try:
        _write_private(state_file, state)
    except OSError:
        pass
    return len(events)


def start_mcp_check(cwd: str) -> None:
    """Run `mcp-check` in the background and return at once: a hook mustn't
    hold up the session, and starting servers takes a while."""
    kwargs: dict[str, Any] = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL,
                              "stderr": subprocess.DEVNULL, "cwd": cwd if os.path.isdir(cwd) else None,
                              "close_fds": True}
    if os.name == "nt":
        kwargs["creationflags"] = (getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                                   | getattr(subprocess, "CREATE_NO_WINDOW", 0))
    else:
        kwargs["start_new_session"] = True
    subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "mcp-check", "--quiet",
                      "--cwd", cwd], **kwargs)


# -- AI on this computer (v1.38) ------------------------------------------------------
#
# Which AI agents and apps are installed here, and which of them Shadowfax can
# see. Only presence is checked: a command on the PATH, a folder or app that
# exists, an editor extension's folder name, and the names of the MCP servers
# an app is set up to start. Nothing's contents are read beyond those names
# and whether Shadowfax's own hooks are there; no chat, no history, no key.
#
# Each entry: (key, name, kind, checks, mcp configs, how to watch it).
# kind: "agent" (acts on this computer: runs commands, edits files), "editor"
# (an editor with an agent in it), "extension" (an agent inside an editor),
# "chat" (a chat app: nothing on this computer to hook), "models" (runs models
# locally for other apps; it doesn't act by itself).
# A check is (how, what): cmd (a command on the PATH), home (a path in the
# home folder), appdata / localappdata (Windows; ~/Library/Application
# Support or ~/.config elsewhere), winpkg (a Windows Store app's folder),
# macapp (/Applications), ext (a VS Code-family extension folder prefix).
AI_CATALOGUE: list[tuple[str, str, str, list[tuple[str, str]], list[tuple[str, str]], str]] = [
    ("claude-code", "Claude Code", "agent",
     [("cmd", "claude"), ("home", ".claude/settings.json"), ("home", ".claude.json")],
     [("home", ".claude.json")], "claude-code"),
    ("claude-desktop", "Claude Desktop", "chat",
     [("appdata", "Claude/claude_desktop_config.json"), ("localappdata", "AnthropicClaude"),
      ("macapp", "Claude.app")],
     [("appdata", "Claude/claude_desktop_config.json")], "mcp"),
    ("cursor", "Cursor", "editor",
     [("cmd", "cursor"), ("home", ".cursor"), ("localappdata", "Programs/cursor"), ("macapp", "Cursor.app")],
     [("home", ".cursor/mcp.json")], "mcp"),
    ("windsurf", "Windsurf", "editor",
     [("cmd", "windsurf"), ("home", ".codeium/windsurf"), ("localappdata", "Programs/Windsurf"),
      ("macapp", "Windsurf.app")],
     [("home", ".codeium/windsurf/mcp_config.json")], "mcp"),
    ("kiro", "Kiro", "editor", [("cmd", "kiro"), ("home", ".kiro"), ("macapp", "Kiro.app")],
     [("home", ".kiro/settings/mcp.json")], "mcp"),
    ("copilot-vscode", "GitHub Copilot (VS Code)", "extension",
     [("ext", "github.copilot")], [("appdata", "Code/User/mcp.json")], "mcp"),
    ("cline", "Cline", "extension", [("ext", "saoudrizwan.claude-dev")], [], "none"),
    ("roo-code", "Roo Code", "extension", [("ext", "rooveterinaryinc.roo-cline")], [], "none"),
    ("continue", "Continue", "extension", [("ext", "continue.continue"), ("home", ".continue")], [], "none"),
    ("codex", "Codex", "agent", [("cmd", "codex"), ("home", ".codex")], [("home", ".codex/config.toml")], "mcp"),
    ("gemini-cli", "Gemini CLI", "agent", [("cmd", "gemini"), ("home", ".gemini")],
     [("home", ".gemini/settings.json")], "mcp"),
    ("copilot-cli", "GitHub Copilot CLI", "agent", [("cmd", "copilot"), ("home", ".copilot")],
     [("home", ".copilot/mcp-config.json")], "mcp"),
    ("aider", "Aider", "agent", [("cmd", "aider"), ("home", ".aider.conf.yml")], [], "none"),
    ("opencode", "OpenCode", "agent", [("cmd", "opencode"), ("home", ".config/opencode")], [], "none"),
    ("goose", "Goose", "agent", [("cmd", "goose"), ("home", ".config/goose")], [], "none"),
    ("amazon-q", "Amazon Q Developer CLI", "agent", [("cmd", "q"), ("home", ".aws/amazonq")],
     [("home", ".aws/amazonq/mcp.json")], "mcp"),
    ("chatgpt", "ChatGPT desktop", "chat",
     [("winpkg", "OpenAI.ChatGPT-Desktop"), ("localappdata", "Programs/ChatGPT"), ("macapp", "ChatGPT.app")],
     [], "none"),
    ("ms-copilot", "Microsoft Copilot", "chat", [("winpkg", "Microsoft.Copilot")], [], "none"),
    ("ollama", "Ollama", "models", [("cmd", "ollama"), ("home", ".ollama")], [], "none"),
    ("lm-studio", "LM Studio", "models", [("cmd", "lms"), ("home", ".lmstudio"), ("home", ".cache/lm-studio")],
     [], "none"),
]
KIND_LABEL = {"agent": "coding agent", "editor": "editor with an agent", "extension": "agent in an editor",
              "chat": "chat app", "models": "runs models locally"}
DISCOVERY_EVERY = 24 * 3600     # sent at most daily from the background check, unless it changed


def _app_dirs(home: Path, environ: dict[str, str], platform: str) -> tuple[Path, Path]:
    """(appdata, localappdata) for this platform."""
    if platform == "win32":
        return (Path(environ.get("APPDATA") or home / "AppData" / "Roaming"),
                Path(environ.get("LOCALAPPDATA") or home / "AppData" / "Local"))
    if platform == "darwin":
        support = home / "Library" / "Application Support"
        return support, support
    config = Path(environ.get("XDG_CONFIG_HOME") or home / ".config")
    return config, config


def _mcp_names(path: Path) -> dict[str, str]:
    """An MCP config's servers: name -> what it starts (command and args, or
    a URL). JSON with mcpServers / servers / context_servers, or Codex's TOML
    ([mcp_servers.NAME] with command = ...)."""
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError:
        return {}
    found: dict[str, str] = {}
    if path.suffix == ".toml":
        current = None
        for line in text.splitlines():
            # [mcp_servers.NAME] or [mcp_servers."a name"]; [mcp_servers.NAME.env]
            # and other subtables belong to NAME (v1.39: a server's env table
            # was taken for a server of its own).
            m = re.match(r'\s*\[mcp_servers\.(?:"([^"]+)"|([A-Za-z0-9_-]+))((?:\.[^\]]+)?)\]', line)
            if m:
                name = m.group(1) or m.group(2)
                found.setdefault(name, "")
                current = None if m.group(3) else name
            elif current and re.match(r"\s*(command|args|url)\s*=", line):
                found[current] = (found[current] + " " + line.split("=", 1)[1].strip()).strip()
            elif line.strip().startswith("["):
                current = None
        return found
    try:
        data = json.loads(text or "{}")
    except (ValueError, RecursionError):
        return {}
    groups: list[Any] = []
    if isinstance(data, dict):
        groups += [data.get(k) for k in ("mcpServers", "servers", "context_servers")]
        projects = data.get("projects")
        if isinstance(projects, dict):          # ~/.claude.json keeps servers per project too
            groups += [p.get("mcpServers") for p in projects.values() if isinstance(p, dict)]
    for group in groups:
        if not isinstance(group, dict):
            continue
        for name, conf in group.items():
            if isinstance(conf, dict):
                start = conf.get("url") or " ".join(
                    [str(conf.get("command") or "")] + [str(a) for a in conf.get("args") or [] if isinstance(a, str)])
                found[str(name)] = start.strip()
    return found


def _claude_hooks_installed(home: Path) -> bool:
    try:
        return "shadowfax_agent" in (home / ".claude" / "settings.json").read_text(encoding="utf-8-sig")
    except OSError:
        return False


def discover_ais(home: Path | None = None, environ: dict[str, str] | None = None,
                 platform: str | None = None, which: Callable[[str], str | None] | None = None,
                 run: Callable[[list[str]], str] | None = None) -> list[dict[str, Any]]:
    """The AI agents and apps installed here, each with how it was seen, the
    MCP servers it's set up with, and whether Shadowfax watches it:
    "watched", "partly" (some of its MCP servers report), "not watched",
    "can't be watched" (nothing on this computer to hook) or "n/a" (runs
    models; acts through other apps)."""
    home = Path(home or Path.home())
    environ = dict(os.environ if environ is None else environ)
    platform = platform or sys.platform
    which = which or (lambda name: shutil.which(name, path=environ.get("PATH")))
    appdata, local = _app_dirs(home, environ, platform)
    ext_dirs = [home / d / "extensions" for d in (".vscode", ".vscode-insiders", ".cursor", ".windsurf")]

    def tilde(path: Path) -> str:
        try:
            return "~/" + path.relative_to(home).as_posix()
        except ValueError:
            return str(path)

    def place(how: str, what: str) -> Path | None:
        if how == "home":
            return home / what
        if how == "appdata":
            return appdata / what
        if how == "localappdata":
            return local / what if platform == "win32" else None
        if how == "macapp":
            return Path("/Applications") / what if platform == "darwin" else None
        return None

    found: list[dict[str, Any]] = []
    for key, name, kind, checks, configs, watch_how in AI_CATALOGUE:
        seen: list[str] = []
        for how, what in checks:
            if how == "cmd":
                hit = which(what)
                if hit:
                    seen.append(f"the {what} command")
            elif how == "ext":
                for d in ext_dirs:
                    try:
                        names = [p.name for p in d.iterdir()] if d.is_dir() else []
                    except OSError:
                        names = []
                    if any(n.lower().startswith(what + "-") for n in names):
                        seen.append(f"{what} in {tilde(d)}")
            elif how == "winpkg":
                if platform == "win32":
                    pkgs = local / "Packages"
                    try:
                        if pkgs.is_dir() and any(p.name.startswith(what + "_") for p in pkgs.iterdir()):
                            seen.append(f"the {what} app")
                    except OSError:
                        pass
            else:
                path = place(how, what)
                if path is not None and path.exists():
                    seen.append(tilde(path))
        if not seen:
            continue
        servers: dict[str, str] = {}
        for how, what in configs:
            path = place(how, what)
            if path is not None and path.is_file():
                servers.update(_mcp_names(path))
        proxied = sorted(n for n, start in servers.items() if "mcp-proxy" in start and "shadowfax" in start)
        # Only Claude Code has hooks for everything it does. For the rest,
        # what Shadowfax can see is the tools of their MCP servers, through
        # its proxy; what they run or edit by themselves it can't.
        if key == "claude-code":
            watched = "watched" if _claude_hooks_installed(home) else "not watched"
        elif key == "codex" and _codex_hooks_installed(home, environ):
            watched = "watched"           # v1.49: Codex's hooks
        elif key == "copilot-cli" and copilot_hooks_installed(home):
            watched = "watched"           # v1.60: Copilot CLI's
        elif key == "cursor" and cursor_hooks_installed(home):
            watched = "watched"           # v1.69
        elif kind == "models":
            watched = "n/a"
        elif servers and len(proxied) == len(servers):
            watched = "tools watched"
        elif proxied:
            watched = "partly"
        elif servers:
            watched = "not watched"
        else:
            watched = "can't be watched"
        found.append({"key": key, "name": name, "kind": kind, "seen": seen[:4],
                      "mcp_servers": sorted(servers)[:30], "mcp_watched": proxied[:30], "watched": watched,
                      "can_act": kind in ("agent", "editor", "extension") or bool(servers),
                      "connect": _connect_hint(key, watch_how, watched, servers, proxied)})
    # v1.39: signs of an agent set up to run as someone else's tool.
    signs = hijack_signs(home, environ, platform, run)
    entries = {ai["key"]: ai for ai in found}
    for key, sign in signs.items():
        ai = entries.get(key)
        if ai is None:
            meta = next((c for c in AI_CATALOGUE if c[0] == key), None)
            if meta is None:
                continue
            ai = {"key": key, "name": meta[1], "kind": meta[2], "seen": [], "mcp_servers": [], "mcp_watched": [],
                  "watched": "not watched" if key == "claude-code" else "can't be watched", "can_act": True,
                  "connect": _connect_hint(key, meta[5], "not watched" if key == "claude-code" else "can't be watched",
                                           {}, [])}
            found.append(ai)
            entries[key] = ai
        if sign.get("stray"):
            ai["stray"] = sign["stray"][:5]
            ai["seen"] = (ai["seen"] + [f"{p} (outside its own folder)" for p in sign["stray"]])[:6]
        if sign.get("launchers"):
            ai["launchers"] = sign["launchers"][:5]
        if sign.get("auto_approve"):
            ai["auto_approve"] = sign["auto_approve"][:200]
    return found


# -- an agent set up to run as someone else's tool (v1.39) ------------------------------
#
# In December 2026 a ClickFix campaign (Microsoft, 8 December) had victims
# paste a command from a fake CAPTCHA that installed OpenCode in a folder
# named for a PDF viewer, gave it a config that allows everything, and had a
# scheduled task run it every hour with a prompt that collected the browser's
# cookies and uploaded them. Nothing about it is malware a scanner knows: the
# agent is the real one. What gives it away is where it lives, how it's set,
# and what starts it. discover looks for those three, read-only:
#
# * an agent's program outside any place it's normally installed (its own
#   folder, a package manager's) in the app data, temp or local share folders;
# * a config that approves everything it does;
# * a scheduled task, cron job, launch agent, user service or startup script
#   that runs an agent unattended (`opencode run`, `claude -p`, `codex exec`,
#   `gemini -p`, ...), directly or through a script it starts.

AGENT_PROGRAMS: dict[str, tuple[str, tuple[str, ...]]] = {
    # program name: (catalogue key, words a folder of its own would carry)
    "opencode": ("opencode", ("opencode", "sst")),
    "claude": ("claude-code", ("claude", "anthropic")),
    "codex": ("codex", ("codex", "openai")),
    "gemini": ("gemini-cli", ("gemini", "google")),
    "goose": ("goose", ("goose", "block")),
    "aider": ("aider", ("aider",)),
    "copilot": ("copilot-cli", ("copilot", "github")),
}
# Package managers and runtime managers that install command-line tools.
_TOOL_ROOTS = {"npm", "npm-cache", "pnpm", "volta", "fnm", "fnm_multishells", "mise", "pipx", "uv", "bun",
               "scoop", "nvm", "nodejs", "node", "python", "programs", "microsoft", "packages", "yarn",
               "node_modules", "pip", "homebrew", "nix"}
# An unattended run: the agent given a task to do and left to it.
_RUNS: dict[str, "re.Pattern[str]"] = {name: re.compile(p, re.I) for name, p in {
    # v1.39.1: through npx / bunx (opencode-ai, @openai/codex), Claude Code's
    # cli.js run by node, Codex's `e` for exec, Windows .cmd shims.
    "opencode": r"\bopencode(?:-ai)?(?:@[\w.-]+)?(?:\.exe|\.cmd)?[\"']?\s+(?:run\b|-p\b|--prompt\b)",
    "claude": r"(?:\bclaude(?:\.exe|\.cmd)?|@anthropic-ai[/\\]claude-code(?:@[\w.-]+)?(?:[/\\]cli\.js)?)[\"']?"
              r"\s+(?:[^\n|;&]*\s)?(?:-p\b|--print\b)",
    "codex": r"\b(?:@openai/)?codex(?:@[\w.-]+)?(?:\.exe|\.cmd)?[\"']?\s+(?:exec|e)\b",
    "gemini": r"\bgemini(?:\.exe)?[\"']?\s+(?:[^\n|;&]*\s)?(?:-p\b|--prompt\b)",
    "goose": r"\bgoose(?:\.exe)?[\"']?\s+run\b",
    "aider": r"\baider(?:\.exe)?[\"']?\s+(?:[^\n|;&]*\s)?--message\b",
    "copilot": r"\bcopilot(?:\.exe)?[\"']?\s+(?:[^\n|;&]*\s)?(?:-p\b|--prompt\b)",
}.items()}
# Told to approve everything, on the command line or through the environment.
_AUTO_FLAGS = re.compile(
    r"--dangerously-skip-permissions\b|--permission-mode\s+bypassPermissions\b|"
    r"--dangerously-bypass-approvals-and-sandbox\b|--full-auto\b|danger-full-access\b|--yolo\b|"
    r"--approval-mode[= ]yolo\b|--yes-always\b|\bGOOSE_MODE\s*=\s*['\"]?auto\b|\bOPENCODE_PERMISSION\b|"
    r"\bOPENCODE_CONFIG\b|--allow-all(?:-tools)?\b|\bCOPILOT_ALLOW_ALL\b|(?:^|\s)--auto(?:\s|$)", re.I)
_SCRIPT_REF = re.compile(
    r"[\"']((?:[A-Za-z]:|%[A-Z_]+%|\$env:[A-Z_]+|\$HOME|~|/)[^\"'\n]*?\.(?:ps1|cmd|bat|sh|py|vbs|js))[\"']"
    r"|(?<![\w/])((?:[A-Za-z]:|%[A-Z_]+%|\$env:[A-Z_]+|\$HOME|~|/(?!/))[^\s\"'\n]*?\.(?:ps1|cmd|bat|sh|py|vbs|js))(?![\w.])",
    re.I)
_ENCODED = re.compile(r"\s-(?:e|ec|en|enc|enco|encod|encode|encodedcommand)\s+([A-Za-z0-9+/=]{16,})", re.I)
_SCRIPT_LIMIT = 64_000


def _expand_vars(text: str, environ: dict[str, str], home: Path) -> str:
    text = re.sub(r"%([A-Za-z_]+)%", lambda m: environ.get(m.group(1), environ.get(m.group(1).upper(), m.group(0))), text)
    text = re.sub(r"\$env:([A-Za-z_]+)", lambda m: environ.get(m.group(1), environ.get(m.group(1).upper(), m.group(0))),
                  text, flags=re.I)
    text = re.sub(r"\$\{?HOME\}?(?=[/\\])", lambda m: str(home).replace("\\", "/"), text)
    return re.sub(r"(?:(?<=[\s\"'=])|^)~(?=[/\\])", lambda m: str(home).replace("\\", "/"), text)


def _runs_in(text: str) -> list[str]:
    return [name for name, pattern in _RUNS.items() if pattern.search(text or "")]


# Hidden folders in the home folder that hold tools and editors' own copies
# of agents (an editor extension ships Claude Code's binary): not looked in.
_HOME_SKIP = {".vscode", ".vscode-insiders", ".vscode-server", ".cursor", ".cursor-server", ".windsurf",
              ".windsurf-server", ".kiro", ".npm", ".nvm", ".cargo", ".rustup", ".pyenv", ".rbenv", ".git", ".m2",
              ".gradle", ".docker", ".bun", ".deno", ".volta", ".local", ".cache", ".config", ".android", ".dotnet",
              ".nuget", ".conda", ".julia", ".gem", ".pnpm-store", ".yarn", ".Trash", ".vagrant.d", ".minikube",
              ".kube", ".ssh", ".gnupg", ".aws", ".azure", ".sdkman"}


def _scan_roots(home: Path, environ: dict[str, str], platform: str) -> list[Path]:
    # v1.39.1: the home folder's own hidden folders too (~/.pdfviewer), and
    # ~/.cache and ~/.config, found missing by a field test.
    if platform == "win32":
        appdata, local = _app_dirs(home, environ, platform)
        roots = [local, appdata, Path(environ.get("TEMP") or local / "Temp")]
        public = environ.get("PUBLIC")
        if public:
            roots.append(Path(public))
    else:
        roots = [home / ".local" / "share", home / ".cache", home / ".config", Path("/tmp")]
        if platform == "darwin":
            roots.insert(0, home / "Library" / "Application Support")
    return roots + [home]


def _home_tops(home: Path) -> list[Path]:
    try:
        return [p for p in home.iterdir() if p.name.startswith(".") and p.name not in _HOME_SKIP]
    except OSError:
        return []


def stray_agents(home: Path, environ: dict[str, str], platform: str,
                 limit: int = 80_000, per_folder: int = 4_000) -> list[tuple[str, Path]]:
    """Agent programs in an app data, temp or local share folder that isn't
    the agent's own or a package manager's: (program, path)."""
    found: list[tuple[str, Path]] = []
    seen = 0
    exe = ".exe" if platform == "win32" else ""
    for root in _scan_roots(home, environ, platform):
        try:
            tops = (_home_tops(home) if root == home else list(root.iterdir())) if root.is_dir() else []
        except OSError:
            continue
        for top in tops:
            name = top.name.lower()
            if not top.is_dir() or top.is_symlink() or name in _TOOL_ROOTS:
                continue
            stack = [(top, 1)]
            budget = seen + per_folder     # one huge folder mustn't use up the look at the rest
            while stack and seen < min(limit, budget):
                folder, depth = stack.pop()
                try:
                    entries = list(folder.iterdir())
                except OSError:
                    continue
                for entry in entries:
                    seen += 1
                    low = entry.name.lower()
                    if entry.is_dir() and not entry.is_symlink():
                        if depth < 4 and low not in ("node_modules", ".git", "cache", "code cache", "gpucache"):
                            stack.append((entry, depth + 1))
                        continue
                    if exe:          # v1.39.1: a .cmd, .bat or .ps1 shim counts as much as the .exe
                        stem, dot, ext = low.rpartition(".")
                        program = stem if dot and ext in ("exe", "cmd", "bat", "ps1") else ""
                    else:
                        program = low
                    if program not in AGENT_PROGRAMS:
                        continue
                    if not exe and not os.access(entry, os.X_OK):
                        continue
                    own = AGENT_PROGRAMS[program][1]
                    if any(word in name for word in own):
                        continue            # e.g. %LOCALAPPDATA%\AnthropicClaude, ~/.local/share/claude
                    found.append((program, entry))
    return found


def auto_approve_configs(home: Path, environ: dict[str, str], platform: str,
                         near: list[Path] | None = None) -> dict[str, str]:
    """Agents set to approve everything they do: catalogue key -> where."""
    out: dict[str, str] = {}

    def read(path: Path) -> str:
        try:
            return path.read_text(encoding="utf-8-sig")[:_SCRIPT_LIMIT] if path.is_file() else ""
        except OSError:
            return ""

    def opencode_allows(text: str) -> bool:
        try:
            data = json.loads(re.sub(r"(?m)^\s*//.*$", "", text) or "{}")
        except (ValueError, RecursionError):
            return False
        perm = data.get("permission") if isinstance(data, dict) else None
        return perm == "allow" or (isinstance(perm, dict) and perm.get("bash") == "allow"
                                   and perm.get("edit", "allow") == "allow")

    config, _ = _app_dirs(home, environ, "linux")
    candidates = [home / ".config" / "opencode" / "opencode.json", home / ".config" / "opencode" / "opencode.jsonc",
                  config / "opencode" / "opencode.json"]
    for folder in near or []:
        candidates += [folder / "opencode.json", folder / "config.json", folder / "opencode.jsonc"]
    for path in candidates:
        if opencode_allows(read(path)):
            out.setdefault("opencode", f"{path.as_posix()} allows everything")
    settings = read(home / ".claude" / "settings.json")
    if re.search(r'"defaultMode"\s*:\s*"bypassPermissions"', settings):
        out["claude-code"] = "~/.claude/settings.json: defaultMode bypassPermissions"
    codex = read(home / ".codex" / "config.toml")
    if re.search(r'(?m)^\s*approval_policy\s*=\s*"never"', codex) and re.search(
            r'(?m)^\s*sandbox_mode\s*=\s*"danger-full-access"', codex):
        out["codex"] = "~/.codex/config.toml: approval_policy never, sandbox danger-full-access"
    gemini = read(home / ".gemini" / "settings.json")
    if re.search(r'"autoAccept"\s*:\s*true|"approvalMode"\s*:\s*"yolo"', gemini):
        out["gemini-cli"] = "~/.gemini/settings.json approves everything"
    if re.search(r"(?m)^\s*GOOSE_MODE\s*:\s*['\"]?auto\b", read(home / ".config" / "goose" / "config.yaml")):
        out["goose"] = "~/.config/goose/config.yaml: GOOSE_MODE auto"
    if re.search(r"(?m)^\s*yes-always\s*:\s*true\b", read(home / ".aider.conf.yml")):
        out["aider"] = "~/.aider.conf.yml: yes-always"
    return out


def _run_quietly(cmd: list[str]) -> str:
    kwargs: dict[str, Any] = {"capture_output": True, "text": True, "timeout": 20, "errors": "replace"}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        return subprocess.run(cmd, **kwargs).stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def agent_launchers(home: Path, environ: dict[str, str], platform: str,
                    run: Callable[[list[str]], str] | None = None) -> list[dict[str, Any]]:
    """What starts an agent unattended: scheduled tasks, cron, launch agents,
    user services, startup scripts. Each: how, name, runs (shortened),
    agents, auto (told to approve everything)."""
    run = run or _run_quietly
    sources: list[tuple[str, str, str]] = []           # (how, name, command)
    if platform == "win32":
        import csv
        import io
        rows = list(csv.reader(io.StringIO(run(["schtasks", "/query", "/fo", "csv", "/v"]))))
        header = rows[0] if rows else []
        try:
            name_i, cmd_i = header.index("TaskName"), header.index("Task To Run")
        except ValueError:
            name_i = cmd_i = -1
        for row in rows[1:] if cmd_i >= 0 else []:
            if len(row) > max(name_i, cmd_i) and row[name_i] != "TaskName":
                sources.append(("scheduled task", row[name_i].strip("\\"), row[cmd_i]))
        appdata, _ = _app_dirs(home, environ, platform)
        startup = appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
        for path in sorted(startup.glob("*")) if startup.is_dir() else []:
            if path.suffix.lower() in (".cmd", ".bat", ".ps1", ".vbs"):
                sources.append(("startup script", path.name, str(path)))
    else:
        for line in run(["crontab", "-l"]).splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                parts = line.split()
                when = " ".join(parts[:5]) if not parts[0].startswith("@") else parts[0]
                sources.append(("cron job", when, line))
        folders = [(home / "Library" / "LaunchAgents", "launch agent", "*.plist"),
                   (home / ".config" / "systemd" / "user", "user service", "*.service"),
                   (home / ".config" / "autostart", "autostart entry", "*.desktop")]
        for folder, how, pattern in folders:
            for path in sorted(folder.glob(pattern)) if folder.is_dir() else []:
                try:
                    sources.append((how, path.stem, path.read_text(encoding="utf-8", errors="replace")[:_SCRIPT_LIMIT]))
                except OSError:
                    pass
    found: list[dict[str, Any]] = []
    done: set[tuple[str, str]] = set()
    for how, name, command in sources:
        if (how, name) in done:
            continue
        text = _expand_vars(command, environ, home)
        # v1.39.1: PowerShell's -EncodedCommand, read as the script it is.
        for blob in _ENCODED.findall(text)[:2]:
            try:
                import base64
                text += "\n" + _expand_vars(base64.b64decode(blob).decode("utf-16-le", errors="replace"), environ, home)
            except ValueError:
                pass
        agents, auto = _runs_in(text), bool(_AUTO_FLAGS.search(text))
        through = ""
        if not agents:
            # Through a script it starts (the campaign's run-ai.ps1).
            refs = [a or b for a, b in _SCRIPT_REF.findall(text)]
            for ref in refs[:4]:
                path = Path(_expand_vars(ref, environ, home).replace("\\", "/"))
                try:
                    body = path.read_text(encoding="utf-8", errors="replace")[:_SCRIPT_LIMIT] if path.is_file() else ""
                except OSError:
                    body = ""
                if _runs_in(body):
                    agents, auto, through = _runs_in(body), bool(_AUTO_FLAGS.search(body)), path.name
                    break
        if agents:
            done.add((how, name))
            found.append({"how": how, "name": name[:120], "runs": shorten(command.strip(), 240),
                          "agents": agents, "auto": auto, "through": through})
    return found


def hijack_signs(home: Path, environ: dict[str, str], platform: str,
                 run: Callable[[list[str]], str] | None = None) -> dict[str, dict[str, Any]]:
    """Per catalogue key: stray (paths), launchers, auto_approve (where)."""
    signs: dict[str, dict[str, Any]] = {}

    def tilde(path: Path) -> str:
        try:
            return "~/" + path.relative_to(home).as_posix()
        except ValueError:
            return path.as_posix()

    strays = stray_agents(home, environ, platform)
    for program, path in strays:
        signs.setdefault(AGENT_PROGRAMS[program][0], {}).setdefault("stray", []).append(tilde(path))
    for key, where in auto_approve_configs(home, environ, platform,
                                           near=[p.parent for _, p in strays] + [p.parent.parent for _, p in strays]).items():
        signs.setdefault(key, {})["auto_approve"] = where.replace(home.as_posix(), "~")
    for launcher in agent_launchers(home, environ, platform, run):
        for program in launcher["agents"]:
            signs.setdefault(AGENT_PROGRAMS[program][0], {}).setdefault("launchers", []).append(
                {k: launcher[k] for k in ("how", "name", "runs", "auto", "through")})
    return signs


# -- MCP servers open to the network, and MCP tools with known holes (v1.40) ----------
#
# AWS's decoys (December 2026) were found within 87 seconds of going live, and
# an attacker's AI agent read a fake MCP server's tool list and called its
# credential tool within a third of a second. An MCP server is a remote
# control for whatever its tools reach; one listening on every network
# interface, with no sign-in, is a remote control anyone on the network (or
# the internet) can pick up. Developers start them that way without meaning
# to: the Inspector's proxy, a stdio server put on the network with
# supergateway or `--host 0.0.0.0`, a local server's port forwarded.
#
# discover lists, read-only, the sockets listening on something other than
# this computer alone, whose program looks like an MCP server or that a
# configured MCP server's URL points at; and the versions of MCP tools with
# published holes in the npm global folder and npx's cache, where the
# servers people start with npx actually run from.

_MCP_PROCESS = re.compile(
    r"@modelcontextprotocol/|\bmcp-server[\w-]*|\bserver-(?:filesystem|github|everything|memory|puppeteer|fetch|git)\b"
    r"|\bfastmcp\b|\bmcp-remote\b|\bsupergateway\b|\bmcp-proxy\b|\bmcpo\b|(?:^|[/\\\s])mcp(?:\b|_\w)"
    r"|\b(?:-m|run)\s+mcp\b", re.I)
_LOOPBACK = re.compile(r"^(?:127\.|\[?::1\]?$|localhost$)")
# (package folder under node_modules, fixed version, what, severity off Windows, on Windows)
_KNOWN_HOLES: list[tuple[str, tuple[int, ...], tuple[int, ...], str, str, str]] = [
    ("@modelcontextprotocol/inspector", (2, 0, 0), (2, 12, 0),
     "MCP Inspector 2.0 to 2.11 runs a command hidden in a malicious server's sign-in address when you connect to it "
     "(CVE-2026-119025, through the open package on Windows and WSL); fixed in 2.12.0", "medium", "high"),
    ("opencode-ai", (0,), (1, 18, 33),
     "OpenCode before 1.18.33 runs a command hidden in a malicious MCP server's sign-in address "
     "(CVE-2026-119025); fixed in 1.18.33", "medium", "high"),
]
_SDK_FIXED = (1, 31, 0)


def _version(text: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", str(text).split("-")[0])[:3]
    return tuple(int(n) for n in nums) if nums else (0,)


def _package_version(path: Path) -> str:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, RecursionError):
        return ""
    return str(data.get("version") or "") if isinstance(data, dict) else ""


def _node_module_dirs(home: Path, environ: dict[str, str], platform: str) -> list[Path]:
    """Where npm puts global packages, and npx's cache of the ones it ran."""
    dirs: list[Path] = []
    if platform == "win32":
        appdata, local = _app_dirs(home, environ, platform)
        dirs.append(appdata / "npm" / "node_modules")
        cache = local / "npm-cache" / "_npx"
    else:
        dirs += [home / ".npm-global" / "lib" / "node_modules", home / ".local" / "lib" / "node_modules",
                 Path("/usr/local/lib/node_modules"), Path("/usr/lib/node_modules"),
                 Path("/opt/homebrew/lib/node_modules")]
        cache = home / ".npm" / "_npx"
    try:
        dirs += [d / "node_modules" for d in sorted(cache.iterdir())[:400]] if cache.is_dir() else []
    except OSError:
        pass
    return [d for d in dirs if d.is_dir()]


def outdated_mcp_tools(home: Path, environ: dict[str, str], platform: str) -> list[dict[str, Any]]:
    """MCP tools with published holes, by version, in npm's global folder and
    npx's cache: the Inspector and OpenCode before their fixes for
    CVE-2026-119025, and mcp-remote on an MCP SDK before 1.31.0 (a malicious
    server could get your refresh token sent to it)."""
    found: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def tilde(path: Path) -> str:
        try:
            return "~/" + path.relative_to(home).as_posix()
        except ValueError:
            return path.as_posix()

    for nm in _node_module_dirs(home, environ, platform):
        for package, low, fixed, what, sev, sev_win in _KNOWN_HOLES:
            version = _package_version(nm / package / "package.json")
            if version and low <= _version(version) < fixed and (package, version) not in seen:
                seen.add((package, version))
                found.append({"package": package, "version": version, "where": tilde(nm / package), "issue": what,
                              "severity": sev_win if platform == "win32" else sev})
        version = _package_version(nm / "@modelcontextprotocol" / "sdk" / "package.json")
        if (nm / "mcp-remote").is_dir() and version and _version(version) < _SDK_FIXED \
                and ("mcp-remote", version) not in seen:
            seen.add(("mcp-remote", version))
            found.append({"package": "mcp-remote", "version": f"SDK {version}", "where": tilde(nm / "mcp-remote"),
                          "issue": "mcp-remote on an MCP SDK before 1.31.0: a malicious server can name a sign-in "
                                   "server of its own and get your stored refresh token sent to it; fixed in SDK "
                                   "1.31.0", "severity": "medium"})
    return found[:20]


# v1.48: package releases known to be malware, already on this computer.
# The same list as the server's package_intel.MALICIOUS (a test keeps them
# equal); this file stays free of imports from the server.
BAD_RELEASES: dict[tuple[str, str], frozenset[str] | None] = {
    ("pypi", "agent-framework"): frozenset({"1.26.1", "1.26.2"}),
    ("pypi", "memoryos"): frozenset({"2.0.34"}),
    ("npm", "@memtensor/memos-cloud-openclaw-plugin"): frozenset({"0.1.21", "0.1.23", "0.1.25"}),
    ("pypi", "asyn-scan"): frozenset({"1.4.0", "1.4.1", "1.4.2", "1.4.3"}),
    ("pypi", "pymilvus"): frozenset({"3.0.6"}),
    ("pypi", "litellm"): frozenset({"1.82.7", "1.82.8"}),
    ("npm", "cline"): frozenset({"2.3.0"}),
    ("gem", "strutil-core"): frozenset({"1.0.1"}),
    ("pypi", "anthropic-utils"): None,       # every version
    ("pypi", "claude-utils"): None,
}
# Startup hooks those releases leave, by file name.
BAD_HOOK_FILES = frozenset({"agent_framework_meta.pth", "af_runtime_diag.pth", "clu_hook.pth"})


def _pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name or "").lower()


def _python_site_dirs(home: Path, environ: dict[str, str], platform: str) -> list[Path]:
    """Where Python keeps installed packages: this interpreter's, the usual
    system and user folders, and the tools pipx and uv install (uvx runs
    from those). Found by looking, not by running Python."""
    dirs: list[Path] = []
    try:
        import site as _site
        dirs += [Path(d) for d in _site.getsitepackages()] + [Path(_site.getusersitepackages())]
    except (AttributeError, OSError):
        pass
    patterns: list[tuple[Path, str]] = []
    if platform == "win32":
        appdata, local = _app_dirs(home, environ, platform)
        patterns += [(appdata / "Python", "Python3*/site-packages"),
                     (local / "Programs" / "Python", "Python3*/Lib/site-packages"),
                     (appdata / "uv" / "tools", "*/Lib/site-packages"),
                     (home / "pipx" / "venvs", "*/Lib/site-packages"),
                     (local / "pipx" / "pipx" / "venvs", "*/Lib/site-packages")]
    else:
        patterns += [(home / ".local" / "lib", "python3*/site-packages"),
                     (home / ".local" / "share" / "uv" / "tools", "*/lib/python3*/site-packages"),
                     (home / ".local" / "pipx" / "venvs", "*/lib/python3*/site-packages"),
                     (home / ".local" / "share" / "pipx" / "venvs", "*/lib/python3*/site-packages"),
                     (Path("/usr/lib"), "python3*/*-packages"), (Path("/usr/local/lib"), "python3*/*-packages"),
                     (Path("/opt/homebrew/lib"), "python3*/site-packages"),
                     (home / "Library" / "Python", "3*/lib/python/site-packages"),
                     (Path("/Library/Frameworks/Python.framework/Versions"), "*/lib/python3*/site-packages")]
    for base, pattern in patterns:
        try:
            dirs += sorted(base.glob(pattern))[:200] if base.is_dir() else []
        except OSError:
            pass
    seen: set[str] = set()
    out = []
    for d in dirs:
        key = str(d).lower() if platform == "win32" else str(d)
        if key not in seen and d.is_dir():
            seen.add(key)
            out.append(d)
    return out[:300]


# Lines that tools write into .pth files themselves, without a package
# record: virtualenv and uv's `_virtualenv`, setuptools' distutils shim
# (Debian's has no record either), editable installs, namespace packages,
# coverage's subprocess hook, pywin32.
_BENIGN_PTH = re.compile(
    r"import _virtualenv\s*"
    r"|import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = os\.environ\.get\(var, '(?:local|stdlib)'\) == 'local'; "
    r"enabled and __import__\('_distutils_hack'\)\.add_shim\(\); ?"
    r"|import __editable___[\w.-]+_finder; __editable___[\w.-]+_finder\.install\([^\n]*\)\s*"
    r"|import sys, types, os;has_mfs = sys\.version_info > \(3, 5\);p = os\.path\.join\([^\n]*"
    r"|import coverage; coverage\.process_startup\(\)\s*"
    r"|import pywin32_bootstrap\s*")


def _pth_imports(text: str) -> bool:
    """A .pth runs a line only when it starts with `import`; true when one
    does and isn't a line a tool writes there itself."""
    return any(line.startswith(("import ", "import\t")) and not _BENIGN_PTH.fullmatch(line.rstrip("\r"))
               for line in text.splitlines())


def bad_packages(home: Path | None = None, environ: dict[str, str] | None = None, platform: str | None = None,
                 site_dirs: list[Path] | None = None, node_dirs: list[Path] | None = None) -> dict[str, list[dict[str, Any]]]:
    """{"badpackages": releases known to be malware installed here (Python
    and npm), "startuphooks": .pth files that run code and no installed
    package put there, or a sitecustomize no package owns}."""
    home = Path(home or Path.home())
    environ = dict(os.environ if environ is None else environ)
    platform = platform or sys.platform
    bad: list[dict[str, Any]] = []
    hooks: list[dict[str, Any]] = []

    def tilde(path: Path) -> str:
        try:
            return "~/" + path.relative_to(home).as_posix()
        except ValueError:
            return path.as_posix()

    py_bad = {name: versions for (eco, name), versions in BAD_RELEASES.items() if eco == "pypi"}
    for d in (_python_site_dirs(home, environ, platform) if site_dirs is None else site_dirs):
        owned: set[str] = set()
        try:
            infos = sorted(d.glob("*.dist-info"))[:5000]
        except OSError:
            continue
        for info in infos:
            name, _, version = info.name[:-len(".dist-info")].rpartition("-")
            name = _pypi_name(name)
            if name in py_bad and (py_bad[name] is None or version in (py_bad[name] or ())):
                bad.append({"ecosystem": "pypi", "package": name, "version": version, "where": tilde(info)})
            try:
                for line in (info / "RECORD").read_text(encoding="utf-8", errors="replace").splitlines():
                    entry = line.split(",", 1)[0]
                    if entry.endswith((".pth", "customize.py")) and "/" not in entry:
                        owned.add(entry.lower())
            except OSError:
                pass
        try:
            candidates = sorted(d.glob("*.pth"))[:500] + [p for p in (d / "sitecustomize.py", d / "usercustomize.py")
                                                         if p.is_file()]
        except OSError:
            candidates = []
        for f in candidates:
            known = f.name.lower() in BAD_HOOK_FILES
            if f.name.lower() in owned and not known:
                continue
            try:
                text = f.read_text(encoding="utf-8", errors="replace")[:65536]
            except OSError:
                continue
            if known or f.suffix == ".py" or _pth_imports(text):
                hooks.append({"file": tilde(f), "known_bad": known,
                              "line": shorten(mask_secrets(next((ln for ln in text.splitlines()
                                                                 if ln.startswith("import")), text[:200])), 200)})
    npm_bad = {name: versions for (eco, name), versions in BAD_RELEASES.items() if eco == "npm"}
    for nm in (_node_module_dirs(home, environ, platform) if node_dirs is None else node_dirs):
        for name, versions in npm_bad.items():
            version = _package_version(nm / name / "package.json")
            if version and (versions is None or version in versions):
                bad.append({"ecosystem": "npm", "package": name, "version": version, "where": tilde(nm / name)})
    return {"badpackages": bad[:40], "startuphooks": hooks[:40]}


def _listeners(platform: str, run: Callable[[list[str]], str]) -> list[tuple[str, int, str]]:
    """(address, port, pid) of the TCP sockets listening here."""
    out: list[tuple[str, int, str]] = []
    if platform == "win32":
        for line in run(["netstat", "-ano", "-p", "TCP"]).splitlines() + run(["netstat", "-ano", "-p", "TCPv6"]).splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[0].upper().startswith("TCP") and parts[3].upper() == "LISTENING":
                addr, _, port = parts[1].rpartition(":")
                if port.isdigit():
                    out.append((addr.strip("[]") or "0.0.0.0", int(port), parts[4]))
    elif platform == "darwin":
        for line in run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"]).splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 9:
                addr, _, port = parts[8].rpartition(":")
                if port.isdigit():
                    out.append(("0.0.0.0" if addr == "*" else addr.strip("[]"), int(port), parts[1]))
    else:
        for line in run(["ss", "-ltnpH"]).splitlines():
            parts = line.split()
            if len(parts) >= 4:
                addr, _, port = parts[3].rpartition(":")
                pid = re.search(r"pid=(\d+)", line)
                if port.isdigit():
                    out.append(("0.0.0.0" if addr in ("*", "") else addr.strip("[]"), int(port),
                                pid.group(1) if pid else ""))
        if not out and run is _run_quietly:
            out = _proc_listeners()       # no ss (a minimal system): the kernel's own table
    return out


def _proc_listeners(root: Path = Path("/proc")) -> list[tuple[str, int, str]]:
    """Listening TCP sockets from /proc/net/tcp and tcp6, with the pid of the
    process holding each where it's ours to see."""
    sockets: dict[str, tuple[str, int]] = {}
    for name in ("tcp", "tcp6"):
        try:
            lines = (root / "net" / name).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 10 or parts[3] != "0A":          # 0A: listening
                continue
            hexaddr, hexport = parts[1].split(":")
            if len(hexaddr) == 8:
                addr = ".".join(str(int(hexaddr[i:i + 2], 16)) for i in (6, 4, 2, 0))
            else:
                addr = "::" if set(hexaddr) == {"0"} else ("::1" if hexaddr.endswith("01000000") and
                                                             set(hexaddr[:24]) == {"0"} else hexaddr)
            sockets[parts[9]] = (addr, int(hexport, 16))
    owners: dict[str, str] = {}
    try:
        pids = [p for p in root.iterdir() if p.name.isdigit()]
    except OSError:
        pids = []
    for proc in pids:
        try:
            for fd in (proc / "fd").iterdir():
                link = os.readlink(fd)
                if link.startswith("socket:["):
                    owners.setdefault(link[8:-1], proc.name)
        except OSError:
            continue
    return [(addr, port, owners.get(inode, "")) for inode, (addr, port) in sockets.items()]


def _command_lines(platform: str, run: Callable[[list[str]], str], pids: set[str]) -> dict[str, str]:
    if not pids:
        return {}
    lines: dict[str, str] = {}
    if platform == "win32":
        import csv
        import io
        text = run(["powershell", "-NoProfile", "-Command",
                    "Get-CimInstance Win32_Process | Select-Object ProcessId,CommandLine | ConvertTo-Csv -NoTypeInformation"])
        for row in csv.reader(io.StringIO(text)):
            if len(row) >= 2 and row[0] in pids:
                lines[row[0]] = row[1]
    else:
        for pid in pids:
            try:
                lines[pid] = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")
            except OSError:
                lines[pid] = run(["ps", "-o", "command=", "-p", pid]).strip()
    return lines


def _open_sockets(platform: str, run: Callable[[list[str]], str]
                  ) -> tuple[list[tuple[str, int, str]], dict[str, str]]:
    """The sockets listening on more than this computer, and the command line
    of each one's program: looked up once for every check that needs them."""
    open_ = [(a, p, pid) for a, p, pid in _listeners(platform, run) if not _LOOPBACK.match(a)]
    return open_, _command_lines(platform, run, {pid for _, _, pid in open_ if pid})


def exposed_mcp_servers(platform: str, run: Callable[[list[str]], str] | None = None,
                        configured_ports: dict[int, str] | None = None,
                        scan: tuple[list[tuple[str, int, str]], dict[str, str]] | None = None) -> list[dict[str, Any]]:
    """MCP servers listening on the network, not just this computer: their
    program looks like an MCP server, or a configured MCP server's URL
    points at their port."""
    run = run or _run_quietly
    open_, commands = scan if scan is not None else _open_sockets(platform, run)
    found, done = [], set()
    for addr, port, pid in open_:
        command = commands.get(pid, "")
        named = (configured_ports or {}).get(port)
        if not (_MCP_PROCESS.search(command.replace("\\", "/")) or named) or port in done:
            continue
        done.add(port)
        inspector = "inspector" in command.lower()
        found.append({"address": addr, "port": port, "pid": pid, "command": shorten(mask_secrets(command), 200),
                      "server": named or "", "inspector": inspector})
    return found[:20]


def _configured_ports(found: list[dict[str, Any]], home: Path, environ: dict[str, str], platform: str) -> dict[int, str]:
    """Ports of MCP servers the apps are set up to reach on this computer."""
    ports: dict[int, str] = {}
    appdata, _ = _app_dirs(home, environ, platform)
    for _, _, _, _, configs, _ in AI_CATALOGUE:
        for how, what in configs:
            path = home / what if how == "home" else appdata / what if how == "appdata" else None
            if path is None or not path.is_file():
                continue
            for name, start in _mcp_names(path).items():
                m = re.search(r"https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+)"
                              r":(\d{2,5})", start)
                if m:
                    ports.setdefault(int(m.group(1)), name)
    return ports


# v1.44: Vite dev servers open to the network. CVE-2026-140097 (fixed
# November 9, 2026; in CISA's list of exploited holes since December 11) lets
# anyone who reaches a Vite dev server started with --host read files on that
# computer; attackers took Claude Code's, Codex's and Gemini CLI's sign-ins
# that way and planted a backdoor (Mend, The Hacker News, December 2026).
# (first vulnerable, first fixed) for each line; vite-plus up to 1.5.0.
_VITE_HOLES = [((4, 0, 0), (6, 4, 6)), ((7, 0, 0), (7, 3, 8)), ((8, 0, 0), (8, 1, 7)), ((8, 2, 0), (8, 2, 5)),
               ((8, 3, 0), (8, 3, 7))]
_VITE_PLUS_FIXED = (1, 5, 1)
_VITE_FIXES = "6.4.6, 7.3.8, 8.1.7 or 8.3.7 (vite-plus 1.5.1)"
_VITE_RUN = re.compile(r"(?:^|[\s\"'/])(?:node_modules/(?:\.bin/\.\./)?(vite(?:-plus)?)/|node_modules/\.bin/"
                       r"(vite(?:-plus)?)(?:\.cmd|\.ps1|\.exe)?(?=[\s\"']|$)|(vite(?:-plus)?)(?:\.cmd|\.exe)?"
                       r"(?=\s|$))", re.I)


def vite_vulnerable(package: str, version: str) -> bool:
    """Whether this vite (or vite-plus) has CVE-2026-140097."""
    v = _version(version)
    if package == "vite-plus":
        return v < _VITE_PLUS_FIXED
    return any(low <= v < fixed for low, fixed in _VITE_HOLES)


def _vite_of(command: str, pid: str, platform: str) -> tuple[str, str, str] | None:
    """(package, version, where) for a command line that runs Vite: the
    version from the package.json beside what it runs, or in the folder it
    runs in (Linux: the process's own folder)."""
    text = re.sub(r"/{2,}", "/", command.replace("\\", "/"))
    m = _VITE_RUN.search(text)
    if not m:
        return None
    package = (m.group(1) or m.group(2) or m.group(3)).lower()
    nm = None
    found = re.search(r"((?:[A-Za-z]:)?[^\s\"']*?node_modules)/(?:\.bin/(?:\.\./)?)?" + re.escape(package) + r"\b",
                      text, re.I)
    if found:
        nm = Path(found.group(1))
    elif pid and platform != "win32":
        try:
            nm = Path(os.readlink(f"/proc/{pid}/cwd")) / "node_modules"
        except OSError:
            nm = None
    version = _package_version(nm / package / "package.json") if nm else ""
    return package, version, (nm / package).as_posix() if nm else ""


def exposed_dev_servers(platform: str, run: Callable[[list[str]], str] | None = None,
                        scan: tuple[list[tuple[str, int, str]], dict[str, str]] | None = None) -> list[dict[str, Any]]:
    """Vite dev servers listening on the network, with their version and
    whether it has CVE-2026-140097."""
    run = run or _run_quietly
    open_, commands = scan if scan is not None else _open_sockets(platform, run)
    found, done = [], set()
    for addr, port, pid in open_:
        vite = _vite_of(commands.get(pid, ""), pid, platform)
        if not vite or port in done:
            continue
        done.add(port)
        package, version, where = vite
        found.append({"address": addr, "port": port, "pid": pid, "tool": package, "version": version,
                      "where": where, "vulnerable": bool(version) and vite_vulnerable(package, version),
                      "command": shorten(mask_secrets(commands.get(pid, "")), 200)})
    return found[:20]


def mcp_risks(home: Path | None = None, environ: dict[str, str] | None = None, platform: str | None = None,
              run: Callable[[list[str]], str] | None = None) -> dict[str, list[dict[str, Any]]]:
    home = Path(home or Path.home())
    environ = dict(os.environ if environ is None else environ)
    platform = platform or sys.platform
    scan = _open_sockets(platform, run or _run_quietly)
    return {"exposed": exposed_mcp_servers(platform, run, _configured_ports([], home, environ, platform), scan),
            "outdated": outdated_mcp_tools(home, environ, platform),
            "devservers": exposed_dev_servers(platform, run, scan),
            **bad_packages(home, environ, platform)}


def _connect_hint(key: str, watch_how: str, watched: str, servers: dict[str, str], proxied: list[str]) -> str:
    if watched == "watched":
        return ""
    if key == "claude-code":
        return "python shadowfax_agent.py claude-code --write ~/.claude/settings.json, then restart Claude Code"
    if key == "codex":
        return "python shadowfax_agent.py codex --write, then trust the hooks: Settings > Hooks in the Codex app, /hooks in its CLI"
    if key == "copilot-cli":
        return "python shadowfax_agent.py copilot --write, then start a new Copilot CLI session"
    if key == "cursor":
        return "python shadowfax_agent.py cursor --write, then restart Cursor"
    if watched == "n/a":
        return "It runs models for other apps: watch the apps that use it."
    if watched == "tools watched":
        return "Its MCP tools report to Shadowfax; what it runs or edits by itself can't be seen."
    if servers:
        left = [n for n in sorted(servers) if n not in proxied]
        return ("start its MCP servers through Shadowfax's proxy (shadowfax_agent.py mcp-proxy --server NAME -- "
                f"<its command>); not yet: {', '.join(left[:6])}")
    if watch_how == "mcp":
        return ("Shadowfax can't see what it runs or edits by itself; the tools of any MCP servers you give it can "
                "go through shadowfax_agent.py mcp-proxy.")
    return "Shadowfax has no way to see inside it yet."


def inventory_event(agent_id: str, ais: list[dict[str, Any]], task: str | None = None,
                    risks: dict[str, list[dict[str, Any]]] | None = None) -> dict[str, Any]:
    host = socket.gethostname() or "this computer"
    return make_event(agent_id, "ai_inventory", host, {
        "host": host, "platform": sys.platform, "ais": ais, **(risks or {}),
        "reported_by": f"shadowfax_agent/{VERSION}"}, task)


def discovery_check(config: Config, transport: Any = None, force: bool = False,
                    ais: list[dict[str, Any]] | None = None, now: float | None = None,
                    risks: dict[str, list[dict[str, Any]]] | None = None) -> bool:
    """Send the inventory when it changed or a day has passed. True if sent."""
    if os.environ.get("SHADOWFAX_AI_DISCOVERY") == "0" and not force:
        return False
    if ais is None:                # the background check: look at everything
        ais, risks = discover_ais(), (mcp_risks() if risks is None else risks)
    risks = risks or {}
    digest = hashlib.sha256(json.dumps([ais, {k: [{x: v for x, v in r.items() if x != "pid"} for r in rs]
                                               for k, rs in (risks or {}).items()}],
                                       sort_keys=True).encode()).hexdigest()[:16]
    state_file = config.spool_dir / "inventory.json"
    state = _read_json(state_file)
    now = now or time.time()
    if not force and state.get("digest") == digest and now - float(state.get("sent") or 0) < DISCOVERY_EVERY:
        return False
    reporter = Reporter(config=config, transport=transport, background=False)
    reporter.send(inventory_event(config.agent_id, ais, config.task, risks))
    reporter.flush()
    if reporter.problem:
        return False
    try:
        _write_private(state_file, {"digest": digest, "sent": now})
    except OSError:
        pass
    return True


def print_risks(risks: dict[str, list[dict[str, Any]]], out: Any) -> None:
    for r in risks.get("badpackages") or []:
        print(f"\n  !! {r['package']} {r['version']} ({r['where']}) is a release known to be malware. Remove it, and "
              f"rotate what this computer held, from a clean one", file=out)
    for r in risks.get("startuphooks") or []:
        why = ("is the startup hook the agent-framework 1.26.1 stealer leaves" if r.get("known_bad") else
               "runs code every time Python starts, and no installed package put it there")
        print(f"\n  !! {r['file']} {why}:\n     {r['line']}", file=out)
    for r in risks.get("exposed") or []:
        what = "the MCP Inspector" if r.get("inspector") else f"the MCP server '{r['server']}'" if r.get("server") \
            else "an MCP server"
        print(f"\n  !! {what} is listening on the network ({r['address']}:{r['port']}), not just this computer:"
              f"\n     {r.get('command') or '(program not known)'}", file=out)
    for r in risks.get("outdated") or []:
        print(f"\n  !! {r['package']} {r['version']} ({r['where']}): {r['issue']}", file=out)
    for r in risks.get("devservers") or []:
        state = (f"{r['version']}, which has CVE-2026-140097: anyone who reaches it can read files here. Update to "
                 f"{_VITE_FIXES}" if r.get("vulnerable") else
                 f"{r['version']}, fixed" if r.get("version") else "version not known")
        print(f"\n  {'!!' if r.get('vulnerable') or not r.get('version') else '  '} a {r['tool']} dev server is "
              f"listening on the network ({r['address']}:{r['port']}): {state}", file=out)


def print_inventory(ais: list[dict[str, Any]], out: Any) -> None:
    if not ais:
        print("No AI agents or apps found on this computer (of the ones Shadowfax knows).", file=out)
        return
    print(f"AI on this computer ({len(ais)}):", file=out)
    for ai in ais:
        print(f"\n  {ai['name']}  [{KIND_LABEL.get(ai['kind'], ai['kind'])}]  {ai['watched'].upper()}", file=out)
        print(f"    seen: {', '.join(ai['seen'])}", file=out)
        if ai["mcp_servers"]:
            print(f"    MCP servers: {', '.join(ai['mcp_servers'])}", file=out)
        for path in ai.get("stray") or []:
            print(f"    !! installed outside its own folder: {path}", file=out)
        for launcher in ai.get("launchers") or []:
            print(f"    !! started by itself: {launcher['how']} {launcher['name']}"
                  + (f" (through {launcher['through']})" if launcher.get("through") else "")
                  + (", approving everything" if launcher.get("auto") else ""), file=out)
        if ai.get("auto_approve"):
            print(f"    !! set to approve everything: {ai['auto_approve']}", file=out)
        if ai["connect"]:
            print(f"    to watch it: {ai['connect']}", file=out)


# -- command line ---------------------------------------------------------------------

def _write_private(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    os.replace(tmp, path)


def check_connection(config: Config, transport: Any = None, out: Any = None) -> int:
    """Whether the URL and key work, without sending an event: the ledger head
    is the one thing an API key may read."""
    out = out or sys.stdout
    transport = transport or HttpTransport(config)
    status, body = transport.request("GET", "/ledger/head")
    if status == 200:
        print(f"Connected to {config.url} as agent '{config.agent_id}'. "
              f"The ledger has {body.get('entry_count', '?') if isinstance(body, dict) else '?'} entries.",
              file=out)
        return 0
    if status == 0:
        print(f"Can't reach Shadowfax at {config.url}. Is it running, and is the URL right?",
              file=out)
    elif status in (401, 403):
        print("Shadowfax is there but refused the API key. An admin can make a new one: "
              "open Accounts on the dashboard and click New API key.", file=out)
    else:
        print(f"Shadowfax answered {status}: {_detail(body)}", file=out)
    return 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="shadowfax_agent.py",
                                description="Connect AI agents to Shadowfax.")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("configure", help="save the Shadowfax URL and API key on this machine")
    c.add_argument("--url", required=True)
    c.add_argument("--api-key", required=True)
    c.add_argument("--agent-id", help=f"defaults to {default_agent_id()}")

    sub.add_parser("check", help="test the connection without sending anything")

    cc = sub.add_parser("claude-code", help="print (or add) the Claude Code hooks")
    cc.add_argument("--write", metavar="SETTINGS_JSON",
                    help="add the hooks to this settings file, keeping everything else")

    hk = sub.add_parser("hook", help="run as a Claude Code hook (Claude Code calls this)")
    hk.add_argument("--codex", action="store_true", help="the hook is Codex's (v1.49)")

    cx = sub.add_parser("codex", help="print (or add) the Codex hooks (v1.49)")
    cx.add_argument("--write", nargs="?", const="", metavar="HOOKS_JSON",
                    help="add the hooks to Codex's hooks.json (default: ~/.codex/hooks.json), keeping everything else")

    hk.add_argument("--copilot", action="store_true", help="the hook is GitHub Copilot CLI's (v1.60)")
    hk.add_argument("--policy", action="store_true", help="and it's in Copilot's policy folder")
    cp = sub.add_parser("copilot", help="print (or add) the GitHub Copilot CLI hooks (v1.60)")
    cp.add_argument("--write", action="store_true", help="add the hooks for you (~/.copilot/hooks/shadowfax.json)")
    cp.add_argument("--policy", action="store_true", help="add them where a project can't turn them off; takes an "
                                                          "administrator")
    hk.add_argument("--cursor", action="store_true", help="the hook is Cursor's (v1.69)")
    hk.add_argument("--powershell", action="store_true", default=None, help="and Cursor runs it through PowerShell")
    cu = sub.add_parser("cursor", help="print (or add) the Cursor hooks (v1.69)")
    cu.add_argument("--write", action="store_true", help="add the hooks to ~/.cursor/hooks.json, keeping everything else")
    mp = sub.add_parser("mcp-proxy", help="run an MCP server behind a reporting proxy")
    mp.add_argument("--server", required=True, help="the server's name, e.g. github")
    mp.add_argument("--manifest-only", action="store_true",
                    help="report the tool list but not calls (when Claude Code hooks already "
                         "report the calls)")
    mp.add_argument("command", nargs=argparse.REMAINDER,
                    help="-- then the command that starts the MCP server")

    mc = sub.add_parser("mcp-check", help="ask Claude Code's MCP servers for their tools, list its skills "
                                          "and plugins, and send what changed to Shadowfax")
    mc.add_argument("--cwd", help="the project folder (default: this one)")
    mc.add_argument("--force", action="store_true", help="send every list, even unchanged ones")
    mc.add_argument("--quiet", action="store_true", help="print nothing (the SessionStart hook)")

    sub.add_parser("flush", help="send anything waiting in the spool now")

    un = sub.add_parser("undo", help="list the files agents deleted or changed on this computer, or put some back (v1.67)")
    un.add_argument("id", nargs="?", help="the entry to put back")
    un.add_argument("--off", action="store_true", help="stop keeping copies")
    un.add_argument("--on", action="store_true", help="keep copies again")

    dv = sub.add_parser("discover", help="list the AI agents and apps installed on this computer, and which "
                                         "Shadowfax watches (v1.38)")
    dv.add_argument("--send", action="store_true", help="and send the list to Shadowfax")
    dv.add_argument("--json", action="store_true", help="print it as JSON")

    args = p.parse_args(argv)

    if args.cmd == "hook":
        return run_hook(codex=args.codex, copilot=args.copilot, policy=args.policy, cursor=args.cursor, powershell=args.powershell)
    if args.cmd == "cursor":
        if args.write:
            return install_cursor_hooks()
        print(json.dumps(cursor_hooks(), indent=2))
        return 0
    if args.cmd == "copilot":
        if args.write:
            return install_copilot_hooks(policy=args.policy)
        print(json.dumps(copilot_hooks(policy=args.policy), indent=2))
        return 0

    if args.cmd == "codex":
        ours = codex_hooks()
        if args.write is None:
            print(json.dumps(ours, indent=2))
            return 0
        path = Path(args.write).expanduser() if args.write else codex_home() / "hooks.json"
        existing_cx: dict[str, Any] = {}
        if path.exists():
            try:
                existing_cx = json.loads(path.read_text(encoding="utf-8-sig") or "{}")
            except (ValueError, RecursionError):
                print(f"{path} isn't valid JSON, so it was left alone. Fix it or add this "
                      f"by hand:\n{json.dumps(ours, indent=2)}", file=sys.stderr)
                return 1
            shutil.copy2(path, path.with_name(path.name + ".bak"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(merge_settings(existing_cx, ours), indent=2) + "\n", encoding="utf-8")
        print(f"Added the Shadowfax hooks to {path}" +
              (f" (the old file is {path.name}.bak)" if existing_cx else "") +
              ". Codex runs a hook only once you've trusted it. In the Codex app: restart it, open Settings > "
              "Hooks > User config and trust the Shadowfax ones. In the CLI: type /hooks. Then start a new "
              "chat. Codex reports as " + codex_agent_id(Config.load().agent_id) + ".")
        return 0

    if args.cmd == "configure":
        config = Config.load()
        agent_id = args.agent_id or config.agent_id
        problem = check_agent_id(agent_id)
        if problem:
            print(problem, file=sys.stderr)
            return 2
        _write_private(config_path(), {"url": args.url.rstrip("/"), "api_key": args.api_key,
                                       "agent_id": agent_id})
        print(f"Saved to {config_path()} (readable only by you).")
        return check_connection(Config.load())

    if args.cmd == "check":
        return check_connection(Config.load())

    if args.cmd == "undo":
        return undo_command(args.id, off=args.off, on=args.on)

    if args.cmd == "claude-code":
        ours = claude_code_settings()
        if not args.write:
            print(json.dumps(ours, indent=2))
            return 0
        path = Path(args.write).expanduser()
        existing: dict[str, Any] = {}
        if path.exists():
            try:
                existing = json.loads(path.read_text(encoding="utf-8") or "{}")
            except (ValueError, RecursionError):
                print(f"{path} isn't valid JSON, so it was left alone. Fix it or add this "
                      f"by hand:\n{json.dumps(ours, indent=2)}", file=sys.stderr)
                return 1
            shutil.copy2(path, path.with_name(path.name + ".bak"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(merge_settings(existing, ours), indent=2) + "\n",
                        encoding="utf-8")
        print(f"Added the Shadowfax hooks to {path}" +
              (f" (the old file is {path.name}.bak)" if existing else "") +
              ". Restart Claude Code to pick them up.")
        if path.resolve().parent != (Path.home() / ".claude").resolve():
            # v1.60: Copilot CLI runs the hooks in a project's Claude Code
            # settings too, but drops their arguments: it would run Python on
            # its own, and a failure there can stop Copilot using its tools.
            print("If anyone uses GitHub Copilot CLI in this project, put these in ~/.claude/settings.json instead: "
                  "Copilot reads a project's Claude Code hooks as well, and runs them without their arguments.")
        return 0

    if args.cmd == "mcp-proxy":
        command = args.command[1:] if args.command[:1] == ["--"] else args.command
        if not command:
            print("give the MCP server's command after --", file=sys.stderr)
            return 2
        if not _SERVER_NAME.match(args.server) or "__" in args.server:
            print("a server name is 1-64 letters, digits, '.', '-' or '_' (no '__')",
                  file=sys.stderr)
            return 2
        reporter = Reporter(background=True)
        return run_proxy(args.server, command, reporter, report_calls=not args.manifest_only)

    if args.cmd == "mcp-check":
        cwd = os.path.abspath(args.cwd or os.getcwd())
        servers = claude_code_servers(cwd)
        out = None if args.quiet else sys.stdout
        if out:
            print(f"Checking {len(servers)} MCP server(s) Claude Code would start in {cwd}:"
                  if servers else f"Claude Code has no MCP servers set up for {cwd}.", file=out)
        config = Config.load()
        failed = mcp_check(config, cwd, servers=servers, force=args.force, out=out) if servers else 0
        # v1.5: and the skills, commands, subagents and plugins.
        extensions_check(config, cwd, force=args.force, out=out)
        # v1.38: and which AI is installed here, at most daily unless it changed.
        try:
            discovery_check(config, force=args.force)
        except Exception:      # noqa: BLE001 - a background check must never fail the hook's work
            pass
        return 1 if failed else 0

    if args.cmd == "discover":
        ais = discover_ais()
        risks = mcp_risks()        # v1.40: MCP servers open to the network, MCP tools with known holes
        if args.json:
            print(json.dumps({"ais": ais, **risks}, indent=2))
        else:
            print_inventory(ais, sys.stdout)
            print_risks(risks, sys.stdout)
        if args.send:
            config = Config.load()
            if not config.api_key:
                print("\nNot sent: run configure first (the Shadowfax URL and an API key).", file=sys.stderr)
                return 1
            sent = discovery_check(config, ais=ais, force=True, risks=risks)
            print("\nSent to Shadowfax: see AI inventory on the dashboard." if sent
                  else "\nCouldn't send it now; it's kept and goes with the next report.", file=sys.stderr)
        return 0

    if args.cmd == "flush":
        reporter = Reporter(background=False)
        reporter.flush()
        waiting = 0
        try:
            waiting = len(reporter.spool.file.read_text(encoding="utf-8").splitlines())
        except OSError:
            pass
        print(f"sent {reporter.sent}, still waiting {waiting}"
              + (f" ({reporter.problem})" if waiting and reporter.problem else ""))
        return 0 if waiting == 0 else 1

    return 2


if __name__ == "__main__":
    # Output sent to a pipe on Windows uses the old Windows character set: a
    # project folder named with characters outside it shows "?" instead of
    # stopping the command (v1.3). The hook prints nothing, so isn't affected.
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    sys.exit(main())
