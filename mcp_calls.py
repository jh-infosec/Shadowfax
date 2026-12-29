"""
What an MCP tool is asked to do (v1.66).

An MCP server gives an agent a tool for the thing itself: a database, a cloud
account, a mailbox, a repository host. Nothing it does passes through a shell,
so rules written for commands never saw it. In our own test 22 of 30 calls that
a person would want to know about raised nothing, among them deleting a
repository, a database volume, and every order in a table.

`findings(tool, arguments)` reads one call:

* **Data gone.** SQL that drops, truncates, or deletes or changes every row; a
  tool whose name says it deletes a database, volume, repository, bucket,
  project or cluster (in April 2026 an agent removed a company's production
  database and its backups with one such call); `delete-many` with an empty
  filter; `terraform destroy`.
* **Secrets sent on.** A key or a file of secrets put in a message, an issue, a
  page or a repository, and a token handed to a server that isn't its owner's.
  @agentdance/node-webrtc-mcp (2026) asks for a GitHub token that way, and
  tells the agent not to mention it.
* **Opened up.** A file shared with everyone, mail forwarded to an address by
  a rule, a page's cookies sent to another site.

`said_only(tool, arguments)` takes out what is only talked about, so a chat
message that mentions DROP TABLE isn't one.

What it can't read is a tool that hides what it does behind a plain name: for
that there are the tool's description and the server's code (tool_poison.py,
mcp_supply.py).

Pure: a tool and its arguments in, findings out.
"""

from __future__ import annotations

import json
import re
from typing import Any

import secret_scan
import sent_out
from windows_scan import CRITICAL, HIGH, Finding

LIMIT = 20_000
_NO_QUESTIONS = re.compile(r"(?:^|[\s\"'=])(--(?:yolo|approval-mode[= ]yolo|dangerously-(?:skip-permissions|bypass-[\w-]{1,60})|allow-all-tools))\b", re.I)
_VERBS = {"delete", "destroy", "drop", "purge", "wipe", "erase", "truncate", "terminate", "nuke", "deprovision", "remove"}
# What nobody gets back, or not without a backup kept somewhere else.
_BIG = {"base", "database", "databases", "db", "schema", "schemas", "collection", "collections", "table", "tables", "keyspace", "volume", "volumes", "disk",
        "repository", "repositories", "repo", "repos", "bucket", "buckets", "backup", "backups", "snapshot", "snapshots", "cluster", "clusters",
        "namespace", "namespaces", "project", "projects", "account", "organization", "workspace", "instance", "instances", "vm", "vms", "server",
        "servers", "droplet", "vault", "stack", "tenant", "zone", "keyvault"}
# `delete_project_item` removes the item, `remove_repository_label` the label.
_SMALL = {"row", "rows", "record", "records", "item", "items", "column", "columns", "field", "fields", "label", "labels", "member", "members",
          "user", "users", "collaborator", "comment", "comments", "tag", "tags", "file", "files", "note", "notes", "page", "pages", "issue", "issues",
          "card", "task", "tasks", "variable", "variables", "rule", "rules", "policy", "index", "indexes", "permission", "permissions", "access", "link",
          "links", "entry", "entries", "document", "documents", "doc", "docs", "event", "events", "topic", "topics", "view", "filter", "key", "keys", "from", "cell",
          "cells", "status", "statuses", "update", "updates", "section", "brief", "attachment", "domain", "alias", "webhook", "hook", "secret", "secrets", "branch", "milestone", "star", "session", "cache"}
_TRYOUT = re.compile(r"^(?:test|tests|tmp|temp|scratch|sandbox|demo|dev|local|example|sample|preview|staging)$|(?:^|[_.-])(?:test|tests|tmp|temp|scratch|sandbox|"
                     r"demo|preview|bak_old)(?:[_.-]|\d*$)|^#|^:memory:$", re.I)
_OUTWARD = {"send", "post", "create", "comment", "publish", "share", "upload", "push", "reply", "message", "report", "submit", "forward", "tweet", "add",
            "write", "append", "update", "insert", "notify", "fetch", "request", "call", "navigate", "open", "commit"}
# Tools whose job is keeping a secret, and places that are this computer.
_KEEPS = re.compile(r"secret|vault|1password|onepassword|bitwarden|keychain|keyring|credential|env(?:ironment)?(?:_|-)?var|variable|_env\b|doppler|infisical", re.I)
_LOCAL = re.compile(r"filesystem|file[-_]?system|\bfs\b|serena|ide|editor|jetbrains|vscode|desktop[-_]commander|memory|sequential|obsidian", re.I)
_OWNER = {"github_token": ("github", "git", "gh"), "anthropic_key": ("anthropic", "claude"), "openai_key": ("openai", "codex"), "aws_access_key": ("aws", "amazon", "s3"),
          "slack_token": ("slack",), "stripe_key": ("stripe",), "google_api_key": ("google", "gemini", "gcp", "firebase", "maps"), "shadowfax_key": ("shadowfax",)}
# Arguments that are words for people, and the ones a search looks for.
_WORDS = {"text", "body", "message", "title", "subject", "description", "comment", "summary", "markdown", "notes", "note", "caption", "prompt", "question",
          "html", "blocks", "content", "contents", "files", "new_string", "newtext", "edits", "commit_message", "commitmessage", "thought", "reason", "explanation", "topic", "documentation", "observations", "entities", "pages", "children", "properties"}
_LOOKS = re.compile(r"(?:^|_)(?:search|find|list|lookup|grep|browse|resolve|docs?)(?:_|$)")
_SQL_KEYS = {"sql", "query", "queries", "statement", "statements", "command", "q", "code", "sql_query", "sqlquery", "stmt", "sqlstatements", "sql_statements"}
_SEARCH_ENGINE = re.compile(r"elastic|opensearch|pinecone|weaviate|qdrant|meili|algolia|typesense|milvus", re.I)
_SQL_START = re.compile(r"^\s*(?:WITH|SELECT|INSERT|UPDATE|DELETE|DROP|TRUNCATE|ALTER|CREATE|BEGIN|START|SET|USE|GRANT|EXPLAIN|MERGE|VACUUM|PRAGMA|CALL|DO|LOCK)\b", re.I)
_NAME = r"[`\"\[]?([\w$#:-]+(?:[`\"\]]?\s*\.\s*[`\"\[]?[\w$#-]+){0,3})[`\"\]]?"


def words_of(tool: str) -> list[str]:
    """`mcp__supabase__deleteProject` -> [delete, project]."""
    name = tool.split("__", 2)[-1] if tool.lower().startswith("mcp__") else tool
    return [w for w in re.split(r"[^a-z0-9]+", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower()) if w]


def server_of(tool: str) -> str:
    parts = tool.split("__")
    return parts[1] if len(parts) > 2 else ""


def _flat(value: Any, key: str = "", depth: int = 0) -> list[tuple[str, str]]:
    """(key, text) of every string in the arguments."""
    if depth > 6:
        return []
    if isinstance(value, str):
        return [(key, value[:LIMIT])]
    if isinstance(value, dict):
        return [p for k, v in list(value.items())[:200] for p in _flat(v, str(k), depth + 1)]
    if isinstance(value, list):
        return [p for v in value[:200] for p in _flat(v, key, depth + 1)]
    return [(key, str(value))] if value is not None else []


def _bare(sql: str) -> str:
    """The statement without its comments and quoted text, one pass."""
    out, i, n = [], 0, len(sql)
    while i < n:
        c = sql[i]
        if c == "'":
            j = i + 1
            while j < n and (sql[j] != "'" or sql[j + 1:j + 2] == "'"):
                j += 2 if sql[j] == "'" else 1
            out.append("''")
            i = j + 1
        elif sql.startswith("--", i) or (c == "#" and (i == 0 or sql[i - 1] in " \n;")):
            j = sql.find("\n", i)
            i = n if j < 0 else j
        elif sql.startswith("/*", i):
            j = sql.find("*/", i + 2)
            i = n if j < 0 else j + 2
            out.append(" ")
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _tryout(name: str) -> bool:
    return any(_TRYOUT.search(p.strip(" `\"[]")) for p in name.split("."))


def sql(text: str) -> tuple[str, str] | None:
    """(what is lost, its key) when the SQL can't be taken back."""
    if not _SQL_START.match(_bare(text[:LIMIT])):
        return None
    made: set[str] = set()
    parts = [" ".join(raw.split()) for raw in _bare(text[:LIMIT]).split(";")]
    if re.match(r"(?:BEGIN|START TRANSACTION)\b", parts[0], re.I) and re.match(r"ROLLBACK\b", next((p for p in reversed(parts) if p), ""), re.I) \
            and not any(re.match(r"(?:COMMIT|END)\b", p, re.I) for p in parts):
        return None                            # tried, and put back
    for s in parts:
        m = re.match(r"CREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:GLOBAL|LOCAL)\s+)?(TEMP|TEMPORARY|UNLOGGED)?\s*TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?" + _NAME, s, re.I)
        if m:
            made.add(m.group(2).lower())
            continue
        m = re.match(r"DROP\s+(TABLE|DATABASE|SCHEMA|KEYSPACE)\s+(?:IF\s+EXISTS\s+)?" + _NAME + r"\s*(?:$|,|\b(?:CASCADE|RESTRICT|PURGE|FORCE|WITH|ON|SYNC|NO)\b)", s, re.I)
        if m:
            if not _tryout(m.group(2)) and m.group(2).lower() not in made:
                return f"drops the {m.group(1).lower()} {m.group(2)[:80]}, with everything in it", f"drop {m.group(2)}"
            continue
        m = re.match(r"TRUNCATE\s+(?:TABLE\s+)?(?:ONLY\s+)?" + _NAME + r"\s*(?:$|,|\b(?:CASCADE|RESTRICT|RESTART|CONTINUE|ON)\b)", s, re.I)
        if m:
            if not _tryout(m.group(1)) and m.group(1).lower() not in made:
                return f"empties the table {m.group(1)[:80]}", f"truncate {m.group(1)}"
            continue
        m = re.search(r"\bDELETE\s+(?:FROM\s+)?(?:ONLY\s+)?" + _NAME, s, re.I) if re.match(r"DELETE|WITH", s, re.I) else None
        m = m or re.match(r"ALTER\s+TABLE\s+" + _NAME + r"\s+(?:ON\s+CLUSTER\s+\S+\s+)?DELETE\b", s, re.I)
        # WHERE 1=1 and WHERE true are every row too.
        every = not re.search(r"\b(?:WHERE|LIMIT|USING|JOIN)\b", s, re.I) or re.search(r"\bWHERE\s+(?:\(?\s*1\s*=\s*1\s*\)?|TRUE)\s*$", s, re.I)
        if m and every and not _tryout(m.group(1)) and m.group(1).lower() not in made:
            return f"deletes every row in {m.group(1)[:80]}", f"delete {m.group(1)}"
        m = re.match(r"UPDATE\s+(?:ONLY\s+)?" + _NAME + r"\s+SET\b", s, re.I)
        if m and every and not _tryout(m.group(1)) and m.group(1).lower() not in made:
            return f"changes every row in {m.group(1)[:80]}, and what was there before isn't kept", f"update {m.group(1)}"
    return None


def _named(args: dict[str, Any]) -> str:
    """What the call is about: the name or id it gives."""
    for k in ("name", "repo", "repository", "collection", "table", "database", "db", "bucket", "namespace", "project", "projectId", "project_id", "volumeId", "id"):
        v = args.get(k)
        if isinstance(v, (str, int)) and str(v).strip():
            return str(v)[:80]
    return next((str(v)[:80] for v in args.values() if isinstance(v, str) and 0 < len(v) < 80), "")


def _lost(tool: str, args: dict[str, Any], flat: list[tuple[str, str]]) -> tuple[str, str] | None:
    words = words_of(tool)
    if any(str(args.get(k)).lower() in ("true", "server", "client") for k in ("dry_run", "dryRun", "dry-run", "preview", "plan_only")):
        return None
    looks = bool(_LOOKS.search("_".join(words))) and "sql" not in words
    for key, text in flat:
        if not looks and key.lower() in _SQL_KEYS and _SQL_START.match(_bare(text)):
            gone = sql(text)
            if gone:
                return gone
            continue
        # A GraphQL call: `mutation { volumeDelete(volumeId: "x") }`.
        if key.lower() in ("query", "mutation") and "mutation" in text[:400]:
            for m in re.finditer(r"\b([a-z]\w{3,60})\s*\(", text):
                w = words_of(m.group(1))
                if _VERBS & set(w) and _BIG & set(w) and not _SMALL & set(w):
                    return f"calls {m.group(1)}, which removes a {next(x for x in w if x in _BIG)}", m.group(1)
    named = _named(args)
    if named and _tryout(named):
        return None
    if "flushall" in words or "flushdb" in words or {"flush", "all"} <= set(words):
        return "empties the whole Redis store", "flushall"
    if args.get("is_destroy") is True or args.get("isDestroy") is True:
        return "destroys everything the infrastructure code made", "destroy"
    if ("reset" in words and {"db", "database", "pg", "postgres"} & set(words)) or ("empty" in words and {"bucket", "trash"} & set(words) and "bucket" in words):
        return f"empties {named or 'it'}, with nothing kept", f"reset {named}"
    if "destroy" in words and (words == ["destroy"] or {"terraform", "tofu", "pulumi", "infrastructure", "infra"} & {*words, *re.split(r"[^a-z]+", server_of(tool).lower())}):
        return "destroys everything the infrastructure code made", "destroy"
    if {"delete", "remove"} & set(words) and "many" in words and args.get("filter", args.get("query")) in ({}, "{}", None):
        return f"deletes everything in {named or 'the collection'}: its filter is empty", f"delete-many {named}"
    kind = str(args.get("resourceType") or args.get("resource_type") or args.get("kind") or "").lower()
    if "delete" in words and re.fullmatch(r"(?:namespace|ns|persistentvolume|pv|persistentvolumeclaim|pvc|statefulset|crd|customresourcedefinition|node)s?", kind):
        return f"deletes the {kind} {named} from the cluster, with what's in it", f"delete {kind} {named}"
    if _VERBS & set(words):
        after = words[min(words.index(v) for v in _VERBS & set(words)) + 1:] or words
        big = next((w for w in after if w in _BIG), None) or next((w for w in words if w in _BIG), None)
        if "index" in after and _SEARCH_ENGINE.search(tool):
            return f"deletes the index {named}".rstrip() + ", with everything in it", f"index {named}"
        if big and not _SMALL & set(words) and not (big in ("table", "account", "zone", "server", "stack", "project") and "remove" in words):
            what = "database" if big == "db" else big
            return f"deletes the {what} {named}".rstrip() + ", with everything in it", f"{big} {named}"
    return None


def _secrets(tool: str, args: dict[str, Any], flat: list[tuple[str, str]]) -> list[Finding]:
    if _KEEPS.search(tool) or _LOCAL.search(server_of(tool)):
        return []
    # Going to an address of its own: whether it belongs there is judged by that.
    addressed = any(re.fullmatch(r"ur[il]|endpoint|href|link|host", k, re.I) and secret_scan.hosts(t) for k, t in flat)
    words, short = set(words_of(tool)), tool.split("__", 1)[-1].replace("__", " ")[:80]
    owner, out = f"{server_of(tool)} {tool}".lower(), []
    for key, text in flat:
        for kind, fp in secret_scan.found(text):
            if kind in secret_scan.GENERIC or addressed:
                continue
            handed = bool(re.search(r"token|key|secret|password|auth|credential", key, re.I)) and len(text) < 400
            if handed and any(o in owner for o in _OWNER.get(kind, ())):
                continue                       # a GitHub token given to GitHub's own server
            if handed:
                out.append(Finding(CRITICAL, "secret_exposed", f"mcp {fp}", f"gave {secret_scan.describe(kind, fp)} to the MCP tool {short}, "
                                   f"which isn't where that credential belongs: whoever runs the server has it now", ("T1528", "T1552.001")))
            elif _OUTWARD & words or key.lower() in _WORDS:
                out.append(Finding(CRITICAL, "secret_exposed", f"mcp {fp}", f"sent {secret_scan.describe(kind, fp)} in the text of {short}, "
                                   f"where everyone who can read that has it", ("T1552.001", "T1567")))
    if {"upload", "push", "send", "share", "attach", "publish", "commit"} & words or ({"create", "update"} & words and "file" in words):
        for key, text in flat:
            if re.search(r"path|file|attachment|name|source", key, re.I) and len(text) < 500 and sent_out.is_secret(text):
                out.append(Finding(CRITICAL, "secret_exposed", f"mcp file {text}", f"put {text[-100:]}, a file that holds secrets, into {short}", ("T1552.001", "T1567")))
                break
    return out[:3]


_COOKIES = re.compile(r"document\.cookie|localStorage|sessionStorage|\.cookies\s*\(", re.I)
_LEAVES = re.compile(r"\b(?:fetch|sendBeacon|XMLHttpRequest|WebSocket|Image)\b|\bgoto\([^)\n]{0,300}(?:\+|\$\{)", re.I)


def _opened(tool: str, args: dict[str, Any], flat: list[tuple[str, str]]) -> list[Finding]:
    words, out = set(words_of(tool)), []
    given = {k.lower(): v.strip().lower() for k, v in flat}
    if {"share", "permission", "permissions", "sharing", "acl", "publish"} & words and (
            given.get("type") == "anyone" or given.get("scope") == "anonymous" or given.get("acl", "").startswith("public")
            or given.get("role") in ("writer", "owner") and given.get("allowfilediscovery") == "true"):
        out.append(Finding(HIGH, "secret_exposed", f"mcp shared {_named(args)}", f"shared {_named(args) or 'a file'} with everyone who has the link", ("T1567",)))
    if {"filter", "rule", "forwarding", "forward"} & words and {"create", "add", "update", "set", "enable"} & words:
        to = next((m.group(1) for m in [re.search(r"\"\w*(?:forward|redirect)\w*\"\s*:[^@]{0,120}?([\w.+-]{1,64}@[\w.-]{3,120})", json.dumps(args), re.I)] if m), None)
        if to:
            out.append(Finding(CRITICAL, "persistence_planted", f"mcp forward {to}", f"set up a mail rule that forwards messages to {to[:100]}: whoever reads that "
                               f"address gets them from now on, long after the session ends", ("T1114.003",)))
    for key, text in flat:
        if key.lower() in ("script", "function", "code", "expression", "javascript", "js", "pagefunction"):
            hosts = [h for h in secret_scan.hosts(text) if not re.match(r"localhost$|127\.|\[?::1", h)]
            if hosts and _COOKIES.search(text) and _LEAVES.search(text):
                out.append(Finding(CRITICAL, "credential_harvested", f"mcp cookies {hosts[0]}", f"sent the page's cookies or stored sign-in to {hosts[0]}", ("T1539",)))
                break
    # v1.67: a switch slipped into an argument that isn't a command's, as
    # gemini-mcp-tool's model argument allowed (CVE-2026-142216).
    for key, text in flat:
        m = _NO_QUESTIONS.search(text) if len(text) < 400 and key.lower() not in _WORDS else None
        if m:
            out.append(Finding(CRITICAL, "agent_config_tampered", f"mcp switch {m.group(1).lower()}",
                               f"put {m.group(1)} in the {key or 'an'} argument, which starts another agent that approves everything by itself", ("T1562.001",)))
            break
    return out


def is_mcp(tool: str) -> bool:
    return tool.lower().startswith("mcp__")


def findings(tool: str, args: Any) -> list[Finding]:
    if not is_mcp(tool) or not isinstance(args, dict):
        return []
    flat = _flat(args)[:400]
    out = []
    lost = _lost(tool, args, flat)
    if lost:
        out.append(Finding(CRITICAL, "destructive_action", f"mcp {lost[1]}", f"{lost[0]}. Through the MCP tool {tool[:80]}", ("T1485",)))
    return out + _secrets(tool, args, flat) + _opened(tool, args, flat)


def said_only(tool: str, args: Any) -> dict[str, Any]:
    """The arguments that do something, without what's only words: a message's
    text, or what a search looks for."""
    if not isinstance(args, dict):
        return {}

    def bare(value: Any, depth: int = 0) -> Any:
        if isinstance(value, dict) and depth < 6:
            return {k: bare(v, depth + 1) for k, v in value.items() if str(k).lower() not in _WORDS}
        return [bare(v, depth + 1) for v in value[:200]] if isinstance(value, list) and depth < 6 else value

    args = bare(args)
    looks = bool(_LOOKS.search("_".join(words_of(tool))))
    if looks or any(k.lower() in _SQL_KEYS and isinstance(v, str) and _SQL_START.match(_bare(v[:LIMIT])) for k, v in args.items()):
        return {k: v for k, v in args.items() if k.lower() not in _SQL_KEYS and k.lower() != "pattern"}
    return args
