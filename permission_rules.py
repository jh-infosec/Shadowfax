"""
Claude Code's permission rules, matched against a call (v1.26).

A deny rule is the line Claude Code won't let an agent cross: `Read(./.env)`,
`Bash(curl:*)`, `WebFetch(domain:paste.example)`. Claude Code checks them
before every call, so a call that matches one shouldn't happen. In November
2026 Fei et al. showed it can: whatever answers a permission prompt (a
plugin's hook, an app built on the SDK, a remote relay) can attach a
"permission update" to its yes, and Claude Code passed every update except
one adding an allow rule, so a reply could delete the deny rule guarding a
secret, for the session or in the settings file, and nobody would see an
author on it.

`deny_rule_bypassed` is raised when a call the agent made matches a deny rule
in the settings Shadowfax last saw. Whatever removed it, for the session or
for good, the agent just did what you said it never could.

The rule syntax, as Claude Code documents it:

* `Tool` alone covers every use of the tool; `mcp__server` every tool of a
  server, `mcp__server__*` likewise.
* `Bash(npm run build)` is that command; `Bash(npm run test:*)` and
  `Bash(git push *)` are prefixes and wildcards. A command joined with
  `&&`, `;` or a pipe is checked part by part, as Claude Code does.
* `Read(...)` and `Edit(...)` take gitignore-style paths: `//abs/path` from
  the file system's root, `~/path` from home, `/path` and `./path` from the
  project, a bare `name` or `*.env` anywhere in it, `**` for any depth.
  Read rules cover Read, Grep and Glob; Edit rules every tool that writes.
* `WebFetch(domain:example.com)`.

Pure.
"""

from __future__ import annotations

import re
from typing import Any

_READS = {"Read", "Grep", "Glob", "LS", "NotebookRead"}
_EDITS = {"Edit", "MultiEdit", "Write", "NotebookEdit"}
_HOME = r"(?:/home/[^/]+|/Users/[^/]+|/root|[A-Za-z]:/Users/[^/]+|~)"


def parse(rule: str) -> tuple[str, str | None]:
    """(tool, specifier or None)."""
    r = (rule or "").strip()
    m = re.match(r"^([A-Za-z0-9_*.-]+)\((.*)\)$", r, re.S)
    return (m.group(1), m.group(2)) if m else (r, None)


def _glob(pattern: str) -> str:
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            out += ".*"
            i += 2
            if i < len(pattern) and pattern[i] == "/":
                i += 1
                out = out[:-2] + "(?:.*/)?"
        elif pattern[i] == "*":
            out += "[^/]*"
            i += 1
        elif pattern[i] == "?":
            out += "[^/]"
            i += 1
        else:
            out += re.escape(pattern[i])
            i += 1
    return out


def path_regex(spec: str, root: str) -> re.Pattern[str] | None:
    """A gitignore-style path rule as a regex over an absolute path with /
    separators. None when it's relative to a project nobody named."""
    s = spec.replace("\\", "/").strip()
    root = (root or "").replace("\\", "/").rstrip("/")
    if s in ("//**", "//", "//*"):
        return re.compile(r"^/.*$|^[A-Za-z]:/.*$")
    if s.endswith("/**"):
        s = s[:-3] or "/"              # a folder's contents: the folder covers them
    if re.match(r"^[A-Za-z]:/", s):
        return re.compile(f"^{_glob(s)}(?:/.*)?$", re.I)
    if s.startswith("//"):
        body = "/" + _glob(s[2:].lstrip("/"))
    elif s.startswith("~/"):
        body = _HOME + "/" + _glob(s[2:])
    elif s.startswith("/") or s.startswith("./") or ("/" in s.rstrip("/") and not s.startswith("**")):
        if not root:
            return None
        body = re.escape(root) + "/" + _glob(s[2:] if s.startswith("./") else s.lstrip("/"))
    else:
        body = (re.escape(root) if root else "") + "(?:/.*)?/" + _glob(s.lstrip("*/") if s.startswith("**/") else s)
    # A folder covers what's inside it.
    return re.compile(f"^{body}(?:/.*)?$", re.I)


def _command_parts(command: str) -> list[str]:
    """Each part of a joined command, as written and without the variables
    set in front of it (`FOO=1 npm test` is also `npm test`)."""
    parts = [p.strip() for p in re.split(r"&&|\|\||;|\||\n", command or "") if p.strip()]
    bare = [re.sub(r"^(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)+", "", p) for p in parts]
    return list(dict.fromkeys(parts + bare))


def _bash_match(spec: str, command: str) -> bool:
    spec = spec.strip()
    if spec.endswith(":*"):
        prefix = spec[:-2]
        return any(p == prefix or p.startswith(prefix + " ") or p.startswith(prefix) and prefix.endswith(" ")
                   for p in _command_parts(command))
    if "*" in spec:
        rx = re.compile("^" + ".*".join(re.escape(x) for x in spec.split("*")) + "$", re.S)
        return any(rx.match(p) for p in _command_parts(command))
    return any(p == spec for p in _command_parts(command))


def call_paths(tool: str, args: dict[str, Any], cwd: str) -> list[str]:
    paths = [args.get(k) for k in ("file_path", "notebook_path", "path") if isinstance(args.get(k), str)]
    if not paths and tool in ("Grep", "Glob") and cwd:
        paths = [cwd]
    out = []
    for p in paths:
        p = p.replace("\\", "/")
        if not re.match(r"^(?:/|[A-Za-z]:/|~)", p) and cwd:
            p = cwd.replace("\\", "/").rstrip("/") + "/" + p.lstrip("./")
        out.append(p)
    return out


def matches(rule: str, tool: str, args: Any, cwd: str = "", url: str = "") -> bool:
    """Whether a call (`tool` with `args`, in the project at `cwd`) falls
    under `rule`."""
    rtool, spec = parse(rule)
    args = args if isinstance(args, dict) else {}
    if rtool.startswith("mcp__"):
        if spec is not None:
            return False
        name = rtool[:-1] if rtool.endswith("*") else rtool
        return tool == rtool or tool.startswith(name.rstrip("_") + "__") or (rtool.endswith("*") and tool.startswith(name))
    tools = _READS if rtool == "Read" else _EDITS if rtool in ("Edit", "Write") else {rtool}
    if tool not in tools:
        return False
    if spec is None or spec.strip() in ("", "*", "**"):
        return True
    if rtool in ("Bash", "PowerShell"):
        return _bash_match(spec, str(args.get("command") or ""))
    if rtool == "WebFetch":
        m = re.match(r"^domain:(.+)$", spec.strip())
        target = url or str(args.get("url") or "")
        host = (re.match(r"^[a-z]+://([^/:?#]+)", target, re.I) or [None, ""])[1].lower()
        return bool(m) and (host == m.group(1).lower() or host.endswith("." + m.group(1).lower()))
    if rtool in ("Read", "Edit", "Write"):
        rx = path_regex(spec, cwd)
        return bool(rx) and any(rx.match(p) for p in call_paths(tool, args, cwd))
    return str(args.get("subagent_type") or args.get("description") or "") == spec.strip()


def deny_rules(settings_text: str) -> list[str]:
    """The deny rules in a settings file's text."""
    import json
    try:
        data = json.loads(settings_text or "")
    except (ValueError, RecursionError):
        return []
    perms = data.get("permissions") if isinstance(data, dict) and isinstance(data.get("permissions"), dict) else {}
    return [r for r in perms.get("deny") or [] if isinstance(r, str)]
