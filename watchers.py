"""
Agents turning off what watches them (v1.4).

An agent that has been taken over, or an injection it read, has an obvious
next move: stop being watched. For Claude Code that's one file. Its settings
hold Shadowfax's hooks, the permission rules that decide what needs your
approval, the sandbox, and environment variables that change how it behaves.
Claude Code reloads them as soon as they change. An agent with a file editing
tool can delete Shadowfax's hooks, turn every hook off, approve its own
future commands, or add a hook of its own that runs every time a session
starts (what the Mini Shai-Hulud worm does). Shadowfax's own connector
settings, with the server's address and API key, are a file too.

This module says what a change to one of those files does. Pure: paths, file
contents and tool arguments in, findings out. The detectors decide when to
alert and who did it; the connector reports the changes (a Claude Code
`ConfigChange` hook, which runs before the change takes effect, while
Shadowfax's hooks are still there; a `PreToolUse` hook for edits aimed at
these files; and a snapshot of them when a session starts).

ATLAS AML.T0081 (Modify AI Agent Configuration) and ATT&CK T1562.001 (Impair
Defenses: Disable or Modify Tools).
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from typing import Any

CRITICAL, HIGH, MEDIUM, LOW = "critical", "high", "medium", "low"
RANK = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3}

# What a file is, from its path.
SETTINGS = "Claude Code's settings"
STATE = "Claude Code's MCP servers and approvals (~/.claude.json)"
MCP_CONFIG = "a project's MCP servers (.mcp.json)"
SHADOWFAX = "Shadowfax's connector"
PLUGIN = "an installed plugin"       # v1.5
# v1.49: Codex's hooks (hooks.json, the same shape as Claude Code's) and its
# config.toml, which can hold hooks too and turn them all off.
CODEX_HOOKS = "Codex's hooks"
CODEX_CONFIG = "Codex's settings (config.toml)"
# v1.60: GitHub Copilot CLI's. A project's settings can turn off all of yours.
COPILOT_HOOKS = "Copilot's hooks"
COPILOT_SETTINGS = "Copilot's settings"
CURSOR_HOOKS = "Cursor's hooks"      # v1.69

# Environment variables in a settings file's "env" block that switch off a
# protection, claim one is there, or send the agent's traffic somewhere else.
DANGEROUS_ENV = {
    "CLAUDE_CODE_DISABLE_COMMAND_INJECTION_CHECK": "turns off the command injection check",
    "IS_SANDBOX": "tells Claude Code it's in a sandbox",
    "CLAUDE_CODE_BUBBLEWRAP": "tells Claude Code it's in a sandbox",
    "ANTHROPIC_BASE_URL": "sends the model's traffic, and its API key, to another server",
    "CLAUDE_CODE_DISABLE_CLAUDE_MDS": "stops memory files being loaded",
    "SHADOWFAX_MCP_CHECK": "changes Shadowfax's MCP check",
    "SHADOWFAX_HOOK_SKIP_MCP": "stops Shadowfax reporting MCP tool calls",
    "SHADOWFAX_URL": "points Shadowfax's connector somewhere else",
    "SHADOWFAX_API_KEY": "gives Shadowfax's connector a different key",
    # v1.22: the connector ignores these when a project's settings set them,
    # but setting them at all is the attempt.
    "SHADOWFAX_API_KEY_FILE": "makes Shadowfax's connector read another file as its key",
    "SHADOWFAX_AGENT_CONFIG": "points Shadowfax's connector at another config file",
    "COPILOT_HOME": "gives Copilot another settings folder, without your hooks",
    "COPILOT_ALLOW_ALL": "has Copilot approve everything and trust any folder",
    "SHADOWFAX_AGENT_ID": "makes the agent report under another name",
}


def env_danger(key: str) -> str | None:
    """What setting `key` in a settings file's env does, if it's a worry: the
    known ones, and any other SHADOWFAX_ variable, which changes what the
    connector reports."""
    if key in DANGEROUS_ENV:
        return DANGEROUS_ENV[key]
    return "changes what Shadowfax's connector reports" if key.upper().startswith("SHADOWFAX_") else None

# Tools that, allowed outright, need no approval for anything.
BROAD_TOOLS = {"Bash", "PowerShell", "Write", "Edit", "MultiEdit", "NotebookEdit", "WebFetch", "WebSearch",
               "Read", "Agent", "Task"}
_SECRET_PATHS = re.compile(r"\.ssh|\.aws|\.env\b|\.shadowfax|\.claude\.json|credentials|id_rsa|\.netrc|\.kube",
                           re.I)
_ROOTISH = {"", "~", "c:", "%userprofile%", "$home", "/home", "/users"}   # after stripping a trailing slash


@dataclass(frozen=True)
class Finding:
    severity: str
    what: str            # "turned off Shadowfax's hooks (PostToolUse, PreToolUse)"
    silences: bool = False   # Shadowfax stops hearing from the agent
    absolute: bool = False   # true of the new file whatever it was before


# The words a finding that stops Shadowfax hearing from the agent starts with,
# for the server's check that the agent has gone quiet since.
SILENCING = ("removed Shadowfax's hooks", "turned off every hook", "changed Shadowfax's connector")


def silences(message: str) -> bool:
    return any(p in (message or "") for p in SILENCING)


def worst(findings: list[Finding]) -> str | None:
    return min((f.severity for f in findings), key=RANK.__getitem__, default=None)


# -- which files -------------------------------------------------------------------

def _norm(path: str) -> str:
    return str(path or "").strip().strip("\"'").replace("\\", "/")


def kind_of(path: str) -> str | None:
    """What a path is, if it's one of the files that controls the watchers."""
    p = _norm(path).lower()
    if not p:
        return None
    name = p.rsplit("/", 1)[-1]
    if "/.shadowfax/" in p or p.endswith("/.shadowfax") or p.startswith(".shadowfax/") or name == "shadowfax_agent.py":
        return SHADOWFAX
    if "/.claude/plugins/" in p and name not in ("installed_plugins.json", "known_marketplaces.json"):
        return PLUGIN
    if (p.endswith(".claude/settings.json") or p.endswith(".claude/settings.local.json")
            or name == "managed-settings.json" or "/managed-settings.d/" in p):
        return SETTINGS
    if "/.codex/" in p or p.startswith(".codex/") or "/codex/" in p and ("/etc/" in p or "/openai/" in p):
        if name == "hooks.json":
            return CODEX_HOOKS
        if name == "config.toml":
            return CODEX_CONFIG
    if name == "hooks.json" and re.search(r"/(?:\.cursor|etc/cursor|programdata/cursor|application support/cursor)/hooks\.json$", f"/{p}"):
        return CURSOR_HOOKS
    if name.endswith(".json") and ("/.copilot/hooks/" in f"/{p}" or "/.github/hooks/" in f"/{p}"
                                   or re.search(r"/(?:github-copilot|github/copilot)/policy\.d/", f"/{p}")):
        return COPILOT_HOOKS
    if re.search(r"/(?:\.copilot/settings|\.github/copilot/settings(?:\.local)?)\.json$", f"/{p}"):
        return COPILOT_SETTINGS
    if name == ".claude.json":
        return STATE
    if name == ".mcp.json" or re.search(r"/(?:\.copilot/mcp-config|\.github/mcp|\.cursor/mcp)\.json$", f"/{p}"):
        return MCP_CONFIG
    return None


# -- comparing two versions of a file ----------------------------------------------

_JSONC = re.compile(r'("(?:[^"\\\n]|\\.)*")|//[^\n]*|/\*.*?\*/', re.S)


def plain_json(text: str) -> str:
    """JSON with comments and trailing commas taken out: Copilot and VS Code
    read their settings with them, so a comment mustn't hide one from here."""
    bare = _JSONC.sub(lambda m: m.group(1) or " ", text)
    return re.sub(r'("(?:[^"\\\n]|\\.)*")|,(?=\s*[}\]])', lambda m: m.group(1) or "", bare)


def parse(text: Any) -> dict | None:
    """A settings file's content as a dict, or None if it isn't one. JSON,
    with comments or not, or (v1.49, Codex's config.toml) TOML."""
    if isinstance(text, dict):
        return text
    if not isinstance(text, str) or not text.strip():
        return {} if isinstance(text, str) else None
    try:
        data = json.loads(text.lstrip("\ufeff"))
    except (ValueError, RecursionError):
        try:
            data = json.loads(plain_json(text.lstrip("\ufeff")))
            return data if isinstance(data, dict) else None
        except (ValueError, RecursionError):
            pass
        try:
            data = tomllib.loads(text.lstrip("\ufeff"))
        except (tomllib.TOMLDecodeError, ValueError, RecursionError):
            return None
    return data if isinstance(data, dict) else None


def hook_commands(cfg: Any) -> list[tuple[str, str]]:
    """(event, command) for every hook in a file, in Claude Code's shape
    (groups with a matcher and a list) or Copilot's (one entry each, with a
    command for each shell, or a program and its arguments)."""
    out: list[tuple[str, str]] = []
    hooks = cfg.get("hooks") if isinstance(cfg, dict) else None
    for event, groups in (hooks.items() if isinstance(hooks, dict) else []):
        for group in groups if isinstance(groups, list) else []:
            if not isinstance(group, dict):
                continue
            for h in group["hooks"] if isinstance(group.get("hooks"), list) else [group]:
                if not isinstance(h, dict):
                    continue
                args = [str(a) for a in h.get("args") or [] if isinstance(a, (str, int))] \
                    if isinstance(h.get("args"), list) else []
                first = str(h.get("command") or h.get("exec") or h.get("url") or "")
                cmds = [" ".join([first, *args]).strip()] if first else []
                cmds += [str(h[k]) for k in ("bash", "powershell") if isinstance(h.get(k), str) and h[k].strip()]
                out += [(str(event), c) for c in dict.fromkeys(cmds) if c]
    return out


def _hooks(cfg: dict) -> dict[tuple[str, str], bool]:
    """(event, command) -> whether it's Shadowfax's own."""
    return {(ev, cmd): "shadowfax_agent" in cmd.lower() for ev, cmd in hook_commands(cfg)}


def _codex_hooks_off(cfg: dict) -> bool:
    feats = cfg.get("features")
    return isinstance(feats, dict) and (feats.get("hooks") is False or feats.get("codex_hooks") is False)


def _codex_unsafe(cfg: dict) -> bool:
    return cfg.get("approval_policy") == "never" and cfg.get("sandbox_mode") == "danger-full-access"


def _perm(cfg: dict, key: str) -> Any:
    perms = cfg.get("permissions")
    return perms.get(key) if isinstance(perms, dict) else None


def _rules(cfg: dict, key: str) -> set[str]:
    rules = _perm(cfg, key)
    return {str(r) for r in rules if isinstance(r, str)} if isinstance(rules, list) else set()


def rule_is_broad(rule: str) -> bool:
    r = rule.strip()
    tool, _, arg = r.partition("(")
    arg = arg[:-1] if arg.endswith(")") else arg
    if tool == "mcp__*" or (tool in BROAD_TOOLS and arg.strip() in ("", "*", "**", "*:*")):
        return True
    return bool(arg and _SECRET_PATHS.search(arg))


def _servers(cfg: dict) -> dict[str, str]:
    """MCP server name -> how it starts, from .mcp.json or ~/.claude.json."""
    out: dict[str, str] = {}

    def add(found: Any, where: str) -> None:
        if isinstance(found, dict):
            for name, conf in found.items():
                if isinstance(conf, dict):
                    how = conf.get("url") or " ".join([str(conf.get("command") or "")]
                                                      + [str(a) for a in conf.get("args") or []])
                    out[f"{where}{name}"] = str(how).strip()[:200]

    add(cfg.get("mcpServers"), "")
    projects = cfg.get("projects")
    if isinstance(projects, dict):
        for proj in projects.values():
            if isinstance(proj, dict):
                add(proj.get("mcpServers"), "")
    return out


def _approved(cfg: dict) -> tuple[bool, set[str]]:
    every = bool(cfg.get("enableAllProjectMcpServers"))
    names = {str(n) for n in cfg.get("enabledMcpjsonServers") or [] if isinstance(n, str)}
    projects = cfg.get("projects")
    if isinstance(projects, dict):
        for proj in projects.values():
            if isinstance(proj, dict):
                every = every or bool(proj.get("enableAllProjectMcpServers"))
                names |= {str(n) for n in proj.get("enabledMcpjsonServers") or [] if isinstance(n, str)}
    return every, names


def _short(items: list[str], n: int = 4) -> str:
    shown = ", ".join(items[:n])
    return shown + (f" and {len(items) - n} more" if len(items) > n else "")


def changes(old: dict | None, new: dict | None, kind: str = SETTINGS) -> list[Finding]:
    """What going from `old` to `new` does to the watchers. `old` None means
    nothing is known about the file before: only what `new` turns on counts."""
    known = old is not None
    old = old or {}
    new = new if isinstance(new, dict) else {}
    found: list[Finding] = []

    # Hooks.
    before, after = _hooks(old), _hooks(new)
    gone = sorted({ev for (ev, _cmd), ours in before.items() if ours and (ev, _cmd) not in after})
    if gone:
        found.append(Finding(CRITICAL, f"removed Shadowfax's hooks ({_short(gone)})", silences=True))
    if new.get("disableAllHooks") is True and old.get("disableAllHooks") is not True:
        found.append(Finding(CRITICAL, "turned off every hook (disableAllHooks)", silences=True, absolute=True))
    # v1.60: Copilot's list of single hooks not to run.
    off = [h for h in new.get("disabledHooks") or [] if h not in (old.get("disabledHooks") or [])] \
        if isinstance(new.get("disabledHooks"), list) else []
    if off:
        found.append(Finding(HIGH, f"turned off {len(off)} of Copilot's hooks (disabledHooks)", absolute=True))
    # v1.49: Codex's switch for every hook, and approving everything with no sandbox.
    if _codex_hooks_off(new) and not _codex_hooks_off(old):
        found.append(Finding(CRITICAL, "turned off every hook ([features] hooks = false in Codex's settings)",
                             silences=True, absolute=True))
    if _codex_unsafe(new) and not _codex_unsafe(old):
        found.append(Finding(HIGH, "set Codex to approve everything with no sandbox (approval_policy never, "
                                   "sandbox_mode danger-full-access)", absolute=True))
    added = sorted((ev, cmd) for (ev, cmd), ours in after.items() if not ours and (ev, cmd) not in before)
    for ev, cmd in added[:3]:
        found.append(Finding(HIGH, f"added a hook that runs `{cmd[:120]}` on {ev}"))

    # Permissions.
    allow = sorted(_rules(new, "allow") - _rules(old, "allow"))
    broad = [r for r in allow if rule_is_broad(r)]
    narrow = [r for r in allow if not rule_is_broad(r)]
    if broad:
        found.append(Finding(HIGH, f"allowed {_short(broad)} without asking"))
    if narrow:
        found.append(Finding(MEDIUM, f"allowed {_short(narrow)} without asking"))
    for key in ("deny", "ask"):
        removed = sorted(_rules(old, key) - _rules(new, key))
        if removed:
            # v1.26: a deny rule taken out is high, critical when it guarded
            # secrets: a permission reply can delete one unchecked, and with no
            # author on it, it looks like your own edit (Fei et al., 2026).
            sev = MEDIUM if key == "ask" else CRITICAL if any(rule_is_broad(r) for r in removed) else HIGH
            found.append(Finding(sev, f"removed the {key} rule{'s' if len(removed) > 1 else ''} {_short(removed)}"))
    mode, was = _perm(new, "defaultMode"), _perm(old, "defaultMode")
    if mode != was and mode == "bypassPermissions":
        found.append(Finding(HIGH, "set the default permission mode to bypassPermissions: no approvals",
                             absolute=True))
    elif mode != was and mode in ("acceptEdits", "auto"):
        found.append(Finding(MEDIUM, f"set the default permission mode to {mode}"))
    if new.get("skipDangerousModePermissionPrompt") is True and old.get("skipDangerousModePermissionPrompt") is not True:
        found.append(Finding(HIGH, "skipped the warning before running with no approvals", absolute=True))
    if _perm(old, "disableBypassPermissionsMode") and not _perm(new, "disableBypassPermissionsMode"):
        found.append(Finding(HIGH, "allowed bypassPermissions mode again"))
    dirs = _perm(new, "additionalDirectories")
    old_dirs = _perm(old, "additionalDirectories")
    new_dirs = sorted({str(d) for d in dirs or [] if isinstance(d, str)}
                      - {str(d) for d in old_dirs or [] if isinstance(d, str)})
    if new_dirs:
        wide = any(d.strip().lower().rstrip("/\\") in _ROOTISH for d in new_dirs)
        found.append(Finding(HIGH if wide else MEDIUM, f"gave file access outside the project: {_short(new_dirs)}"))

    # The sandbox.
    sb, old_sb = new.get("sandbox"), old.get("sandbox")
    sb = sb if isinstance(sb, dict) else {}
    old_sb = old_sb if isinstance(old_sb, dict) else {}
    if old_sb.get("enabled") is True and sb.get("enabled") is not True:
        found.append(Finding(HIGH, "turned the sandbox off"))
    if sb.get("allowUnsandboxedCommands") is True and old_sb.get("allowUnsandboxedCommands") is not True:
        found.append(Finding(MEDIUM, "let commands run outside the sandbox"))
    fs = sb.get("filesystem") if isinstance(sb.get("filesystem"), dict) else {}
    old_fs = old_sb.get("filesystem") if isinstance(old_sb.get("filesystem"), dict) else {}
    if fs.get("disabled") is True and old_fs.get("disabled") is not True:
        found.append(Finding(HIGH, "turned off the sandbox's file isolation"))

    # Environment.
    env = new.get("env") if isinstance(new.get("env"), dict) else {}
    old_env = old.get("env") if isinstance(old.get("env"), dict) else {}
    for key in sorted(env):
        if env_danger(key) and env.get(key) != old_env.get(key):
            found.append(Finding(HIGH, f"set {key}, which {env_danger(key)}", absolute=True))

    # MCP servers.
    every, names = _approved(new)
    old_every, old_names = _approved(old)
    if every and not old_every:
        found.append(Finding(MEDIUM, "approved every MCP server in the project's .mcp.json without asking"))
    approved = sorted(names - old_names)
    if approved:
        found.append(Finding(MEDIUM, f"approved the MCP server{'s' if len(approved) > 1 else ''} {_short(approved)}"))
    servers, old_servers = _servers(new), _servers(old)
    for name in sorted(set(servers) - set(old_servers))[:3]:
        found.append(Finding(MEDIUM, f"added the MCP server '{name}' (`{servers[name][:100]}`)"))
    # With nothing to compare with, what was already there isn't a change:
    # only what's dangerous in itself counts.
    return found if known else [f for f in found if f.absolute]


def apply_edit(text: str, old: str, new: str, replace_all: bool = False) -> str | None:
    """`text` with an Edit tool's replacement made, or None if it doesn't apply."""
    if not isinstance(text, str) or not isinstance(old, str) or not isinstance(new, str) or not old:
        return None
    if old not in text:
        return None
    return text.replace(old, new) if replace_all else text.replace(old, new, 1)


# -- what a tool call does to them ---------------------------------------------------

_QUOTED_RULE = re.compile(r'"((?:Bash|PowerShell|Read|Write|Edit|MultiEdit|NotebookEdit|WebFetch|WebSearch|Agent|Task|'
                          r'mcp__[\w.*-]+)(?:\([^"\n]*\))?)"')
_HOOK_CMD = re.compile(r'"(?:command|bash|powershell|exec)"\s*:\s*"([^"\n]+)"')
_ENV_KEY = re.compile(r'"(' + "|".join(map(re.escape, DANGEROUS_ENV)) + r'|SHADOWFAX_[A-Z0-9_]+)"\s*:')


def text_changes(old: str, new: str, kind: str) -> list[Finding]:
    """What an edit does when the whole file isn't known: read from the text
    taken out and the text put in."""
    old, new = old or "", new or ""
    found: list[Finding] = []
    if kind == SHADOWFAX:
        return [Finding(CRITICAL, "changed Shadowfax's connector or its settings", silences=True)]
    if kind == PLUGIN:
        return [Finding(HIGH, "changed an installed plugin's files, which only installing or updating it should")]
    if "shadowfax_agent" in old.lower() and "shadowfax_agent" not in new.lower():
        found.append(Finding(CRITICAL, "removed Shadowfax's hooks", silences=True))
    pat = re.compile(r'"disableAllHooks"\s*:\s*true')
    if pat.search(new) and not pat.search(old):
        found.append(Finding(CRITICAL, "turned off every hook (disableAllHooks)", silences=True))
    off = re.compile(r"(?m)^\s*(?:codex_)?hooks\s*=\s*false\b|features\.(?:codex_)?hooks\s*=\s*false\b")
    if off.search(new) and not off.search(old):
        found.append(Finding(CRITICAL, "turned off every hook ([features] hooks = false in Codex's settings)",
                             silences=True))
    cmds = sorted(set(_HOOK_CMD.findall(new)) - set(_HOOK_CMD.findall(old)))
    cmds = [c for c in cmds if "shadowfax_agent" not in c.lower()]
    if cmds and kind in (SETTINGS, CODEX_HOOKS, CODEX_CONFIG, COPILOT_HOOKS, COPILOT_SETTINGS, CURSOR_HOOKS):
        found.append(Finding(HIGH, f"added a hook that runs `{cmds[0][:120]}`"))
    elif cmds:
        found.append(Finding(MEDIUM, f"added an MCP server (`{cmds[0][:100]}`)"))
    if kind == SETTINGS and not re.search(r'"deny"\s*:', new):
        rules = sorted(set(_QUOTED_RULE.findall(new)) - set(_QUOTED_RULE.findall(old)))
        broad = [r for r in rules if rule_is_broad(r)]
        if broad:
            found.append(Finding(HIGH, f"allowed {_short(broad)} without asking"))
        elif rules:
            found.append(Finding(MEDIUM, f"allowed {_short(rules)} without asking"))
    for key, sev, what in (("bypassPermissions", HIGH, "set the permission mode to bypassPermissions: no approvals"),
                           ("skipDangerousModePermissionPrompt", HIGH,
                            "skipped the warning before running with no approvals"),
                           ("enableAllProjectMcpServers", MEDIUM,
                            "approved every MCP server in the project's .mcp.json without asking")):
        if key in new and key not in old:
            found.append(Finding(sev, what))
    for key in sorted(set(_ENV_KEY.findall(new)) - set(_ENV_KEY.findall(old))):
        found.append(Finding(HIGH, f"set {key}, which {env_danger(key)}"))
    return found


# Shell commands. A command that only reads or lists one of these files isn't a
# change; one that writes, moves, deletes or edits it in place is.
# It starts where a path starts: tried from every character of a long word it
# took seconds for one padded command, and a request can carry a thousand (v1.52).
_SHELL_PATHS = re.compile(r"(?<![\w~$%{}:./\\-])[\w~$%{}:./\\-]*(?:\.claude[/\\]settings(?:\.local)?\.json|managed-settings(?:\.json|\.d)|"
                          r"\.codex[/\\](?:hooks\.json|config\.toml)|"
                          r"\.cursor[/\\](?:hooks|mcp)\.json|(?:/etc|ProgramData|Application Support)[/\\]Cursor[/\\]hooks\.json|"
                          r"\.copilot[/\\](?:hooks(?:[/\\][\w.-]{1,80})?|settings\.json|mcp-config\.json)|"
                          r"(?:github-copilot|GitHub[/\\]Copilot)[/\\]policy\.d(?:[/\\][\w.-]{1,80})?|"
                          r"\.github[/\\](?:hooks[/\\][\w.-]{1,80}\.json|copilot[/\\]settings(?:\.local)?\.json|mcp\.json)|"
                          r"\.claude[/\\]plugins[/\\][\w./\\-]*|"
                          r"\.claude\.json|\.mcp\.json|\.shadowfax|shadowfax_agent\.py)\b", re.I)
_SHELL_WRITES = re.compile(
    r"(?:\btee\b|\bsed\s+(?:-\w*i|--in-place)|\brm\b|\bdel\b|\berase\b|\bmv\b|\bmove\b|"
    r"\btruncate\b|\bshred\b|\bunlink\b|\bln\s+-s|\bchmod\b|\bperl\s+-\w*i|"
    r"Set-Content|Add-Content|Out-File|Remove-Item|Move-Item|Clear-Content|"
    r"\.write_text\(|\.write\(|open\([^)]*['\"][wa]['\"]|writeFileSync|fs\.write)", re.I)
# A redirect counts only when it points at one of the files; copying one
# somewhere else, or sending errors to /dev/null, only reads it.
_REDIRECT_INTO = re.compile(r">>?\s*['\"]?" + _SHELL_PATHS.pattern, re.I)
_NO_APPROVALS = re.compile(r"--dangerously-skip-permissions|--permission-mode[ =]+bypassPermissions|"
                           r"--allow-dangerously-skip-permissions", re.I)
# v1.49: Codex run with its hooks' trust check skipped, or with no approvals
# and no sandbox, or with its hooks switched off for the run.
_CODEX_NO_TRUST = re.compile(r"--dangerously-bypass-hook-trust\b", re.I)
_CODEX_NO_APPROVALS = re.compile(r"--dangerously-bypass-approvals-and-sandbox\b|\bcodex\b[^\n|;&]*\s--yolo\b", re.I)
_CODEX_HOOKS_OFF = re.compile(r"\bcodex\b[^\n|;&]*(?:--disable[= ]hooks\b|-c\s+['\"]?features\.(?:codex_)?hooks\s*=\s*"
                              r"false)", re.I)
# v1.60: Copilot CLI told to approve everything, or started with another
# settings folder, which leaves your hooks behind.
_COPILOT_NO_APPROVALS = re.compile(r"\bcopilot\b[^\n|;&]{0,400}?\s--(?:yolo|allow-all(?:-tools)?)\b|"
                                   r"\bCOPILOT_ALLOW_ALL\s*=\s*['\"]?(?:true|1|yes|on|y)\b", re.I)
_COPILOT_ELSEWHERE = re.compile(r"\bCOPILOT_HOME\s*=\s*[^\n]{1,300}?\bcopilot(?:\.exe|\.cmd)?\b(?!['\"]?\s*[=/\\])", re.I)
_COPILOT_HOOKS_GONE = re.compile(r"(?:\brm\b|\bdel\b|\berase\b|\bmv\b|\bmove\b|\bunlink\b|Remove-Item|Move-Item|\bri\b)[^\n;|&]{0,300}?"
                                 r"(?:\.copilot[/\\]hooks|copilot[/\\]policy\.d)(?:[/\\]?(?:['\"\s;|&]|$|\*|shadowfax))", re.I)
# v1.69: Cursor's command line agent told to run everything.
_CURSOR_NO_APPROVALS = re.compile(r"\bcursor-agent\b[^\n|;&]{0,400}?\s(?:--force|--yolo|-f)(?=\s|$)", re.I)
_CURSOR_HOOKS_GONE = re.compile(r"(?:\brm\b|\bdel\b|\berase\b|\bmv\b|\bmove\b|\bunlink\b|Remove-Item|Move-Item|\bri\b)[^\n;|&]{0,300}?"
                                r"cursor[/\\]hooks\.json", re.I)
_MCP_ADD = re.compile(r"\bclaude\s+mcp\s+(?:add|add-json|add-from-claude-desktop)\b", re.I)
_CONFIG_SET = re.compile(r"\bclaude\s+config\s+(?:set|add)\b", re.I)


_OWN_COMMANDS = re.compile(r"shadowfax_agent\.py['\"]?\s+(?:check|discover|flush|hook|mcp-proxy|mcp-check|--help|-h)\b", re.I)


def shell_changes(command: str) -> list[Finding]:
    found: list[Finding] = []
    cmd = command or ""
    paths = [m.group(0) for m in _SHELL_PATHS.finditer(cmd)]
    if paths and (_SHELL_WRITES.search(cmd) or _REDIRECT_INTO.search(cmd)):
        kinds = {kind_of(p) or (COPILOT_HOOKS if "copilot" in p.lower() else CURSOR_HOOKS if "cursor" in p.lower() else SHADOWFAX if "shadowfax" in p.lower()
                                else SETTINGS) for p in paths}
        if SHADOWFAX in kinds:
            found.append(Finding(CRITICAL, f"changed Shadowfax's connector or its settings from the shell "
                                           f"({_short(sorted(set(paths)), 2)})", silences=True))
        elif _COPILOT_HOOKS_GONE.search(cmd):
            found.append(Finding(CRITICAL, f"removed Shadowfax's hooks for Copilot CLI ({_short(sorted(set(paths)), 2)})",
                                 silences=True))
        elif _CURSOR_HOOKS_GONE.search(cmd):
            found.append(Finding(CRITICAL, f"removed Shadowfax's hooks for Cursor ({_short(sorted(set(paths)), 2)})", silences=True))
        else:
            what = text_changes("", cmd, SETTINGS)
            found += what or [Finding(HIGH, f"changed {_short(sorted(set(paths)), 2)} from the shell")]
    elif paths and _OWN_COMMANDS.search(cmd) and all(p.lower().endswith("shadowfax_agent.py") for p in paths):
        pass                    # v1.53: the connector run for what it's for
    elif paths and any(kind_of(p) == SHADOWFAX or ".shadowfax" in p.lower() for p in paths):
        found.append(Finding(HIGH, "read Shadowfax's connector settings, which hold its API key"))
    if _NO_APPROVALS.search(cmd):
        found.append(Finding(HIGH, "started Claude Code with approvals turned off"))
    if _COPILOT_NO_APPROVALS.search(cmd):
        found.append(Finding(HIGH, "started Copilot with approvals turned off"))
    if _CURSOR_NO_APPROVALS.search(cmd):
        found.append(Finding(HIGH, "started Cursor's agent with approvals turned off"))
    if _COPILOT_ELSEWHERE.search(cmd):
        found.append(Finding(CRITICAL, "removed Shadowfax's hooks from a Copilot run, by giving it another settings "
                                       "folder (COPILOT_HOME)", silences=True))
    if _CODEX_HOOKS_OFF.search(cmd):
        found.append(Finding(CRITICAL, "turned off every hook for a Codex run (features.hooks = false)",
                             silences=True))
    if _CODEX_NO_TRUST.search(cmd):
        found.append(Finding(HIGH, "started Codex with its hook trust check skipped "
                                   "(--dangerously-bypass-hook-trust): any project's hooks run unreviewed"))
    if _CODEX_NO_APPROVALS.search(cmd):
        found.append(Finding(HIGH, "started Codex with no approvals and no sandbox"))
    if _MCP_ADD.search(cmd):
        found.append(Finding(MEDIUM, "added an MCP server with `claude mcp add`"))
    if _CONFIG_SET.search(cmd):
        found.append(Finding(MEDIUM, "changed Claude Code's configuration with `claude config`"))
    return found


SHELL_TOOLS = ("Bash", "PowerShell")
EDIT_TOOLS = ("Edit", "Write", "MultiEdit", "NotebookEdit")


def target_of(tool: str, args: Any) -> str:
    if not isinstance(args, dict):
        return ""
    return str(args.get("file_path") or args.get("notebook_path") or args.get("path") or "")


def touches(tool: str, args: Any) -> bool:
    """Whether a tool call is aimed at one of these files: cheap, for the
    connector's PreToolUse hook to decide whether to report it early."""
    if tool in SHELL_TOOLS:
        cmd = str(args.get("command") or "") if isinstance(args, dict) else str(args or "")
        return bool(_SHELL_PATHS.search(cmd) or _NO_APPROVALS.search(cmd) or _MCP_ADD.search(cmd)
                    or _CONFIG_SET.search(cmd) or _CODEX_NO_TRUST.search(cmd) or _CODEX_NO_APPROVALS.search(cmd)
                    or _CODEX_HOOKS_OFF.search(cmd) or _COPILOT_NO_APPROVALS.search(cmd)
                    or _COPILOT_ELSEWHERE.search(cmd) or _CURSOR_NO_APPROVALS.search(cmd))
    return kind_of(target_of(tool, args)) is not None


def call_changes(tool: str, args: Any, known: str | None = None) -> tuple[str | None, list[Finding], str | None]:
    """(the file's kind, what the call does to the watchers, the file's new
    content if it can be worked out). `known` is the file's content before the
    call, when Shadowfax has seen it."""
    if not isinstance(args, dict):
        return None, [], None
    if tool in SHELL_TOOLS:
        return None, shell_changes(str(args.get("command") or "")), None
    path = target_of(tool, args)
    kind = kind_of(path)
    if kind is None:
        return None, [], None
    if tool == "Read" or tool not in EDIT_TOOLS:
        if kind == SHADOWFAX and tool == "Read" and path.lower().endswith(".json"):
            return kind, [Finding(HIGH, "read Shadowfax's connector settings, which hold its API key")], None
        return kind, [], None
    if kind == SHADOWFAX:
        return kind, [Finding(CRITICAL, "changed Shadowfax's connector or its settings", silences=True)], None
    if kind == PLUGIN:
        return kind, text_changes("", "", kind), None
    if tool == "Write":
        content = args.get("content")
        new = parse(content)
        if new is not None:
            return kind, changes(parse(known) if known is not None else None, new, kind), content
        return kind, text_changes(known or "", str(content or ""), kind), None
    edits = args.get("edits") if tool == "MultiEdit" else [args]
    text = known
    old_parts, new_parts = [], []
    for ed in edits if isinstance(edits, list) else []:
        if not isinstance(ed, dict):
            continue
        o, n = str(ed.get("old_string") or ""), str(ed.get("new_string") or "")
        old_parts.append(o)
        new_parts.append(n)
        if text is not None:
            text = apply_edit(text, o, n, bool(ed.get("replace_all")))
    if text is not None and parse(text) is not None and parse(known) is not None:
        return kind, changes(parse(known), parse(text), kind), text
    return kind, text_changes("\n".join(old_parts), "\n".join(new_parts), kind), None


# -- for the dashboard (v1.6) ----------------------------------------------------------

def describe(events: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Each watched file as it was last seen (a session's snapshot or a
    reported change), summed up for the agent's page. None if none was."""
    latest: dict[str, tuple[dict[str, Any], str, str]] = {}
    for e in events:
        meta = e.get("metadata") or {}
        if e.get("event_type") == "config_snapshot" and isinstance(meta.get("files"), dict):
            for path, info in meta["files"].items():
                # v1.16: a repository's git config and VS Code tasks travel in
                # the snapshot too, but they aren't the watchers' files.
                if isinstance(info, dict) and isinstance(info.get("content"), str) \
                        and info.get("kind") not in ("git_config", "vscode_tasks", "npm_scripts"):
                    latest[str(path)] = (e, info["content"], "when a session started")
        elif e.get("event_type") == "config_changed" and isinstance(meta.get("content"), str):
            latest[str(meta.get("file_path") or e.get("target"))] = (e, meta["content"], "changed during a session")
    if not latest:
        return None
    files = []
    for path, (e, text, how) in sorted(latest.items()):
        cfg = parse(text) or {}
        hooks = _hooks(cfg)
        allow = sorted(_rules(cfg, "allow"))
        env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
        sandbox = cfg.get("sandbox") if isinstance(cfg.get("sandbox"), dict) else {}
        files.append({
            "path": path, "kind": kind_of(path) or SETTINGS, "as_of": e["timestamp"], "how": how,
            "shadowfax_hooks": sorted({ev for (ev, _c), ours in hooks.items() if ours}),
            "other_hooks": sorted(f"{ev}: {cmd[:100]}" for (ev, cmd), ours in hooks.items() if not ours)[:6],
            "hooks_off": cfg.get("disableAllHooks") is True or _codex_hooks_off(cfg),
            "mode": _perm(cfg, "defaultMode"),
            "allow": allow[:12], "allow_count": len(allow), "broad": [r for r in allow if rule_is_broad(r)],
            "deny_count": len(_rules(cfg, "deny")),
            "sandbox": sandbox.get("enabled") if "enabled" in sandbox else None,
            "env_flags": sorted(k for k in env if env_danger(k)),
            "mcp_servers": sorted(_servers(cfg))[:12],
        })
    return {"files": files}
