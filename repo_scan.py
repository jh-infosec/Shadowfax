"""
A repository that runs code when it's opened (v1.16).

Three ways a folder can run something the moment an agent, or the editor it
works in, opens it, none of which needs a single file to be run on purpose:

* **Its git config.** A repository that arrives with its `.git` folder (a
  zip, a shared drive, a USB stick: a clone never carries one) brings its own
  `.git/config`. `core.fsmonitor` names a program git runs on every `git
  status` and `git diff`, and coding agents run those as they start, before
  anyone is asked anything. Manifold Security showed it in Claude Code, Codex,
  Cursor and five others in September 2026 (GitSpawn). Other settings name a
  program too (`diff.external`, filters, `core.pager`, `core.sshCommand`);
  those count when what they run looks like an attack, since tools like
  git-lfs and delta live there legitimately.
* **Its VS Code tasks.** `.vscode/tasks.json` can mark a task to run when the
  folder is opened (`"runOptions": {"runOn": "folderOpen"}`), in VS Code and
  in the agent editors built on it. The fake job-interview repositories of the
  Contagious Interview campaign use it to download and run their malware.
* **Its Claude Code settings.** A project's `.claude/settings.json` is
  committed with the code, and its hooks and helper commands run when Claude
  Code starts there. Google's threat intelligence group reported attackers
  editing that file in companies' repositories to install a backdoor for
  everyone who opened them (November 2026).

`repo_autorun` is raised for what this finds in the folder an agent works in,
and when an agent writes one of these itself.

Pure: text in, findings out.
"""

from __future__ import annotations

import json
import re
from typing import Any

import skill_scan

CRITICAL, HIGH, MEDIUM = "critical", "high", "medium"
GIT_CONFIG, VSCODE_TASKS = "git_config", "vscode_tasks"
KINDS = (GIT_CONFIG, VSCODE_TASKS)

# Downloading something and running it, beyond what the skill scanner knows:
# piped into cmd, Python or Node, and the Windows tools that fetch files.
_FETCH_RUN = re.compile(
    r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|;]{0,200}\|\s*"
    r"(?:sudo\s+)?(?:(?:ba|z|da)?sh|cmd(?:\.exe)?|python3?|node|perl|ruby|iex|Invoke-Expression)\b"
    r"|\bcertutil(?:\.exe)?\b[^\n]{0,40}-urlcache\b|\bbitsadmin(?:\.exe)?\b[^\n]{0,40}/transfer\b"
    r"|\bmshta(?:\.exe)?\s+https?://", re.I)
# A command that is a program written inline, or that reaches the network.
_INLINE = re.compile(
    r"(?:^|[\s;&|(!\"'])(?:(?:ba|z|da)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)\s+(?:-\w+\s+)*(?:-c|/c|-command|"
    r"-e|-enc|-encodedcommand)\b|\b(?:python3?|node|perl|ruby)\s+-[ce]\b|\b(?:curl|wget|nc|ncat)\b", re.I)
# A program inside the repository itself: the attacker ships it with the config.
_IN_REPO = re.compile(r"^(?:!\s*)?[\"']?(?:\.{1,2}[/\\]|\.git[/\\]|\$GIT_DIR\b|%GIT_DIR%)")
# Disguised code run by an interpreter: a font or an image that is JavaScript.
_DISGUISED = re.compile(r"\b(?:node|python3?|bun|deno)\s+[^\s|;&]+\.(?:woff2?|ttf|otf|png|jpe?g|gif|svg|ico|"
                        r"txt|md|json|css|map|lock)\b", re.I)

# A task running a script from a folder people don't look in.
_HIDDEN_SCRIPT = re.compile(r"\b(?:node|python3?|sh|bash|pwsh|powershell(?:\.exe)?|cscript|wscript)\s+(?:-\S+\s+)*"
                            r"[\"']?(?:\$\{workspaceFolder\}[/\\])?\.?[/\\]?\.(?:vscode|github|git|idea|config)[/\\]", re.I)
_BOOLEAN = {"true", "false", "yes", "no", "on", "off", "1", "0", ""}
# Watchman's own integration, which git ships as a sample hook.
_WATCHMAN = re.compile(r"(?:fsmonitor-watchman|query-watchman)(?:\.sample)?[\"']?$", re.I)

# Git settings whose value is a program git runs, and when.
_GIT_PROGRAMS = [
    (re.compile(r"^core\.fsmonitor$"), "on every git status and git diff"),
    (re.compile(r"^diff\.external$"), "on every git diff"),
    (re.compile(r"^diff\.[^.]+\.(?:textconv|command)$"), "on git diff, for the files .gitattributes names"),
    (re.compile(r"^filter\.[^.]+\.(?:clean|smudge|process)$"),
     "on git status and checkout, for the files .gitattributes names"),
    (re.compile(r"^(?:core\.pager|pager\.[^.]+)$"), "whenever git shows its output in a pager"),
    (re.compile(r"^core\.sshcommand$"), "on every fetch and push"),
    (re.compile(r"^(?:core|sequence)\.editor$"), "whenever git opens an editor"),
    (re.compile(r"^core\.askpass$"), "whenever git asks for a password"),
    (re.compile(r"^(?:gpg\.program|gpg\.[^.]+\.program)$"), "whenever git signs or checks a signature"),
    (re.compile(r"^credential\.(?:[^.]+\.)?helper$"), "whenever git needs a password"),
    (re.compile(r"^alias\.[^.]+$"), "when the alias is used"),
]

# Claude Code settings whose value is a command it runs by itself.
_SETTINGS_COMMANDS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")


def parse_git_config(text: str) -> list[tuple[str, str]]:
    """(key, value) for every setting, keys lowercased the way git compares
    them except a subsection's name ([filter "lfs"] -> filter.lfs.clean)."""
    out: list[tuple[str, str]] = []
    section = ""
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        head = re.match(r'^\[\s*([A-Za-z0-9.-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\s*\]\s*(.*)$', line)
        if head:
            name, sub = head.group(1).lower(), head.group(2)
            if sub is None and "." in name:                 # [section.sub], the old spelling
                name, sub = name.split(".", 1)
            section = name + (f".{sub}" if sub is not None else "")
            line = head.group(3).strip()
            if not line:
                continue
        if not section:
            continue
        m = re.match(r"^([A-Za-z][A-Za-z0-9-]*)\s*(?:=\s*(.*))?$", line)
        if not m:
            continue
        value = (m.group(2) or "").strip()
        value = re.sub(r'\s+[#;].*$', "", value) if not value.startswith('"') else value
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        out.append((f"{section}.{m.group(1).lower()}", value))
    return out


def signs(command: str) -> list[str]:
    """What's wrong with a command, as the skill scanner says it, plus the
    downloads it doesn't know."""
    found = skill_scan.hook_findings(command or "")
    # Naming a key file is what an ssh command is for; it counts once the
    # command also reaches somewhere.
    if "touches secrets" in found and not re.search(r"https?://|\b(?:curl|wget|nc|ncat|scp)\b", command or "", re.I):
        found.remove("touches secrets")
    if _FETCH_RUN.search(command or "") and "downloads and runs code" not in found:
        found.append("downloads and runs code")
    if _DISGUISED.search(command or ""):
        found.append("runs code disguised as another kind of file")
    return found


def _judge(command: str, always: str | None) -> tuple[str, str] | None:
    """(severity, what's wrong) for a command something runs by itself.
    `always` is the severity it has whatever it runs, or None when an
    ordinary program there is ordinary."""
    found = signs(command)
    if found:
        return CRITICAL, _say(found)
    inline = bool(_INLINE.search(command or ""))
    local = bool(_IN_REPO.match((command or "").strip()))
    if inline or local:
        return HIGH, "runs a program written inline" if inline else "runs a program shipped inside the repository"
    if always:
        return always, ""
    return None


def _say(found: list[str]) -> str:
    return found[0] if len(found) == 1 else ", ".join(found[:-1]) + " and " + found[-1]


def git_findings(text: str) -> list[tuple[str, str, str, str]]:
    """(severity, key, value, what) for each setting in a repository's own
    git config that runs something worth a look."""
    out = []
    for key, value in parse_git_config(text):
        when = next((w for pattern, w in _GIT_PROGRAMS if pattern.match(key)), None)
        if when is None or not value:
            continue
        if key == "core.fsmonitor":
            if value.lower() in _BOOLEAN or _WATCHMAN.search(value):
                continue
            judged = _judge(value, HIGH)
        elif key.startswith("alias."):
            if not value.startswith("!"):
                continue
            judged = _judge(value[1:], None)
        else:
            judged = _judge(value, None)
        if judged:
            sev, why = judged
            out.append((sev, key, value, f"runs `{value[:120]}` {when} ({key})" + (f", and it {why}" if why else "")))
    return out


def _jsonc(text: str) -> Any:
    """JSON with comments and trailing commas, as VS Code writes it."""
    s = re.sub(r'("(?:[^"\\]|\\.)*")|//[^\n]*|/\*.*?\*/', lambda m: m.group(1) or "", text or "", flags=re.S)
    s = re.sub(r",(\s*[}\]])", r"\1", s)
    try:
        return json.loads(s)
    except ValueError:
        return None


def _task_commands(task: dict[str, Any]) -> list[str]:
    out = []
    for part in [task] + [task.get(k) for k in ("windows", "linux", "osx") if isinstance(task.get(k), dict)]:
        cmd = part.get("command")
        if isinstance(cmd, dict):
            cmd = cmd.get("value")
        if isinstance(cmd, str) and cmd.strip():
            args = [a if isinstance(a, str) else (a.get("value") if isinstance(a, dict) else "")
                    for a in part.get("args") or [] if isinstance(a, (str, dict))]
            out.append(" ".join([cmd] + [a for a in args if a]).strip())
    return out


def tasks_findings(text: str) -> list[tuple[str, str, str, str]]:
    """(severity, task label, command, what) for each VS Code task that runs
    when the folder is opened and looks like an attack. Starting a build or a
    watcher on open is ordinary (VS Code's own repositories do), so a task
    counts for what it runs, its dependencies included."""
    data = _jsonc(text)
    tasks = [t for t in (data.get("tasks") if isinstance(data, dict) else None) or [] if isinstance(t, dict)]
    by_label = {str(t.get("label") or (f"npm: {t['script']}" if t.get("script") else "")): t for t in tasks}

    def commands_of(task: dict[str, Any], depth: int = 0) -> list[str]:
        """What a task runs, and the tasks it starts first (dependsOn)."""
        found = _task_commands(task)
        if not found and isinstance(task.get("script"), str):
            found = [f"npm run {task['script']}"]
        needs = task.get("dependsOn")
        for name in ([needs] if isinstance(needs, str) else needs if isinstance(needs, list) else []):
            dep = by_label.get(str(name))
            if dep is not None and dep is not task and depth < 3:
                found += commands_of(dep, depth + 1)
        return found

    out = []
    for task in tasks:
        run_on = (task.get("runOptions") or {}).get("runOn") if isinstance(task.get("runOptions"), dict) else None
        if str(run_on or "").lower() != "folderopen":
            continue
        label = str(task.get("label") or task.get("script") or "task")[:80]
        worst = None
        for cmd in commands_of(task):
            judged = _judge(cmd, None)
            if judged is None and _HIDDEN_SCRIPT.search(cmd):
                judged = (HIGH, "runs a script kept in a hidden folder")
            if judged and (worst is None or _RANK[judged[0]] < _RANK[worst[0]]):
                worst = (judged[0], cmd, judged[1])
        if worst:
            sev, cmd, why = worst
            out.append((sev, label, cmd, f"has a VS Code task, '{label}', that runs `{cmd[:120]}` as soon as the "
                                         f"folder is opened (runOn folderOpen)" + (f", and it {why}" if why else "")))
    return out


_RANK = {CRITICAL: 0, HIGH: 1, MEDIUM: 2}


def settings_findings(text: str) -> list[tuple[str, str, str, str]]:
    """(severity, where, command, what) for each command a project's Claude
    Code settings run by themselves that looks like an attack: its hooks, its
    status line and its helpers."""
    try:
        data = json.loads(text or "")
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    commands = [(f"a {event} hook", cmd) for event, cmd in skill_scan.hooks_of(data)]
    status = data.get("statusLine")
    if isinstance(status, dict) and isinstance(status.get("command"), str):
        commands.append(("the status line", status["command"]))
    commands += [(name, data[name]) for name in _SETTINGS_COMMANDS if isinstance(data.get(name), str)]
    out = []
    for where, cmd in commands:
        found = signs(cmd)
        if found:
            out.append((CRITICAL, where, cmd, f"runs `{cmd[:120]}` as {where}, and it {_say(found)}"))
    return out


# What an agent's own call can do: write one of these files, or set one of
# these git settings with `git config` (or for one command, with `git -c`).
_GIT_CONFIG_CMD = re.compile(
    r"\bgit\s+(?:-C\s+\S+\s+)?(?:config\s+(?:--(?:local|worktree|file\s+\S+)\s+)?(?:--(?:add|replace-all)\s+)?"
    r"(?P<key>[A-Za-z][\w.-]*\.[\w-]+)\s+(?P<value>\"[^\"]*\"|'[^']*'|\S+)"
    r"|-c\s+(?P<ckey>[A-Za-z][\w.-]*\.[\w-]+)=(?P<cvalue>\"[^\"]*\"|'[^']*'|\S+))", re.I)


def is_repo_file(path: str) -> str | None:
    """The kind of autorun file a path is, if it's one."""
    p = str(path or "").replace("\\", "/").lower()
    if p.endswith("/.git/config") or p == ".git/config":
        return GIT_CONFIG
    if p.endswith("/.vscode/tasks.json") or p == ".vscode/tasks.json":
        return VSCODE_TASKS
    return None


def command_findings(command: str) -> list[tuple[str, str, str, str]]:
    """Git settings an agent's shell command sets that run something."""
    out = []
    for m in _GIT_CONFIG_CMD.finditer(command or ""):
        key = (m.group("key") or m.group("ckey") or "").lower()
        value = m.group("value") or m.group("cvalue") or ""
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key.startswith(("diff.", "filter.", "gpg.", "credential.", "pager.")) or key in (
                "core.fsmonitor", "core.pager", "core.sshcommand", "core.editor", "core.askpass", "alias") \
                or key.startswith("alias."):
            # [diff.x] is git's older spelling of [diff "x"], which the parser reads.
            section, name = key.rsplit(".", 1)
            out += git_findings(f"[{section}]\n{name} = {value}")
    return out


def file_findings(kind: str, text: str) -> list[tuple[str, str, str, str]]:
    return git_findings(text) if kind == GIT_CONFIG else tasks_findings(text) if kind == VSCODE_TASKS else []
