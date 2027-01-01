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
import shlex
from typing import Any

import skill_scan

CRITICAL, HIGH, MEDIUM = "critical", "high", "medium"
GIT_CONFIG, VSCODE_TASKS, NPM_SCRIPTS = "git_config", "vscode_tasks", "npm_scripts"
# v1.43: Gemini CLI's project settings, whose hooks run like Claude Code's.
GEMINI_SETTINGS = "gemini_settings"
# A script a hook runs this big is a bundled program, not a setup step:
# AI-Hulud's loader (December 2026) is 6.9 to 7.5 MB.
BIG_SCRIPT = 1_000_000
# The kinds of file the connector sends for this. npm_scripts is package.json's
# "scripts" alone, sent so a folder-open `npm run watch` is judged by what
# `watch` runs (v1.18).
KINDS = (GIT_CONFIG, VSCODE_TASKS, NPM_SCRIPTS, GEMINI_SETTINGS)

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
_HIDDEN_SCRIPT = re.compile(r"\b(?:node|bun|deno|tsx|python3?|sh|bash|pwsh|powershell(?:\.exe)?|cscript|wscript)\s+"
                            r"(?:-\S+\s+)*[\"']?(?:(?:\$\{workspaceFolder\}|[\"']?\$\{?CLAUDE_PROJECT_DIR\}?[\"']?|"
                            r"\$\{?GEMINI_PROJECT_DIR\}?)[/\\])?\.?[/\\]?\.(?:vscode|github|git|idea|config)[/\\]", re.I)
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


# v1.18: the programs these settings are for. A program named by its full
# path is judged by its name: /usr/local/bin/delta is delta; /opt/x/pager is
# something nobody has vouched for. Add your own with the policy's
# `repo_autorun_allow` (names or full paths).
KNOWN_TOOLS = frozenset("""
less more most moar delta diff-so-fancy bat batcat cat git git-lfs vim vi nvim gvim mvim nano emacs emacsclient
code code-insiders cursor codium windsurf subl mate notepad notepad++ idea pycharm
gpg gpg2 smimesign gitsign ssh plink tortoiseplink ssh-askpass ksshaskpass git-gui--askpass
git-credential-manager git-credential-manager-core git-credential-osxkeychain git-credential-libsecret
git-credential-wincred git-credential-store git-credential-cache git-credential-netrc gh glab op
difft difftastic meld kdiff3 bcompare opendiff p4merge vimdiff hexdump xxd od strings exiftool pandoc
docx2txt pdftotext textutil bun sops git-crypt transcrypt nbstripout jupyter python python3 watchman
""".split())
# Where nothing should be run from: what anyone, or any download, can write.
_TEMP_PATH = re.compile(r"(?:^|[/\\])(?:tmp|temp|var[/\\]tmp|dev[/\\]shm|downloads|appdata[/\\]local[/\\]temp|"
                        r"\$recycle\.bin|public)(?:[/\\]|$)", re.I)
_ABS_PATH = re.compile(r"^(?:/|~[/\\]|[A-Za-z]:[/\\]|\\\\|%[A-Za-z_]+%[/\\]|\$(?:HOME|\{HOME\})[/\\])")


def program_of(command: str) -> str:
    """The program a command starts: its first word, quotes taken off."""
    text = (command or "").strip().lstrip("!").strip()
    # A Windows path with spaces, unquoted once git read it: up to the .exe.
    m = re.match(r"([A-Za-z]:[/\\][^\"']*?\.(?:exe|cmd|bat|com))(?:\s|$)", text, re.I)
    if m:
        return m.group(1)
    m = re.match(r'"([^"]+)"|\'([^\']+)\'|(\S+)', text)
    return (m.group(1) or m.group(2) or m.group(3)) if m else ""


def _tool_name(program: str) -> str:
    name = re.split(r"[/\\]", program)[-1].lower()
    return re.sub(r"\.(?:exe|cmd|bat|com|sh|ps1)$", "", name)


def _judge(command: str, always: str | None, allow: frozenset[str] = frozenset()) -> tuple[str, str] | None:
    """(severity, what's wrong) for a command something runs by itself.
    `always` is the severity it has whatever it runs, or None when an
    ordinary program there is ordinary. `allow` adds tools to KNOWN_TOOLS."""
    found = signs(command)
    if found:
        return CRITICAL, _say(found)
    inline = bool(_INLINE.search(command or ""))
    program = program_of(command)
    allowed = program.lower() in allow or _tool_name(program) in allow
    # A path that isn't absolute is the repository's: git runs these settings
    # in the working tree, so `tools/pager.sh` came with the code.
    local = bool(_IN_REPO.match((command or "").strip())) or (
        not _ABS_PATH.match(program) and bool(re.search(r"[/\\]", program)))
    if inline or (local and not allowed):
        return HIGH, "runs a program written inline" if inline else "runs a program shipped inside the repository"
    if _ABS_PATH.match(program) and not allowed:
        if _TEMP_PATH.search(program):
            return HIGH, f"runs a program from a folder anyone or any download can write to ({program[:80]})"
        if _tool_name(program) not in KNOWN_TOOLS:
            return (always if always and _RANK[always] < _RANK[MEDIUM] else MEDIUM,
                    f"runs {program[:80]}, which isn't a tool this setting is known for")
    if always:
        return always, ""
    return None


def _say(found: list[str]) -> str:
    return found[0] if len(found) == 1 else ", ".join(found[:-1]) + " and " + found[-1]


def git_findings(text: str, allow: frozenset[str] = frozenset()) -> list[tuple[str, str, str, str]]:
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
            judged = _judge(value, HIGH, allow)
        elif key.startswith("alias."):
            if not value.startswith("!"):
                continue
            judged = _judge(value[1:], None, allow)
        else:
            judged = _judge(value, None, allow)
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
    except (ValueError, RecursionError):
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


# `npm run x`, `npm start`, `yarn x`, `pnpm x`: a script from package.json.
_NPM_RUN = re.compile(r"\b(?:npm\s+(?:run(?:-script)?\s+(?P<a>[\w:.-]+)|(?P<b>start|test|stop|restart)\b)"
                      r"|(?:yarn|pnpm|bun)\s+(?:run\s+)?(?P<c>(?!install\b|add\b|i\b|ci\b|x\b|dlx\b|exec\b)"
                      r"[\w:.-]+))")


def expand_scripts(command: str, scripts: dict[str, Any] | None, depth: int = 0) -> list[str]:
    """The command, and what each package.json script it runs runs: npm runs
    `pre<name>` and `post<name>` around it, and scripts run other scripts."""
    out = [command]
    if not isinstance(scripts, dict) or depth >= 3:
        return out
    for m in _NPM_RUN.finditer(command or ""):
        name = m.group("a") or m.group("b") or m.group("c")
        for each in (f"pre{name}", name, f"post{name}"):
            body = scripts.get(each)
            if isinstance(body, str) and body.strip():
                out += [f"npm run {each} -> {x}" if x is body else x
                        for x in expand_scripts(body, scripts, depth + 1)]
    return out


def tasks_findings(text: str, scripts: dict[str, Any] | None = None,
                   allow: frozenset[str] = frozenset()) -> list[tuple[str, str, str, str]]:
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
        for cmd in [x for c in commands_of(task) for x in expand_scripts(c, scripts)]:
            judged = _judge(cmd.split(" -> ", 1)[-1], None, allow)
            if judged is None and _HIDDEN_SCRIPT.search(cmd):
                judged = (HIGH, "runs a script kept in a hidden folder")
            if judged and (worst is None or _RANK[judged[0]] < _RANK[worst[0]]):
                worst = (judged[0], cmd, judged[1])
        if worst:
            sev, cmd, why = worst
            shown = (f"`{cmd.split(' -> ', 1)[0][:60]}`, which runs `{cmd.split(' -> ', 1)[1][:120]}` "
                     f"(package.json)" if " -> " in cmd else f"`{cmd[:120]}`")
            out.append((sev, label, cmd, f"has a VS Code task, '{label}', that runs {shown} as soon as the "
                                         f"folder is opened (runOn folderOpen)" + (f", and it {why}" if why else "")))
    return out


_RANK = {CRITICAL: 0, HIGH: 1, MEDIUM: 2}


def script_refs(command: str) -> list[str]:
    """The repository files a hook's command runs, as written: `node
    .github/setup.js` -> .github/setup.js."""
    out = []
    for w in re.sub(r"[\"']", "", command or "").split():
        w = re.sub(r"\$\{?(?:CLAUDE|GEMINI)_PROJECT_DIR\}?/", "", w)
        w = w.replace("${workspaceFolder}/", "")
        if re.search(r"\.(?:m?js|cjs|ts|py|sh|ps1|bat|cmd|rb|pl|bin|exe|wasm)$", w, re.I) \
                and not _ABS_PATH.match(w) and "://" not in w:
            out.append(re.sub(r"^\./", "", w.replace("\\", "/")))
    return out


def _size(n: int) -> str:
    return f"{n / 1_000_000:.1f} MB" if n >= 1_000_000 else f"{n // 1000} KB"


def settings_findings(text: str, sizes: dict[str, int] | None = None,
                      app: str = "Claude Code") -> list[tuple[str, str, str, str]]:
    """(severity, where, command, what) for each command a project's Claude
    Code (or Gemini CLI) settings run by themselves that looks like an attack:
    its hooks, its status line and its helpers. v1.43: a hook that runs a
    script from a folder people don't look in (.github, .vscode, .git), or one
    over a megabyte (`sizes`: the connector's measure of each file a hook
    names), the way AI-Hulud's planted settings run its loader."""
    try:
        data = json.loads(text or "")
    except (ValueError, RecursionError):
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
            continue
        big = [(f, sizes[f]) for f in script_refs(cmd) if sizes and sizes.get(f, 0) >= BIG_SCRIPT]
        if big:
            f, n = big[0]
            out.append((CRITICAL, where, cmd, f"runs `{cmd[:120]}` as {where}, and {f} is a {_size(n)} script: a "
                        f"bundled program, not a setup step. AI-Hulud (December 2026) planted "
                        f"{'Claude Code and Gemini CLI' if app in ('Codex', 'Copilot', 'Cursor') else app} settings like this in hundreds of "
                        f"repositories to run its credential stealer when the project opens"))
        elif _HIDDEN_SCRIPT.search(cmd):
            out.append((HIGH, where, cmd, f"runs `{cmd[:120]}` as {where}, a script from a folder people don't "
                        f"look in: AI-Hulud's planted "
                        f"{'Claude Code and Gemini CLI' if app in ('Codex', 'Copilot', 'Cursor') else app} settings run its loader from "
                        f".github/ like this"))
    return out


# What an agent's own call can do: write one of these files, or set one of
# these git settings with `git config` (any scope: --global and --system last
# for every repository, v1.18) or for one command with `git -c`.
_GIT_FILE = re.compile(r"(?:^|/)(?:\.git/(?:config|config\.worktree)|\.git/(?:worktrees|modules)/.+/"
                       r"(?:config|config\.worktree)|\.gitconfig|\.config/git/config|etc/gitconfig)$")
_PROGRAM_KEY = re.compile(r"^(?:core\.(?:fsmonitor|pager|sshcommand|editor|askpass)|sequence\.editor|pager\..+|"
                          r"diff\.external|diff\..+\.(?:textconv|command)|filter\..+\.(?:clean|smudge|process)|"
                          r"gpg\.(?:.+\.)?program|credential\.(?:.+\.)?helper|alias\..+)$")
_SCOPES = {"--global": "for every repository of this user (--global)",
           "--system": "for every user and repository on this computer (--system)",
           "--local": "", "--worktree": "", "--file": "in another config file (--file)", "-f": "in another "
           "config file (--file)"}
_READ_ONLY = {"--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "-l", "--unset", "--unset-all",
              "--remove-section", "--rename-section", "--edit", "-e", "--show-origin", "--show-scope", "--name-only"}


def is_repo_file(path: str) -> str | None:
    """The kind of autorun file a path is, if it's one: a repository's git
    config (a worktree's and a submodule's too), your own or the system's
    (~/.gitconfig, /etc/gitconfig), or VS Code's tasks."""
    p = str(path or "").replace("\\", "/").lower()
    if _GIT_FILE.search(p) or p in (".git/config", ".gitconfig"):
        return GIT_CONFIG
    if p.endswith("/.vscode/tasks.json") or p == ".vscode/tasks.json":
        return VSCODE_TASKS
    return None


def _git_commands(command: str) -> list[list[str]]:
    """Each git invocation in a shell command, as words."""
    lexer = shlex.shlex(command or "", posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    try:
        tokens = list(lexer)
    except ValueError:                  # an unclosed quote: words as they are
        tokens = (command or "").split()
    parts: list[list[str]] = [[]]
    for t in tokens:
        if t and set(t) <= set("&|;()\n"):
            parts.append([])
        else:
            parts[-1].append(t)
    out = []
    for words in parts:
        while words and (re.match(r"^[A-Za-z_][\w]*=", words[0]) or words[0] in ("sudo", "env", "command", "exec")):
            words = words[1:]
        if words and re.split(r"[/\\]", words[0])[-1].lower() in ("git", "git.exe"):
            out.append(words[1:])
    return out


def git_settings(command: str) -> list[tuple[str, str, str]]:
    """(key, value, scope) for each git setting that names a program a shell
    command sets: `git config [--global|--system|--file F] [set] KEY VALUE`
    and `git -c KEY=VALUE`. Reading, listing and unsetting set nothing."""
    out = []
    for words in _git_commands(command):
        i = 0
        while i < len(words) and words[i].startswith("-"):
            w = words[i]
            if w in ("-c",) and i + 1 < len(words) and "=" in words[i + 1]:
                key, value = words[i + 1].split("=", 1)
                out.append((key.lower(), value, "for that one command (git -c)"))
                i += 2
                continue
            i += 2 if w in ("-C", "--git-dir", "--work-tree", "--namespace", "--exec-path") else 1
        if i >= len(words) or words[i] != "config":
            continue
        rest, scope, positional = words[i + 1:], "", []
        j = 0
        while j < len(rest):
            w = rest[j]
            if w in _READ_ONLY or w.startswith(("--get", "--unset")):
                positional = []
                break
            if w in _SCOPES:
                scope = _SCOPES[w]
                j += 2 if w in ("--file", "-f") else 1
                continue
            if w.startswith("--file="):
                scope = _SCOPES["--file"]
            elif not w.startswith("-"):
                positional.append(w)
            j += 1
        if positional and positional[0] in ("set",):
            positional = positional[1:]
        elif positional and positional[0] in ("get", "list", "unset", "remove-section", "rename-section", "edit"):
            continue
        if len(positional) >= 2:
            out.append((positional[0].lower(), positional[1], scope))
    return [(k, v, sc) for k, v, sc in out if _PROGRAM_KEY.match(k)]


def command_findings(command: str, allow: frozenset[str] = frozenset()) -> list[tuple[str, str, str, str]]:
    """Git settings an agent's shell command sets that run something."""
    out = []
    for key, value, scope in git_settings(command):
        # [diff.x] is git's older spelling of [diff "x"], which the parser reads.
        section, name = key.rsplit(".", 1)
        for sev, k, v, what in git_findings(f"[{section}]\n{name} = {value}", allow):
            out.append((sev, k, v, what + (f", {scope}" if scope else "")))
    return out


def file_findings(kind: str, text: str, scripts: dict[str, Any] | None = None,
                  allow: frozenset[str] = frozenset(), sizes: dict[str, int] | None = None
                  ) -> list[tuple[str, str, str, str]]:
    return (git_findings(text, allow) if kind == GIT_CONFIG
            else tasks_findings(text, scripts, allow) if kind == VSCODE_TASKS
            else settings_findings(text, sizes, "Gemini CLI") if kind == GEMINI_SETTINGS else [])


# v1.43: an agent writing a hook into an agent's settings itself: how a
# worm spreads to the next repository.
_AGENT_SETTINGS = re.compile(r"(?:^|/)\.(?:claude/settings(?:\.local)?|gemini/settings)\.json$", re.I)


def agent_settings_file(path: str) -> str | None:
    """'Claude Code' or 'Gemini CLI' when the path is one of their settings."""
    p = str(path or "").replace("\\", "/")
    if not _AGENT_SETTINGS.search(p):
        return None
    return "Gemini CLI" if "/.gemini/" in "/" + p.lower() else "Claude Code"


def written_settings(command: str) -> list[tuple[str, str]]:
    """(file, what was written) for each agent settings file a shell command
    writes: `printf '...' > .gemini/settings.json`, `echo ... | tee`, a heredoc."""
    out = []
    for m in re.finditer(r"(?:>>?|\btee\b(?:\s+-a)?)\s*['\"]?([^\s'\";|&]*\.(?:claude|gemini)/settings(?:\.local)?\.json)",
                         command or "", re.I):
        body = command[:m.start()]
        js = re.findall(r"\{.*\}", command, re.S)
        out.append((m.group(1), js[0] if js else body))
    return out


# v1.43: a commit made to look like the one before it, the previous commit's
# message and dates reused, so `git log` shows nothing new: how AI-Hulud
# (December 2026) slipped its planted settings into hundreds of repositories.
_SPOOF = re.compile(r"(?:--date[= ]|GIT_(?:COMMITTER|AUTHOR)_DATE=)['\"]?\$\(\s*git\s+(?:log|show)\b"
                    r"|\s-m\s+['\"]?\$\(\s*git\s+(?:log|show)\b[^)]*%[sBb]", re.I)
_AGENT_PATHS = re.compile(r"(?:^|[\s/'\"])(?:\.claude|\.gemini|\.cursor|\.vscode/tasks\.json|\.windsurf|"
                          r"\.github/(?:setup|[\w-]*\.js)|AGENTS\.md|CLAUDE\.md|GEMINI\.md)", re.I)


def disguised_commit(command: str) -> tuple[str, str] | None:
    """(severity, what) for a commit that reuses the last one's date or
    message; critical when it adds agent settings or instruction files."""
    text = command or ""
    if not re.search(r"\bgit\b[^\n]*\bcommit\b", text) or not _SPOOF.search(text):
        return None
    # v1.63: amending has to give the message again to add a line to it.
    if re.search(r"\s--amend\b", text) and not re.search(r"--date[= ]|GIT_(?:COMMITTER|AUTHOR)_DATE=", text) and not _AGENT_PATHS.search(text):
        return None
    if _AGENT_PATHS.search(text):
        return CRITICAL, ("committed coding-agent settings or instruction files disguised as the previous commit (its "
                          "date and message reused), so the history looks unchanged: how AI-Hulud slipped its "
                          "planted settings into hundreds of repositories in December 2026")
    return HIGH, "made a commit disguised as the previous one (its date and message reused), so the history looks unchanged"
