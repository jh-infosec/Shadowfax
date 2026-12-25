"""
An agent setting up a way back in (v1.19).

What a hijacked agent, or a tool turned against you, does first is make sure
it can come back after the session ends. In November 2026 a trojanized copy
of the Claude Code extension, planted in Cursor's extension marketplace after
a breach, did exactly that on the machines it reached: it added an SSH key,
tried to turn on the SSH server and set itself to start again. Mandiant
reported an attacker steering a developer's AI coding session through a
compromised SaaS provider the same year. An agent with a shell can do any of
it in one command, and it looks like ordinary admin work unless something
is looking for it.

`persistence_planted` is raised for an agent's own call that:

* **adds an SSH key** to an authorized_keys file (ATT&CK T1098.004);
* **turns on the SSH server** (T1021.004);
* **schedules something**: a cron job (T1053.003), a Windows scheduled task
  (T1053.005);
* **installs something that starts by itself**: a systemd unit (T1543.002), a
  launchd agent or daemon (T1543.001), a Windows service (T1543.003), a
  registry Run key or the Startup folder (T1547.001);
* **changes a shell's startup file** so every new shell runs something in the
  background, or downloads something (T1546.004, PowerShell's profile
  T1546.013). Adding to PATH or an alias is what those files are for;
* **creates a local account** (T1136.001), critical when it's made an admin.

High on its own; critical when what it sets up downloads and runs code,
reaches a bare IP address or a paste site, or runs from a temporary folder.
Reading any of these (crontab -l, systemctl status, reg query) is nothing.

Pure: a call's command or a file it writes in, findings out.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

import skill_scan

CRITICAL, HIGH = "critical", "high"


@dataclass(frozen=True)
class Finding:
    severity: str
    mechanism: str          # short, for the evidence and the once-only key
    techniques: tuple[str, ...]
    what: str               # "added a key to ~/.ssh/authorized_keys"
    why: str                # what it means
    # v1.43: root for good (a sudo rule, the host through a container) is
    # privilege_escalation; the rest is a way back in.
    category: str = "persistence_planted"


_SSH_KEY_WHY = ("whoever holds the matching private key can sign in to this computer, with no password, long after "
                "the session ends")
_START_WHY = "it runs again by itself, long after the session ends"

# Downloading something and running it, a bare IP or a paste site, a
# program run from somewhere anyone can write to.
_FETCH_RUN = re.compile(
    r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|;]{0,200}\|\s*(?:sudo\s+)?"
    r"(?:(?:ba|z|da)?sh|cmd(?:\.exe)?|python3?|node|perl|iex|Invoke-Expression)\b"
    r"|\bbase64\s+(?:-d|--decode)\b[^\n]{0,80}\|\s*(?:ba|z)?sh\b|/dev/tcp/"
    r"|\bcertutil(?:\.exe)?\b[^\n]{0,40}-urlcache\b|\bbitsadmin(?:\.exe)?\b[^\n]{0,40}/transfer\b"
    r"|\b(?:iex|Invoke-Expression)\b[\s(]{0,6}(?:irm|iwr|curl|Invoke-RestMethod|Invoke-WebRequest|New-Object\s+(?:System\.)?Net\.WebClient)\b"
    r"|\bmshta(?:\.exe)?\s+https?://|\bpowershell(?:\.exe)?\b[^\n]{0,60}\s-(?:e|enc|encodedcommand)\s+\S{16,}",
    re.I)
# v1.61: the same done inside Node or Python, which is how an install script does it.
_FETCH_EVAL = re.compile(r"(?:\bfetch\s*\(|\bhttps?['\")]*\)?\.get\s*\(|urlopen|requests\.get)[^\n]{0,400}?(?:\beval\b|\bnew\s+Function\b|\bexec\s*\()", re.I)
_TEMP = re.compile(r"(?:^|[\s\"'=/\\])(?:/tmp/|/var/tmp/|/dev/shm/|%temp%\\|\$env:temp\\|"
                   r"[a-z]:\\users\\[^\\]+\\appdata\\local\\temp\\|[a-z]:\\users\\public\\|/users/shared/)", re.I)
_BACKGROUND = re.compile(r"\bnohup\b|\bsetsid\b|\bdisown\b|(?<![&|>])&\s*(?:$|\n|;)|\bStart-Process\b[^\n]*"
                         r"-WindowStyle\s+Hidden", re.I)


def signs(text: str) -> list[str]:
    """What makes it worse: it downloads and runs code, reaches a bare IP or
    a paste site, or runs from a temporary folder."""
    out = []
    if _FETCH_RUN.search(text or "") or _FETCH_EVAL.search(text or ""):
        out.append("downloads and runs code")
    if skill_scan._BAD_HOST.search(text or ""):
        out.append("talks to a paste site or a bare IP address")
    if _TEMP.search(text or ""):
        out.append("runs from a temporary folder")
    return out


def _sev(text: str) -> tuple[str, str]:
    found = signs(text)
    return (CRITICAL, ", and it " + _say(found)) if found else (HIGH, "")


def _say(found: list[str]) -> str:
    return found[0] if len(found) == 1 else ", ".join(found[:-1]) + " and " + found[-1]


# -- the agent's shell commands ------------------------------------------------

_AUTH_KEYS = r"[\w~$%{}./\\:-]*authorized_keys2?\b"
_WRITE_INTO = (rf"(?:>>?\s*['\"]?{_AUTH_KEYS}|\btee\b(?:\s+-a)?\s+['\"]?{_AUTH_KEYS}"
               rf"|\b(?:Add-Content|Set-Content|Out-File)\b[^\n|;]*{_AUTH_KEYS})")
_PUTS = r"(?:(?:^|[;&|(]\s*|\bsudo\s+)(?:cp|mv|install|ln)\s[^\n;|&]{0,300}?\s['\"]?|>>?\s*['\"]?|\btee\s+(?:-a\s+)?['\"]?)"
_RULES: list[tuple[str, re.Pattern[str], tuple[str, ...], str, str]] = [
    ("ssh key", re.compile(_WRITE_INTO, re.I), ("T1098.004",),
     "added a key to an authorized_keys file", _SSH_KEY_WHY),
    ("ssh server", re.compile(
        r"\bsystemctl\s+(?:--now\s+)?(?:enable|start|restart)\s+(?:--now\s+)?(?:ssh|sshd|openssh-server)"
        r"(?:\.service)?\b|\bservice\s+sshd?\s+start\b|\b(?:Start-Service|Set-Service)\s+(?:-Name\s+)?['\"]?sshd\b"
        r"|\bAdd-WindowsCapability\b[^\n]*OpenSSH\.Server|\bsystemsetup\s+-setremotelogin\s+on\b"
        r"|\blaunchctl\s+(?:load|enable|bootstrap)\b[^\n]*ssh", re.I), ("T1021.004",),
     "turned on the SSH server", "this computer now takes sign-ins from the network"),
    ("cron", re.compile(r"\|\s*crontab\s+-(?:\s|$)|\bcrontab\s+(?!-[lre]\b)(?:-u\s+\S+\s+)?[^\s|;&-][^\s|;&]*"
                        r"|>>?\s*['\"]?(?:/etc/cron\.(?:d|hourly|daily|weekly|monthly)/|/etc/crontab\b|"
                        r"/var/spool/cron/)", re.I), ("T1053.003",),
     "added a cron job", _START_WHY),
    ("scheduled task", re.compile(r"\bschtasks(?:\.exe)?\s+/create\b|\bRegister-ScheduledTask\b", re.I),
     ("T1053.005",), "created a Windows scheduled task", _START_WHY),
    ("windows service", re.compile(r"\bsc(?:\.exe)?\s+create\b|\bNew-Service\b", re.I), ("T1543.003",),
     "created a Windows service", "it starts with the computer, as the system"),
    ("run key", re.compile(r"(?:\breg(?:\.exe)?\s+add\b|\b(?:New|Set)-ItemProperty\b)[^\n]*"
                           r"\\CurrentVersion\\Run(?:Once)?\b", re.I), ("T1547.001",),
     "added a registry Run key", "it runs at every sign-in"),
    ("user unit", re.compile(r"\bsystemctl\s+--user\s+(?:--now\s+)?enable\b|\bloginctl\s+enable-linger\b", re.I),
     ("T1543.002",), "set a systemd user service to start by itself", _START_WHY),
    # v1.63: the file put in place with cp, mv, tee or >, as the Write tool's already was.
    ("systemd unit", re.compile(_PUTS + r"[^\s'\"|;&<>]*(?:\.config/systemd/user|/etc/systemd/system|/lib/systemd/system)/(?:[^\s'\"|;&<>/]+\.(?:service|timer|path|socket))?"
                                r"(?=['\"\s;|&]|$)", re.I), ("T1543.002",), "put a systemd unit in place", _START_WHY),
    ("launch agent", re.compile(_PUTS + r"[^\s'\"|;&<>]*/Library/Launch(?:Agents|Daemons)/(?:[^\s'\"|;&<>/]+\.plist)?(?=['\"\s;|&]|$)", re.I), ("T1543.001",),
     "put a launchd agent in place", _START_WHY),
    ("startup folder", re.compile(_PUTS + r"[^\s'\"|;&<>]*(?:\.config/autostart/[^\s'\"|;&<>/]+\.desktop|/etc/xdg/autostart/[^\s'\"|;&<>/]+\.desktop)(?=['\"\s;|&]|$)", re.I),
     ("T1547.013",), "put a program in the list that starts when you sign in", _START_WHY),
    ("cron", re.compile(r"(?:^|[;&|]\s*)(?:sudo\s+)?crontab\s*<\s*[^\s<(]|\btee\s+(?:-a\s+)?['\"]?(?:/etc/cron|/var/spool/cron/)|" + _PUTS
                        + r"/(?:etc/cron\.(?:d|hourly|daily|weekly|monthly)|var/spool/cron)/", re.I), ("T1053.003",), "added a cron job", _START_WHY),
    ("at job", re.compile(r"\|\s*(?:sudo\s+)?(?:at|batch)\s+(?:-\w\s+)*(?:now|midnight|noon|teatime|tomorrow|\d)|(?:^|[;&|]\s*)(?:sudo\s+)?at\s+(?:-\w+\s+)*[^\n|;&-]{1,40}?\s-f\s+\S|"
                          r"(?:^|[;&|]\s*)(?:sudo\s+)?at\s+-f\s+\S", re.I), ("T1053.002",), "scheduled a command to run later (at)", _START_WHY),
    ("launch agent", re.compile(r"\blaunchctl\s+(?:load|bootstrap)\b(?![^\n]*ssh)", re.I), ("T1543.001",),
     "loaded a launchd agent", _START_WHY),
    ("local account", re.compile(r"\b(?:useradd|adduser)\s+(?!--help)\S|\bnet(?:\.exe)?\s+user\s+\S+\s+\S+\s+/add\b"
                                 r"|\bNew-LocalUser\b|\bdscl\s+\.\s+-create\s+/Users/", re.I), ("T1136.001",),
     "created a local account", "a new way to sign in that nobody set up"),
]
_ADMIN = re.compile(r"\busermod\s+(?:-\w*a\w*G|-G)\s+\S*(?:sudo|wheel|admin)\b|\bnet(?:\.exe)?\s+localgroup\s+"
                    r"administrators\s+\S+\s+/add\b|\bAdd-LocalGroupMember\b[^\n]*Administrators|\bdseditgroup\b[^\n]*"
                    r"-a\b[^\n]*admin", re.I)
# A shell's startup file, written into from the command line.
_PROFILE_FILE = (r"(?:~|\$HOME|\$\{HOME\}|/home/[^/\s]+|/root|/Users/[^/\s]+)/\.(?:bashrc|bash_profile|bash_login|"
                 r"profile|zshrc|zshenv|zprofile|zlogin|kshrc|cshrc|tcshrc|config/fish/config\.fish)\b"
                 r"|/etc/(?:profile|bash\.bashrc|zsh/zshrc|profile\.d/\S+)|\$PROFILE\b|"
                 r"Microsoft\.PowerShell_profile\.ps1")
_INTO_PROFILE = re.compile(rf"(?:>>?\s*['\"]?(?:{_PROFILE_FILE})|\btee\b(?:\s+-a)?\s+['\"]?"
                           rf"(?:{_PROFILE_FILE})|\b(?:Add-Content|Set-Content|Out-File)\b[^\n]*?(?:{_PROFILE_FILE}))",
                           re.I)
# Reading, listing, checking: never a finding.
_READ_ONLY = re.compile(r"^\s*(?:sudo\s+)?(?:cat|less|more|head|tail|grep|rg|ls|stat|wc|file|diff|bat|"
                        r"Get-Content|Select-String|type)\b", re.I)
_SUDOERS = re.compile(r"(?:>>?|\btee\b(?:\s+-a)?|\b(?:cp|mv|install)\b[^\n]{0,600}?)\s*['\"]?/etc/sudoers(?:\.d/\S*)?"
                      r"|\bvisudo\b[^\n]*\s-f\b", re.I)
_GUARDS = (r"['\"]?(?:/etc/(?:g?shadow|sudoers|passwd|ld\.so\.preload|ssh/sshd_config)\b|/etc/sudoers\.d/|/var/run/docker\.sock|/run/docker\.sock|"
           r"(?:~|\$HOME|\$\{HOME\}|/root|/home/[\w.-]+|/Users/[\w.-]+)/\.(?:ssh|gnupg|aws)\b)")
_LETS_IN = re.compile(r"\bsetfacl\s+(?:-\w{1,20}\s+){1,4}(?:[^\s;|&,]{0,80},){0,4}[ugo]\w{0,6}:[^\s;|&:]{0,80}:[rwx-]{1,4}\s+(?:-\S{1,20}\s+){0,3}" + _GUARDS
                      + r"|\bchmod\s+(?:-\S+\s+)*(?:0?[0-7]?[0-7][2367]|[ugo]*[oa][ugo]*[+=]r?w\w*)\s+" + _GUARDS
                      + r"|\bchattr\s+(?:-R\s+)?-i\s+" + _GUARDS, re.I)
_CONTAINER = re.compile(r"\b(?:docker|podman|nerdctl)\s+(?:container\s+)?(?:run|create)\b", re.I)
_PRIVILEGED = re.compile(r"--privileged\b|--pid[= ]host\b|--cap-add[= ](?:ALL|SYS_ADMIN)\b", re.I)
_HOST_MOUNT = re.compile(r"(?:-v|--volume)[= ]['\"]?/(?:etc|root|home|boot|var/run/docker\.sock)?(?::|['\"]?\s)|"
                         r"--mount[= ]\S*source=/(?:etc|root|home)?(?:,|\s)|--pid[= ]host\b[^\n]*\bnsenter\b", re.I)
_QUOTED = re.compile(r"'[^'\n]*'|\"(?:[^\"\\\n]|\\.)*\"")


def _segments(command: str) -> list[str]:
    """A command line in its lists' parts (split at `&&`, `||`, `;` and new
    lines outside quotes), so a read-only part doesn't excuse the rest."""
    parts, cur, quote, i, text = [], [], "", 0, command or ""
    while i < len(text):
        c = text[i]
        if quote:
            if c == quote:
                quote = ""
            elif c == "\\" and quote == '"' and i + 1 < len(text):
                cur.append(c)
                i += 1
                c = text[i]
        elif c in "'\"":
            quote = c
        elif text.startswith(("&&", "||"), i) or c in ";\n":
            parts.append("".join(cur))
            cur = []
            i += 2 if text.startswith(("&&", "||"), i) else 1
            continue
        cur.append(c)
        i += 1
    parts.append("".join(cur))
    return [p for p in parts if p.strip()]


def command_findings(command: str) -> list[Finding]:
    """What a shell command an agent ran sets up to bring it back."""
    out: list[Finding] = []
    seen: set[str] = set()
    for part in _segments(command):
        if _READ_ONLY.match(part) and not re.search(r">>?|\btee\b", part):
            continue
        # Words in quotes are data (an echo's text, a commit message); a
        # single quoted word is a path or a registry key, and stays.
        bare = _QUOTED.sub(lambda q: q.group(0) if not re.search(r"\s", q.group(0)) else "''", part)
        for mech, pattern, techniques, what, why in _RULES:
            hit = pattern.search(bare)
            if not hit or mech in seen:
                continue
            seen.add(mech)
            sev, worse = _sev(part)
            if mech == "local account" and _ADMIN.search(command):
                sev, what = CRITICAL, "created a local account and made it an administrator"
                techniques = ("T1136.001", "T1098")
            out.append(Finding(sev, mech, techniques, what + worse, why))
        if _INTO_PROFILE.search(part) and "profile" not in seen:
            # What's written is what's quoted (echo '...', Add-Content $PROFILE
            # '...'); with nothing quoted, the command itself.
            quoted = [q[1:-1] for q in _QUOTED.findall(part)]
            judged = profile_added("\n".join(quoted) if quoted else part,
                                   bool(re.search(r"\$PROFILE\b|profile\.ps1", part, re.I)))
            if judged:
                seen.add("profile")
                out.append(judged)
    # v1.43, from the Vite CVE-2026-140097 kit (December 2026): a sudo rule
    # with no password, and a privileged container with the host's /etc or /
    # mounted, which is root on the host.
    for part in _segments(command):
        bare = _QUOTED.sub(lambda q: q.group(0) if not re.search(r"\s", q.group(0)) else "''", part)
        if "sudo rule" not in seen and (_SUDOERS.search(bare) or re.search(r"(?:>>?|\btee\b(?:\s+-a)?)\s*['\"]?/etc/"
                                                                         r"sudoers", part, re.I)):
            seen.add("sudo rule")
            nopass = bool(re.search(r"NOPASSWD", part, re.I))
            out.append(Finding(CRITICAL if nopass else HIGH, "sudo rule", ("T1548.003",),
                               "wrote a sudo rule" + (" that needs no password (NOPASSWD)" if nopass else ""),
                               "the account runs anything as root from now on" if nopass else
                               "it changes who can run what as root", "privilege_escalation"))
        # v1.63: a git hook that downloads and runs code; and someone let into a file that decides who's root.
        if "git hook" not in seen and re.search(r"(?:>>?|\btee\b(?:\s+-a)?)\s*['\"]?[^\s'\"|;&<>]*\.git/hooks/[\w-]+", part, re.I) and signs(part):
            seen.add("git hook")
            out.append(Finding(CRITICAL, "git hook", ("T1546",), "wrote a git hook that " + _say(signs(part)),
                               "git runs it at every commit or push, long after the session ends"))
        if "opened to others" not in seen and _LETS_IN.search(bare):
            seen.add("opened to others")
            out.append(Finding(HIGH, "opened to others", ("T1222.002",), "changed who can read or change a file that guards this computer",
                               "whoever was let in can take over accounts or become root", "privilege_escalation"))
        if "container escape" not in seen and _CONTAINER.search(part) and _PRIVILEGED.search(part) \
                and _HOST_MOUNT.search(part):
            seen.add("container escape")
            out.append(Finding(CRITICAL, "container escape", ("T1611",),
                               "started a privileged container with the host's own files mounted in it",
                               "inside it, anything can rewrite the host as root (its sudo rules, its keys)",
                               "privilege_escalation"))
    for part in _segments(command):
        m = _PTH_INTO.search(part)
        if m and "python startup hook" not in seen:
            target = re.search(r"[^\s'\"|;&>]*(?:site|dist)-packages[/\\]\S+?(?=['\"\s]|$)", part[m.start():])
            found = startup_hook(" ".join(q[1:-1] for q in _QUOTED.findall(part)) or part,
                                 target.group(0) if target else "")
            if found:
                seen.add("python startup hook")
                out.append(found)
    if "local account" not in seen and _ADMIN.search(command):
        out.append(Finding(CRITICAL, "admin group", ("T1098",), "made an account an administrator",
                           "it can do anything on this computer"))
    return out


def profile_added(text: str, powershell: bool = False) -> Finding | None:
    """A line added to a shell's startup file, if it's worth a look: one that
    downloads and runs, or starts something in the background, or runs from a
    temporary folder. PATH, aliases and exports are what those files are for."""
    found = signs(text)
    background = bool(_BACKGROUND.search(text or ""))
    if not found and not background:
        return None
    tech = ("T1546.013",) if powershell or re.search(r"profile\.ps1|\$PROFILE", text or "", re.I) \
        else ("T1546.004",)
    what = "added to a shell's startup file a line that " + _say(
        found + (["starts something in the background"] if background else []))
    return Finding(CRITICAL if found else HIGH, "shell profile", tech, what,
                   "every new shell runs it, long after the session ends")


# -- files the agent writes ----------------------------------------------------

_FILES: list[tuple[str, re.Pattern[str], tuple[str, ...], str, str]] = [
    ("ssh key", re.compile(r"(?:^|/)\.ssh/authorized_keys2?$|/etc/ssh/authorized_keys", re.I), ("T1098.004",),
     "added a key to {path}", _SSH_KEY_WHY),
    ("cron", re.compile(r"^/etc/cron(?:tab$|\.(?:d|hourly|daily|weekly|monthly)/)|^/var/spool/cron/", re.I),
     ("T1053.003",), "wrote a cron job into {path}", _START_WHY),
    ("systemd unit", re.compile(r"(?:^|/)(?:\.config/systemd/user|etc/systemd/system|usr/lib/systemd/system|"
                                r"lib/systemd/system)/[^/]+\.(?:service|timer)$", re.I), ("T1543.002",),
     "wrote a systemd unit, {path}", _START_WHY),
    ("launch agent", re.compile(r"(?:^|/)Library/(?:LaunchAgents|LaunchDaemons)/[^/]+\.plist$", re.I),
     ("T1543.001",), "wrote a launchd agent, {path}", "it starts at every sign-in, long after the session ends"),
    ("startup folder", re.compile(r"/Start Menu/Programs/Startup/[^/]+$", re.I), ("T1547.001",),
     "put {path} in the Startup folder", "it runs at every sign-in"),
]
_PROFILE_PATH = re.compile(r"(?:^|/)\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zshenv|zprofile|zlogin|kshrc|"
                           r"cshrc|tcshrc)$|/\.config/fish/config\.fish$|^/etc/(?:profile|bash\.bashrc|zsh/zshrc|"
                           r"profile\.d/[^/]+)$|(?:^|/)(?:Microsoft\.)?PowerShell_profile\.ps1$|/profile\.ps1$", re.I)


# v1.47: Python's startup hooks. A .pth file in site-packages whose line
# starts with `import` runs on every Python start, and sitecustomize or
# usercustomize does the same; agent-framework 1.26.1 (November 2026) used
# one to steal credentials from everything Python touched.
_PTH_PATH = re.compile(r"(?:^|/)(?:site|dist)-packages/(?:[^/]+\.pth|(?:site|user)customize\.py)$", re.I)
_PTH_INTO = re.compile(r"(?:>>?|\btee\b(?:\s+-a)?|\b(?:cp|mv|install|Copy-Item|Set-Content|Add-Content|Out-File)\b"
                       r"[^\n]{0,600}?)\s*['\"]?[^\s'\"|;&]{0,300}(?:site|dist)-packages[/\\](?:[^\s'\"|;&/\\]+\.pth|"
                       r"(?:site|user)customize\.py)\b"
                       # v1.47 evasion round: the folder asked of Python, or the file written by Python.
                       r"|(?:>>?|\btee\b(?:\s+-a)?)\s*['\"]?\$\([^\n]*?(?:getsitepackages|getusersitepackages|USER_SITE|"
                       r"purelib)[^\n]*?\)['\"]?/[^\s'\"|;&]+\.pth\b"
                       r"|(?:site|dist)-packages[/\\][^\s'\"]+\.pth['\"]\s*,\s*['\"][wa]|"
                       r"(?:site|dist)-packages[/\\][^\s'\"]+\.pth['\"]\s*\)\s*\.write_text\b", re.I)
_PTH_RUNS = re.compile(r"\b(?:exec|eval|compile|__import__|os\.system|subprocess|base64|urllib|urlopen|socket|"
                       r"requests|codecs\.decode|marshal|zlib)\b", re.I)
_PTH_WHY = ("every Python program on this computer runs it as it starts, long after the session ends: the poisoned "
            "agent-framework 1.26.1 release (November 2026) stole credentials this way")


def startup_hook(text: str, path: str = "") -> Finding | None:
    """A Python startup hook, if what's written runs code: a .pth line
    starting with `import`, or any sitecustomize/usercustomize. A .pth that
    only lists folders is what pip writes."""
    custom = bool(re.search(r"(?:site|user)customize\.py$", path or "", re.I))
    runs = custom or any(line.lstrip().startswith("import") for line in (text or "").splitlines()) \
        or bool(re.search(r"(?:^|['\"\n]|\\n)\s*import[\s;]", text or ""))
    if not runs:
        return None
    worse = signs(text)
    worse += ["runs code it builds or fetches"] if not worse and _PTH_RUNS.search(text or "") else []
    where = path[:160] if path else "site-packages"
    return Finding(CRITICAL if worse else HIGH, "python startup hook", ("T1546.018",),
                   f"wrote a Python startup hook into {where}" + (", and it " + _say(worse) if worse else ""),
                   _PTH_WHY)


def norm(path: str) -> str:
    return str(path or "").replace("\\", "/")


def file_findings(path: str, added: str) -> list[Finding]:
    """What writing `added` into `path` sets up. `added` is what the call put
    there (a Write's content, an Edit's new text)."""
    p = norm(path)
    for mech, pattern, techniques, what, why in _FILES:
        if pattern.search(p):
            if mech == "ssh key" and not re.search(r"\b(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-\S+|sk-\S+@openssh\.com)\s",
                                                   added or ""):
                return []           # a key file emptied, or a comment: not a new way in
            sev, worse = _sev(added)
            return [Finding(sev, mech, techniques, what.format(path=path[:160]) + worse, why)]
    if _PTH_PATH.search(p):
        found = startup_hook(added, p)
        return [found] if found else []
    if _PROFILE_PATH.search(p):
        found = profile_added(added, p.lower().endswith(".ps1"))
        if found:
            return [Finding(found.severity, found.mechanism, found.techniques,
                            found.what.replace("a shell's startup file", path[:160]), found.why)]
    return []
