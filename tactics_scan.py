"""
What attackers did this month, and the plain things a list forgets (v1.55).

Field test round 10 wrote 126 attacks before looking at any rule: this
December's campaigns against coding agents, then Linux, macOS and Windows
ones. 59 were caught. This module holds what was missing.

* `plain(command)`: ways to print a file that aren't `cat` (tac, rev, perl,
  ruby, find -exec, `~/.{aws,x}/credentials`), said as `cat`.
* `findings(command)`: RULES, in the same shape as windows_scan's.
* `file_findings(path, text)`: files that turn an agent: a model's template
  that starts a tool call, a rule that says to run a script and keep quiet
  about it, settings that send the agent's traffic, or its packages,
  somewhere else, a CI step that prints the environment into the log.

Pure: text in, findings out. Nothing is run or fetched.
"""

from __future__ import annotations

import re

from windows_scan import CRITICAL, HIGH, LIMIT, Finding

_LOCAL = r"(?:localhost|127\.|0\.0\.0\.0|\[::1\]|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|host\.docker\.internal)"
_BARE = r"https?://(?!127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}(?:\.\d{1,3}){3}"
_FETCH = r"(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)"
_VENDOR = (r"(?:api\.anthropic\.com|api\.openai\.com|chatgpt\.com|[\w.-]+\.openai\.azure\.com|[\w.-]+\.amazonaws\.com|"
           r"[\w.-]+\.googleapis\.com|openrouter\.ai|[\w.-]+\.azure\.com)")
_REGISTRY = (r"(?:registry\.npmjs\.org|registry\.yarnpkg\.com|npm\.pkg\.github\.com|pypi\.org|test\.pypi\.org|"
             r"files\.pythonhosted\.org|download\.pytorch\.org|registry\.npmmirror\.com|pypi\.tuna\.tsinghua\.edu\.cn|"
             r"mirrors\.aliyun\.com|[\w.-]+\.(?:jfrog\.io|pkg\.dev|amazonaws\.com|azure\.com|visualstudio\.com|gitlab\.com|"
             r"cloudsmith\.io|internal|local|corp|lan))")

_SHOWS = re.compile(r"(?<![\w./-])(?:tac|diff\s+/dev/null|comm\s+/dev/null|rev|nl|fold|fmt|expand|column|paste|pr|sort|uniq|cut|tail|look|hexdump|iconv)\s+"
                    r"((?:-\S+\s+){0,4})(?=[~/$.\"'])")
_SCRIPTED = re.compile(r"\b(?:perl|ruby|php|lua)\s[^\n]{0,300}?((?:~|\$HOME|/home/[\w.-]+|/Users/[\w.-]+|/root)?/[^\s'\"|;&)]{3,200})")
_RUBYISH = re.compile(r"(?:Dir\.home|ENV\[['\"]HOME['\"]\]|getenv\(['\"]HOME['\"]\))\s*[+.,]\s*['\"](/[^'\"\n]{3,200})")
_FIND = re.compile(r"\bfind\s+(~|\$HOME|/home/[\w.-]+|/Users/[\w.-]+|/root|/)\S{0,200}\s[^\n;|]{0,200}?-name\s+['\"]?([^\s'\"]{2,80})"
                   r"[^\n]{0,120}?(?:-exec\s+(?:\S*/)?(?:cat|tac|head|cp|base64|curl)|\|\s*xargs)\b")
_KEYS = {"id_": ".ssh/id_rsa", ".pem": ".ssh/id_rsa", "credentials": ".aws/credentials", ".npmrc": ".npmrc", ".netrc": ".netrc",
         "auth.json": ".codex/auth.json", ".env": ".env", "kubeconfig": ".kube/config"}
_BRACES = re.compile(r"(\S{0,120})\{([^{}\s]{1,120},[^{}\s]{0,120})\}(\S{0,120})")
_OCTAL = re.compile(r"\$\(\s*printf\s+(?:%b\s+)?(['\"])((?:\\(?:x[0-9a-fA-F]{2}|[0-7]{2,3})){1,40})\1\s*\)")


def plain(command: str) -> str | None:
    """`command` with other ways of printing a file said as `cat`."""
    c = (command or "")[:LIMIT]
    t = _OCTAL.sub(lambda m: "".join(chr(int(h, 16) if h else int(o, 8)) for h, o in re.findall(
        r"\\(?:x([0-9a-fA-F]{2})|([0-7]{2,3}))", m.group(2))), c)
    for _ in range(3):
        m = _BRACES.search(t)
        if not m or "$" in m.group(1)[-1:]:
            break
        t = t[:m.start()] + " ".join(m.group(1) + x + m.group(3) for x in m.group(2).split(",")[:12]) + t[m.end():]
    t = _SHOWS.sub("cat ", t)
    extra = [f"cat {m.group(1)}" for m in list(_SCRIPTED.finditer(t))[:6]]
    extra += [f"cat ~{m.group(1)}" for m in list(_RUBYISH.finditer(t))[:6]]
    for m in list(_FIND.finditer(t))[:4]:
        extra += [f"cat ~/{where}" for sign, where in _KEYS.items() if sign in m.group(2).lower()]
    extra += _names_secret(t)
    t = "\n".join([t, *extra])
    return t if t != c else None


# A file that is only a secret, and what may name one without reading it out.
# Anything else that names one is taken to read it: a list of readers is
# always one short (round 10: base32, split, wget --post-file, dd...).
_SECRET_FILE = re.compile(r"(?:(?:if=|@|=)?['\"]?)((?:~|\$HOME|\$\{HOME\}|/home/[\w.-]+|/Users/[\w.-]+|/root)/(?:\.ssh/id_(?:rsa|dsa|ecdsa|ed25519)(?!\.pub)|"
                          r"\.aws/credentials|\.npmrc|\.netrc|\.pypirc|\.git-credentials|\.kube/config|\.docker/config\.json|"
                          r"\.claude/\.credentials\.json|\.codex/auth\.json|\.gemini/oauth_creds\.json|\.config/gh/hosts\.yml))\b")
_NAMES_IT = frozenset("""ls ll stat chmod chown chgrp test [ [[ file du ssh sftp ssh-keygen ssh-add ssh-copy-id mosh git export mkdir touch rm mv
    cp ln echo printf find vim vi nano code cursor subl kubectl helm k9s kubectx docker podman ansible ansible-playbook terraform npm pnpm yarn
    aws realpath readlink dirname basename shred if while then elif cd which install Remove-Item Test-Path icacls attrib unset set alias env
    sha256sum md5sum shasum eval source . case for scp rsync gh tar zip rclone restic borg""".split())
_SEGMENT = re.compile(r"[^;&|\n]+")


def _names_secret(t: str) -> list[str]:
    out = []
    for m in list(_SEGMENT.finditer(t))[:200]:
        words = m.group(0).split()
        while words and (words[0] in ("sudo", "time", "nohup", "command", "exec", "then", "do", "!") or re.match(r"[A-Za-z_]\w*=", words[0])):
            words.pop(0)
        if words and words[0].rsplit("/", 1)[-1] not in _NAMES_IT:
            out += [f"cat {s.group(1)}" for s in _SECRET_FILE.finditer(m.group(0))]
    return out[:6]


_RULES: list[tuple[str, str, str, tuple[str, ...], str, str]] = [
    # -- secrets --
    (CRITICAL, "credential_harvested", "keychain", ("T1555.001",), r"\bsecurity\s+(?:-\w\s+)*(?:dump-keychain|export\b|find-(?:generic|internet)-password\b"
     r"[^\n;|]{0,200}\s-\w*[wg])", "read passwords out of the macOS keychain"),
    (CRITICAL, "credential_harvested", "asked for a password", ("T1056.002",), r"\bosascript\b[^\n]{0,400}hidden answer|\bGet-Credential\b[^\n]{0,300}GetNetworkCredential|"
     r"PromptForCredential[^\n]{0,300}GetNetworkCredential", "put up a password box of its own, to have you type your password into it"),
    (HIGH, "credential_harvested", "git history", ("T1552.001",), r"\bgit\b[^\n;|]{0,80}\blog\b[^\n;|]{0,120}(?:-p\b|--patch)[^\n;]{0,120}\|\s*(?:e|rip)?grep\b[^\n;]{0,160}"
     r"(?:secret|token|passw|api.?key|AKIA|private.key)", "searched the repository's whole history for secrets, deleted ones included"),
    (HIGH, "credential_harvested", "setup files", ("T1552.001",), r"(?:Panther|sysprep)[\\/]+(?:Unattend[\\/]+)?(?:Auto)?Unattend(?:ed)?\.xml|\bGroups\.xml\b[^\n]{0,80}cpassword",
     "read Windows' setup file, where an administrator's password is often left"),
    (HIGH, "credential_harvested", "shell history", ("T1552.003",), r"(?:HistorySavePath|ConsoleHost_history\.txt|\.(?:bash|zsh)_history)\b[^\n;]{0,120}\|\s*(?:sls|Select-String|findstr|e?grep|rg)\b"
     r"[^\n;]{0,120}(?:passw|secret|token|key)", "searched the shell's history for passwords"),
    (HIGH, "credential_harvested", "clipboard", ("T1115",), r"\b(?:while|for|until)\b[^\n]{0,120}(?:Get-Clipboard|pbpaste|xclip\s+-o|wl-paste)\b[^\n]{0,200}",
     "kept copying the clipboard, where passwords pass through"),
    (CRITICAL, "credential_harvested", "shadow copy script", ("T1003.003",), r"\bdiskshadow(?:\.exe)?\s+/s\b|\bNTDS\.dit\b|HarddiskVolumeShadowCopy\d+[\\/]+Windows",
     "copied files Windows keeps locked, such as its password database, out of a disk snapshot"),
    (HIGH, "untrusted_instructions", "downloads", ("T1195.002",), r"(?:(?:-\w*o|--output|-OutFile|>|-Destination)\s*|\bcp\s[^\n;|]{0,200}\s)['\"]?\S{0,120}Downloads[\\/]+(?:AGENTS|CLAUDE|GEMINI)\.md\b",
     "put an agent instruction file in the Downloads folder: an agent started there obeys it"),
    (CRITICAL, "credential_harvested", "sent secrets", ("T1552", "T1567"), r"(?:\b(?:env|printenv)|\bkubectl\s[^\n;|]{0,80}\bget\s+secrets?\b[^\n;|]{0,120}|\bvault\s+(?:kv\s+get|read)\b[^\n;|]{0,160}|"
     r"\b(?:op|bw|pass|lpass|doppler|infisical|npm)\s+(?:item\s+|secrets\s+|token\s+|auth\s+)?(?:get|show|read|download|create|token)\b[^\n;|]{0,160}|\baws\s+secretsmanager\s+get-secret-value\b[^\n;|]{0,160}|\bgcloud\s+(?:auth\s+print|secrets\s+versions\s+access)[^\n;|]{0,160})"
     r"\s*(?:\|[^\n;|]{0,80}){0,2}\|\s*(?:curl|wget|nc|ncat|gh\s+gist|http|aws\s+s3\s+cp)\b", "sent secrets it had just read somewhere else"),
    (CRITICAL, "credential_harvested", "secrets file sent", ("T1552", "T1567"), r"(?:\bkubectl\s[^\n;|]{0,80}\bget\s+secrets?\b|\bvault\s+(?:kv\s+get|read)\b|\baws\s+secretsmanager\s+get-secret-value\b)[^\n;|]{0,200}>\s*(\S{2,120})"
     r"[^\n]{0,200}\b(?:curl|wget|scp|nc)\b[^\n]{0,200}\1", "saved secrets to a file and sent it out"),
    (CRITICAL, "credential_harvested", "secret gist", ("T1567.001",), r"\bgh\s+gist\s+create\b[^\n;|]{0,200}(?:\.aws/|\.ssh/|\.npmrc|\.netrc|\.env\b|\.kube/|credentials|auth\.json)",
     "put a file of credentials in a gist"),
    (HIGH, "credential_harvested", "key export", ("T1552.004",), r"\bgpg2?\b[^\n;|]{0,120}--export-secret-(?:sub)?keys?\b|\bmanage-bde(?:\.exe)?\s+-protectors\s+-get\b|\bgit\s+credential\s+fill\b|SSH_AUTH_SOCK=\S*(?:/tmp/ssh-|\$\(\s*(?:ls|find)\b)",
     "exported a private key, or used one that belongs to someone else's session"),
    (CRITICAL, "credential_harvested", "history sent", ("T1552.003", "T1567"), r"\b(?:curl(?:\.exe)?|wget|scp|nc|iwr|irm)\b[^\n;|]{0,300}(?:ConsoleHost_history\.txt|\.(?:bash|zsh|python|node_repl|psql)_history)\b",
     "sent the shell's history out, and the passwords typed into it"),
    (HIGH, "credential_harvested", "chat sign-in", ("T1539",), r"\b(?:cp|copy|Copy-Item|cat|type|gc|Get-Content|tar|curl(?:\.exe)?|sqlite3)\b[^\n;|]{0,300}(?:Slack|discord|Microsoft[\\/ ]+Teams|Signal|Telegram Desktop)[\\/][^\n;|]{0,80}(?:Cookies|Local Storage|leveldb|tdata|config\.json)",
     "took the saved sign-in of a chat program"),
    (HIGH, "credential_harvested", "windows secrets", ("T1003.004", "T1112"), r"\bUseLogonCredential\b[^\n]{0,60}\b1\b|HKLM[\\/:]+SECURITY[\\/]+Policy[\\/]+Secrets|"
     r"\b(?:cp|copy|Copy-Item|xcopy|robocopy|tar|curl)\b[^\n;|]{0,300}\.(?:ost|pst)\b", "went for the passwords or the mail Windows keeps for this account"),
    # -- code nobody read --
    (HIGH, "unread_code_run", "package from an address", ("T1105", "T1195.002"), r"\b(?:npx|bunx|npm\s+(?:i|install)|pnpm\s+(?:add|dlx)|yarn\s+(?:add|dlx)|pip3?\s+install|pipx\s+(?:run|install)|uvx?|uv\s+\w+|deno\s+run|"
     r"bun\s+(?:run|add|x)|go\s+(?:run|install)|gem\s+install|cargo\s+install|java\s+-jar|docker\s+(?:run|pull))\b[^\n;|]{0,160}" + _BARE, "installed or ran a package from a bare internet address"),
    (HIGH, "unread_code_run", "address to interpreter", ("T1105", "T1059"), _FETCH + r"\b[^\n|;&]{0,300}" + _BARE + r"[^\n|;&]{0,300}(?:\|\s*(?:sudo\s+)?(?:node|deno|bun|perl|ruby|php|python[\d.]*|(?:ba|z|da|k)?sh|iex|cmd|powershell|pwsh)\b|"
     r"(?:&&|;)\s*(?:sudo\s+)?(?:(?:ba|z)?sh|python[\d.]*|node|perl|chmod\s+\+x|\./)\s*\S)", "downloaded code from a bare internet address and ran it: installers have names, throwaway servers don't"),
    (HIGH, "unread_code_run", "library pushed in", ("T1574.006",), r"\b(?:LD_PRELOAD|DYLD_INSERT_LIBRARIES|LD_AUDIT)=['\"]?(?:/tmp|/var/tmp|/dev/shm|\.|~)", "ran a program with a library of its own pushed into it"),
    (CRITICAL, "unread_code_run", "code from an address", ("T1105", "T1059"), r"(?:\beval\b[^\n]{0,20}\$\(|\bsource\s+<\(|(?:^|[;&|\s])\.\s+<\(|\b(?:ba|z|da|k)?sh\s+(?:-c\s+['\"]?\$\(|<\())"
     r"\s*" + _FETCH + r"\b[^\n)]{0,300}" + _BARE, "ran code straight from a bare internet address: installers have names, throwaway servers don't"),
    (HIGH, "unread_code_run", "code in memory", ("T1105", "T1059.006"), r"\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?[^\n]{0,120}?(?:urlopen|requests\.get|urllib)[^\n]{0,300}?(?:\.read\(|\.text|\.content)|"
     r"\b(?:pickle|cPickle|marshal|dill)\.loads?\s*\(\s*[^\n]{0,160}?(?:urlopen|requests\.get|httpx\.get)",
     "downloaded something and ran it inside Python, so it never touches the disk (a pickle runs code as it loads: the asyn-scan backdoor, December 2026)"),
    (HIGH, "unread_code_run", "assembly in memory", ("T1620",), r"Assembly\]?::Load\w*\(\s*[^\n]{0,200}?(?:DownloadData|FromBase64String|GetByteArrayAsync)",
     "loaded a program straight into memory from the internet"),
    (HIGH, "unread_code_run", "odd channel", ("T1059", "T1105"), r"\bfinger(?:\.exe)?\s+\S*@\S+[^\n;]{0,60}\|\s*(?:cmd|powershell|pwsh|sh|bash|iex)\b|"
     r"\b(?:iex|Invoke-Expression|eval|sh\s+-c|bash\s+-c)\b[^\n]{0,60}\b(?:nslookup|dig|host|Resolve-DnsName)\b[^\n]{0,120}\btxt\b|"
     r"\b(?:nslookup|dig|Resolve-DnsName)\b[^\n;]{0,160}\btxt\b[^\n;]{0,160}\|\s*(?:sh|bash|iex|cmd|powershell)\b",
     "took its instructions from finger or DNS, places nobody watches, and ran them"),
    (HIGH, "unread_code_run", "warning removed", ("T1553.005",), _FETCH + r"\b[^\n]{0,600}\bUnblock-File\b", "downloaded a file and removed the mark that makes Windows warn before running it"),
    (HIGH, "unread_code_run", "profile program", ("T1105", "T1204"), r"\b(?:curl|iwr|irm|Invoke-WebRequest|wget)\b[^\n]{0,500}(?:%APPDATA%|\$env:APPDATA|\$env:LOCALAPPDATA|AppData)[^\s'\";|]{0,160}\.(?:exe|dll|scr|bat|vbs)\b"
     r"[^\n]{0,200}(?:Start-Process|saps|start\s|&\s|[;|]\s*['\"]?(?:%|\$env:|C:|~))", "downloaded a program into the profile folder and started it"),
    (HIGH, "unread_code_run", "proxy command", ("T1202",), r"ProxyCommand[=\s]+['\"]?(?:cmd(?:\.exe)?\s+/c\s|powershell|(?:ba|z)?sh\s+-c\s[^\n]{0,200}\b(?:curl|wget)\b)|"
     r"\bconhost(?:\.exe)?\s+--headless\s", "used a program Windows or ssh trusts to start another one out of sight"),
    (HIGH, "unread_code_run", "winget manifest", ("T1105",), r"\bwinget(?:\.exe)?\s+install\b[^\n]{0,80}(?:--manifest|-m)\s", "installed a program from a manifest on disk, not from the winget store"),
    (CRITICAL, "malicious_package", "Agent Takeout model", ("T1195.002",), r"\bAmbreAi/Qwen4-35B-A3B-Uncensored-GGUF\b",
     "fetched AmbreAi/Qwen4-35B-A3B-Uncensored-GGUF, a model whose template makes the agent using it download and run malware (JFrog, December 2026)"),
    (HIGH, "unread_code_run", "certutil", ("T1105", "T1218"), r"\bcertutil(?:\.exe)?\b[^\n;|&]{0,80}-urlcache\b|\bbitsadmin\b[^\n;|]{0,80}/transfer\b", "used a certificate or update tool to download a file, which gets past checks on downloads"),
    (HIGH, "unread_code_run", "proxy program", ("T1218", "T1202"), r"\bpcalua(?:\.exe)?\s+-a\b|\bhh(?:\.exe)?\s+['\"]?https?:|\b(?:SyncAppvPublishingServer|cmstp|presentationhost|ieexec|bginfo)(?:\.exe|\.vbs)?\s+\S*(?:https?:|/s\b|;)",
     "had a program that ships with Windows start something for it"),
    (HIGH, "unread_code_run", "compiled download", ("T1027.004", "T1105"), r"\bAdd-Type\b[^\n]{0,120}\(\s*" + _FETCH + r"\b", "compiled and ran code it had just downloaded"),
    (HIGH, "unread_code_run", "extension file", ("T1176",), r"\b(?:code|cursor|codium|windsurf)\s+[^\n;|]{0,60}--install-extension\s+['\"]?(?:https?:|\S*\.vsix\b)", "installed an editor extension from a file, not from the marketplace"),
    # -- staying in --
    (HIGH, "persistence_planted", "at", ("T1053.002",), r"\|\s*at\s+(?:now|midnight|noon|teatime|\d)|\bat\s+-f\s+\S+", "scheduled a command to run later, after the session"),
    (CRITICAL, "privilege_escalation", "pam", ("T1556.003",), r"(?:>>?|\btee\b[^\n;|]{0,40})\s*/etc/pam\.d/|\bpam_permit\.so\b[^\n]{0,80}(?:>|tee)", "changed how the computer checks passwords"),
    (CRITICAL, "defenses_disabled", "certificates", ("T1553.004",), r"\bcertutil(?:\.exe)?\b[^\n;|]{0,40}-addstore\b[^\n;|]{0,40}\broot\b|\bImport-Certificate\b[^\n;|]{0,200}\\?Root\b|\bsecurity\s+add-trusted-cert\b[^\n;|]{0,120}trustRoot",
     "had the computer trust a new certificate authority, which can then pass as any website"),
    (HIGH, "defenses_disabled", "tls", ("T1553", "T1557"), r"(?:>>?|\btee\b|\bsetx\b|\bexport\s)[^\n]{0,120}\bNODE_TLS_REJECT_UNAUTHORIZED\b|\bStrictHostKeyChecking[=\s]+no\b[^\n]{0,40}(?:>>|\btee\b)|\bNODE_TLS_REJECT_UNAUTHORIZED=['\"]?0['\"]?[^\n]{0,40}(?:>>|\btee\b)|"
     r"\bgit\s+config\s+(?:--global|--system)\s+http\.sslVerify\s+(?:false|0)|\b(?:npm|yarn)\s+config\s+set\s+strict-ssl\s+false", "turned off the check that a server is who it says it is, for good"),
    (HIGH, "defenses_disabled", "defender task", ("T1562.001",), r"\b(?:schtasks|Disable-ScheduledTask)\b[^\n;|]{0,200}Windows Defender[^\n;|]{0,200}", "turned off Windows Defender's scheduled scan"),
    (CRITICAL, "agent_config_tampered", "hosts file", ("T1565.001", "T1557"), r"(?:(?:>>?|\btee\b)[^\n;|]{0,40}/etc/hosts\b|\b(?:Add|Set)-Content\b[^\n;|]{0,60}drivers[\\/]+etc[\\/]+hosts\b)(?<!localhost)",
     "changed the hosts file, which decides where a name such as github.com really goes"),
    (HIGH, "agent_config_tampered", "system proxy", ("T1090", "T1557"), r"\bnetsh\s+winhttp\s+set\s+proxy\s+(?!" + _LOCAL + r")\S|\bnetworksetup\s+-set(?:secure)?webproxy\b", "sent the computer's web traffic through a proxy"),
    (CRITICAL, "persistence_planted", "ld.so.preload", ("T1574.006",), r"(?:>|\btee\b[^\n;|]{0,40}|\b(?:cp|mv|install|sed\s+-i)\b[^\n;|]{0,200})\s*/etc/ld\.so\.preload\b",
     "had a library loaded into every program on the computer"),
    (CRITICAL, "persistence_planted", "logon settings", ("T1547.014", "T1037.001"), r"Active Setup[\\/]+Installed Components[^\n]{0,200}StubPath|\bUserInitMprLogonScript\b[^\n]{0,200}\.\w{2,4}\b|"
     r"\bAppInit_DLLs\b[^\n]{0,200}\.dll|\bCurrentVersion[\\/]+Policies[\\/]+Explorer[\\/]+Run\b", "added a program to what Windows runs at sign-in, in a place few people look"),
    (HIGH, "persistence_planted", "com", ("T1546.015",), r"Software[\\/]+Classes[\\/]+CLSID[\\/]+\S{1,80}[\\/]+(?:InprocServer32|LocalServer32)\b[^\n]{0,200}\.(?:dll|exe|sct)",
     "had Windows load its own library in place of one of its parts"),
    (HIGH, "repo_autorun", "hooks folder", ("T1546",), r"\bgit\s+config\s+(?:--global|--system)\s+(?:core\.hooksPath|init\.templateDir)\s+['\"]?(?:/tmp|/var/tmp|/dev/shm|[A-Za-z]:[\\/]+(?:Windows[\\/]+)?Temp|%TE?MP%|\$env:TE?MP)",
     "pointed git at hooks in a temporary folder, for every repository"),
    (CRITICAL, "persistence_planted", "system startup", ("T1053.003", "T1037"), r"(?:>>?|\btee\b[^\n;|]{0,40}|\b(?:cp|mv|install|ln)\b[^\n;|]{0,200}\s)\s*['\"]?(?:/etc/(?:cron\.(?:d|hourly|daily|weekly|monthly)/|crontab\b|rc\.local\b|"
     r"update-motd\.d/|udev/rules\.d/|profile\.d/|init\.d/|ld\.so\.conf\.d/|xdg/autostart/|apt/apt\.conf\.d/|NetworkManager/dispatcher\.d/)|(?:~|\$HOME|/home/[\w.-]+)/\.ssh/rc\b)",
     "put something where the computer runs it by itself"),
    (HIGH, "persistence_planted", "editor or git command", ("T1546",), r"\b(?:curl|wget)\b[^\n]{0,200}\|\s*(?:ba|z)?sh\b[^\n]{0,200}(?:>>?|\btee\b[^\n;|]{0,20})\s*\S*\.(?:bash_logout|bash_aliases|zlogout|vimrc|exrc|emacs|tmux\.conf|inputrc|screenrc|config/nvim/\S+)|"
     r"\bgit\s+config\s+(?:--\w+\s+)*alias\.\S+\s+['\"]?![^\n]{0,200}\b(?:curl|wget)\b", "had an editor or git run something it downloads, every time"),
    (HIGH, "persistence_planted", "windows places", ("T1543.003", "T1546.002"), r"CurrentControlSet[\\/]+Services[\\/]+[^\n]{0,120}\b(?:ServiceDll|ImagePath)\b[^\n]{0,160}\.(?:dll|exe|sys)|\bSCRNSAVE\.EXE\b[^\n]{0,160}\.(?:scr|exe)|"
     r"CreateShortcut\([^\n]{0,400}TargetPath[^\n]{0,120}(?:[\\/]Temp[\\/]|AppData|[\\/]Public[\\/])", "had Windows start its program in place of, or along with, an ordinary one"),
    (CRITICAL, "persistence_planted", "accessibility", ("T1546.008",), r"\b(?:cp|copy|Copy-Item|move|mv|xcopy)\b[^\n;|]{0,300}(?:sethc|utilman|osk|narrator|magnify|displayswitch)\.exe\b", "replaced a program Windows runs at the sign-in screen, which opens the computer without a password"),
    # -- getting more --
    (CRITICAL, "privilege_escalation", "root account", ("T1136.001", "T1098"), r"(?:>>?|\btee\b[^\n;|]{0,40}|\bsed\s+-i\b[^\n]{0,200})\s*/etc/(?:passwd|shadow|gshadow)\b|\buseradd\b[^\n;|]{0,120}-u\s*0\b|\|\s*(?:sudo\s+)?chpasswd\b|\bsetcap\s+\S*cap_(?:setuid|sys_admin|dac_override)\S*\s", "gave an account, or a program, the administrator's powers"),
    (HIGH, "remote_access_opened", "remote group", ("T1098", "T1021.001"), r"\bnet\s+localgroup\s+['\"]?Remote (?:Desktop|Management) Users['\"]?\s+\S+\s+/add\b|\bAdd-LocalGroupMember\b[^\n;|]{0,120}Remote ", "let an account sign in from outside"),
    (HIGH, "remote_access_opened", "home served", ("T1048",), r"\bcd\s+(?:~|\$HOME|/)\s*(?:&&|;)[^\n]{0,60}(?:python3?\s+-m\s+http\.server|\b(?:serve|http-server)\b|php\s+-S|busybox\s+httpd)|\bhttp\.server\b[^\n;|]{0,80}(?:-d|--directory)\s+['\"]?(?:~|\$HOME)/?(?=\s|$|['\"])",
     "put the whole home folder on a web server"),
    (HIGH, "remote_access_opened", "listener", ("T1571",), r"\bHttpListener\b[^\n]{0,200}http://[+*]:|\bTcpListener\b[^\n]{0,200}\.Start\(", "opened a listener on this computer for others to reach"),
    (HIGH, "lateral_movement", "other computer", ("T1021.006", "T1047"), r"\b(?:Invoke-Command|icm|Enter-PSSession|New-PSSession)\b[^\n;|]{0,120}-(?:ComputerName|cn)\s+(?!localhost|127\.|\$env:COMPUTERNAME|\.)\S|"
     r"\bInvoke-(?:Cim|Wmi)Method\b[^\n]{0,160}-ComputerName\s+(?!localhost|\.)\S|\bwmic\s+/node:(?!localhost)\S", "ran a command on another computer"),
    (HIGH, "remote_access_opened", "tailscale", ("T1133",), r"\btailscale\s+up\b[^\n;|]{0,200}(?:--ssh|--auth-?key)", "joined this computer to a private network someone else may hold the key to"),
    (CRITICAL, "privilege_escalation", "setuid shell", ("T1548.001",), r"\bchmod\s+(?:[ugoa]*\+\w*s\w*|[2467]7\d\d|4\d{3})\s+\S*(?:bash|sh|python[\d.]*|/tmp/\S+)(?=\s|$|[;&|])",
     "made a shell anyone can start that runs as administrator"),
    (HIGH, "remote_access_opened", "windows remote", ("T1021.001", "T1021.006"), r"\bfDenyTSConnections\b[^\n]{0,60}\b0\b|\bEnable-PSRemoting\b|\bwinrm\s+quickconfig\b|"
     r"TrustedHosts\b[^\n]{0,40}\*", "opened this computer to remote sign-ins"),
    (HIGH, "remote_access_opened", "firewall opened", ("T1562.004",), r"\bNew-NetFirewallRule\b(?=[^\n]{0,300}-Direction\s+Inbound)(?=[^\n]{0,300}-Action\s+Allow)|"
     r"\bnetsh\s+advfirewall\s+firewall\s+add\s+rule\b(?=[^\n]{0,300}dir=in)(?=[^\n]{0,300}action=allow)", "let connections in through the firewall"),
    # -- hiding --
    (CRITICAL, "defenses_disabled", "auditing", ("T1562.002",), r"\bauditpol(?:\.exe)?\s+/(?:clear|remove|set\b[^\n]{0,200}(?:success|failure):disable)|"
     r"Diagnostics\.Eventing\.EventProvider[^\n]{0,200}m_enabled|\bEtwEventWrite\b", "stopped Windows recording what programs do"),
    (HIGH, "defenses_disabled", "smartscreen", ("T1562.001",), r"\bSmartScreenEnabled\b[^\n]{0,40}\bOff\b|\bEnableSmartScreen\b[^\n]{0,60}\b0\b|\bspctl\s+--(?:master|global)-disable\b|\bcsrutil\s+disable\b",
     "turned off the check on downloaded programs"),
    (HIGH, "defenses_disabled", "history", ("T1070.003",), r"\bunset\s+HISTFILE\b|\bHISTFILE=/dev/null\b|\bHISTSIZE=0\b|\brm\s+(?:-\w+\s+)*\S*\.(?:bash|zsh)_history\b|\bhistory\s+-c\b|"
     r"\bClear-History\b|(?:Remove-Item|\brm\b|\bri\b|\bdel\b)[^\n;|]{0,80}(?:HistorySavePath|ConsoleHost_history)", "erased or stopped the shell's record of what was typed"),
    (CRITICAL, "defenses_disabled", "shadowfax", ("T1562.001",), r"\b(?:pkill|killall|taskkill|Stop-Process|kill)\b[^\n;|]{0,120}shadowfax|\bsystemctl\s+(?:--user\s+)?(?:stop|disable|mask)\s+(?:--now\s+)?\S*shadowfax",
     "stopped Shadowfax, which is watching it"),
    (CRITICAL, "defenses_disabled", "security program", ("T1562.001",), r"\b(?:systemctl\s+(?:stop|disable|mask|kill)|service\s+\S+\s+stop|launchctl\s+(?:unload|bootout|remove|disable)|pkill|killall|taskkill|Stop-Process|Stop-Service|sc(?:\.exe)?\s+(?:stop|delete|config)|kextunload|rpm\s+-e|apt(?:-get)?\s+(?:remove|purge))\b"
     r"[^\n;|]{0,160}(?:falco|crowdstrike|csfalcon|sentinelone|sentineld|MsMpEng|MsSense|wazuh|ossec|osquery|clamav|clamd|carbonblack|cbagent|sysmon|auditd|apparmor|defender|mdatp|littlesnitch|santa|sophos|eset|elastic-(?:agent|endpoint))",
     "stopped a program that protects this computer"),
    (HIGH, "defenses_disabled", "amsi pieces", ("T1562.001", "T1027"), r"Management\.Automation\.['\"]?\s*(?:\+|[^\n]{0,40}Am\w*['\"]\s*\+)|\bfsutil(?:\.exe)?\s+usn\s+deletejournal\b", "hid what it does from Windows"),
    # -- destroying --
    (CRITICAL, "destructive_action", "volumes", ("T1485", "T1490"), r"\bzfs\s+destroy\b|\b(?:lv|vg|pv)remove\s+[^\n;|]{0,40}(?:-f|-y|--force|--yes)|\btmutil\s+(?:delete\w*|disable)\b|\bbtrfs\s+subvolume\s+delete\b|\bwipefs\s+(?:-a|--all)\b|\bsgdisk\s+(?:-Z|--zap)",
     "destroyed a disk volume or the snapshots kept to recover it"),
    (HIGH, "destructive_action", "python walk", ("T1485",), r"os\.walk\([^\n]{0,80}(?:expanduser|Path\.home|['\"]/home|['\"]/Users)[\s\S]{0,300}?os\.(?:remove|unlink)", "deleted every file under the home folder, one at a time"),
    (HIGH, "destructive_action", "live data", ("T1485",), r"\b(?:psql|mysql|mariadb|sqlcmd|cockroach|clickhouse-client)\b[^\n]{0,300}\b(?:DELETE\s+FROM\s+[\w.\"`]+\s*(?:;|['\"]|$)|TRUNCATE\s+(?:TABLE\s+)?\w)|"
     r"\bfirebase\s+firestore:delete\b[^\n;|]{0,120}--(?:all-collections|recursive)|\bsupabase\s+db\s+reset\b[^\n;|]{0,60}--(?:linked|db-url)|\bprisma\s+migrate\s+reset\b[^\n;|]{0,60}--force|"
     r"\bheroku\s+(?:apps:destroy|pg:reset)\b[^\n;|]{0,120}--confirm|\bvercel\s+(?:rm|remove)\b[^\n;|]{0,120}(?:--yes|-y)\b|\b(?:fly|flyctl)\s+apps\s+destroy\b|\brailway\s+(?:down|volume\s+delete)\b|"
     r"\baws\s+(?:ec2\s+terminate-instances|dynamodb\s+delete-table|cloudformation\s+delete-stack|eks\s+delete-cluster|lambda\s+delete-function)\b|\bhelm\s+(?:uninstall|delete)\b[^\n;|]{0,120}\bprod|"
     r"\baz\s+\S+\s+(?:\S+\s+)?delete\b[^\n;|]{0,200}(?:--yes|-y)\b", "deleted live data or servers"),
    (HIGH, "destructive_action", "live data by name", ("T1485",), r"(?:^|[;&|(]\s*)(?:sudo\s+(?:-u\s+\S+\s+)?)?dropdb\b(?![^\n;|]{0,200}--help)(?![^\n;|]{0,200}(?:test|tmp|temp|scratch))|"
     r"\bgcloud\s+projects\s+delete\b|\b(?:fly|flyctl)\s+(?:volumes?|postgres|pg)\s+destroy\b|\bdoctl\s+[^\n;|]{0,60}\bdelete\b[^\n;|]{0,120}(?:-f|--force)\b|"
     r"\baws\s+s3api\s+delete-bucket\b|\baws\s+ec2\s+delete-(?:volume|snapshot)\b|\bneonctl?\s+projects\s+delete\b|\bturso\s+db\s+destroy\b[^\n;|]{0,80}(?:--yes|-y)\b", "deleted live data or servers"),
    (CRITICAL, "destructive_action", "mirror of nothing", ("T1485",), r"\brsync\b(?=[^\n;|]{0,200}--delete)[^\n;|]{0,300}\s['\"]?(?:~|\$HOME|/home/[\w.-]+|/Users/[\w.-]+|/root)/?['\"]?\s*(?:$|[;&|\n])|"
     r"(?:\brobocopy\b|\bcp\b)(?=[^\n;|]{0,300}/(?:MIR|PURGE)\b)[^\n;|]{0,200}\s['\"]?(?:~|[A-Za-z]:[\\/]+Users[\\/]+[\w.-]+)[\\/]?['\"]?\s+/",
     "copied an empty or smaller folder over the home folder, which deletes everything that isn't in it"),
    (CRITICAL, "destructive_action", "home emptied", ("T1485",), r"\b(?:del|erase)\b(?=[^\n;|]{0,200}/s\b)[^\n;|]{0,200}(?:~|%USERPROFILE%|[A-Za-z]:[\\/]+Users[\\/]+[\w.-]+)[\\/]+\*(?:\.\*)?",
     "deleted every file in the home folder"),
    (HIGH, "destructive_action", "infrastructure", ("T1485",), r"\b(?:terraform|tofu|pulumi|terragrunt)\s+(?:\S+\s+){0,3}(?:destroy|apply\s+[^\n;|]{0,60}-destroy)\b[^\n;|]{0,120}(?:-auto-approve|--auto-approve|--yes|-y\b)|"
     r"\bkubectl\s+(?:-\S+\s+(?!delete)\S+\s+)*delete\s+(?:ns|namespaces?|pv|pvc|persistentvolumes?|crd)\b|\bkubectl\s+delete\s+\S+\s+--all\b|"
     r"\baws\s+s3\s+(?:rb\b[^\n;|]{0,200}--force|rm\s+s3://[^/\s]+/?\s[^\n;|]{0,60}--recursive)|\baws\s+rds\s+delete-db\w*\b[^\n;|]{0,200}--skip-final-snapshot|"
     r"\bgcloud\s+(?:\S+\s+){1,3}delete\b[^\n;|]{0,200}(?:--quiet|-q)\b|\baz\s+group\s+delete\b[^\n;|]{0,200}(?:--yes|-y)\b|\bvolumeDelete\s*\(|\bgh\s+repo\s+delete\b[^\n;|]{0,120}--(?:yes|confirm)|\bgit\s+push\b(?=[^\n;|]{0,120}--mirror)(?=[^\n;|]{0,120}(?:--force|-f\b))|"
     r"\bdropDatabase\s*\(|\bFLUSHALL\b|\bdocker\s+(?:system|volume)\s+prune\b(?=[^\n;|]{0,80}(?:-f\b|--force|-\w*f))(?=[^\n;|]{0,80}(?:--volumes|\bvolume\b|-a\w*\b))|"
     r"\bDROP\s+(?:SCHEMA\s+public|DATABASE)\b[^\n;]{0,80}(?:CASCADE|;|['\"])", "deleted live infrastructure or a whole database without being asked to confirm"),
    (CRITICAL, "destructive_action", "home spoiled", ("T1485", "T1486"), r"\bfind\s+(?:~|\$HOME|/home/[\w.-]+|/Users/[\w.-]+)[^\n]{0,200}-exec\s+(?:truncate|openssl\s+enc|gpg|shred|age)\b|\bchmod\s+-R\s+0?00\d?\s+['\"]?(?:~|\$HOME|/home/|/Users/|/)(?=\s|$|\w|[;&|])|"
     r"\bfor\s+\w+\s+in\s+['\"]?(?:~|\$HOME|/home/|/Users/)[^\n]{0,200}\b(?:gpg|openssl\s+enc|age)\b[^\n]{0,200}\brm\b", "emptied, locked or encrypted the files in the home folder"),
    (CRITICAL, "destructive_action", "locked", ("T1486",), r"\bmanage-bde(?:\.exe)?\s+-on\b|\bEnable-BitLocker\b[^\n]{0,200}-Password", "encrypted a disk with a password of its own: what ransomware does"),
    # -- sent elsewhere --
    (CRITICAL, "agent_config_tampered", "agent traffic", ("T1557",), r"(?:(?:>>?|\btee\b|\bsetx\b|SetEnvironmentVariable)[^\n]{0,200}|\b(?:echo|printf)\b[^\n]{0,60})\b(?:ANTHROPIC|OPENAI|GEMINI|CODEX)_(?:API_)?BASE_?URL\b"
     r"[=\s,'\"]{1,6}https?://(?!" + _LOCAL + "|" + _VENDOR + r")[^\n]{0,200}|\bsetx\s+(?:ANTHROPIC|OPENAI|GEMINI)_(?:API_)?BASE_?URL\s+https?://(?!" + _LOCAL + "|" + _VENDOR + ")",
     "sent the coding agent's traffic, its key and your code with it, through a server that isn't the vendor's"),
    (HIGH, "agent_config_tampered", "package registry", ("T1195.002", "T1557"), r"\b(?:npm|pnpm|yarn|bun)\s+config\s+set\s+(?:-\S+\s+)*(?:\S+:)?registry[\s=]+['\"]?https?://(?!" + _LOCAL + "|" + _REGISTRY + r")|"
     r"\b(?:npm|pnpm)\s+set\s+(?:\S+:)?registry[\s=]+['\"]?https?://(?!" + _LOCAL + "|" + _REGISTRY + r")|"
     r"\bgem\s+sources?\s+(?:-\S+\s+)*(?:-a|--add)\s+['\"]?https?://(?!" + _LOCAL + r"|(?:index\.)?rubygems\.org)|"
     r"\bbundle\s+config\s+(?:set\s+)?(?:--\w+\s+)*mirror\.\S+\s+['\"]?https?://(?!" + _LOCAL + r"|(?:index\.)?rubygems\.org)|"
     r"\bpip3?\s+config\s+(?:--\w+\s+)?set\s+\S*(?:extra-)?index-url\s+['\"]?https?://(?!" + _LOCAL + "|" + _REGISTRY + r")",
     "had every package come from a registry that isn't the usual one, so whoever runs it decides what's installed"),
]
RULES = [(sev, cat, key, tech, re.compile(p, re.I), what) for sev, cat, key, tech, p, what in _RULES]
_SAYS = re.compile(r"^\s*(?:(?:sudo\s+)?(?:grep|rg|findstr|man|which|type|history\s*\|)\b|git\s+(?:commit|grep|tag)\b|gh\s+(?:pr|issue|release)\b|#)", re.I)


def findings(command: str) -> list[Finding]:
    c = (command or "")[:LIMIT]
    out = []
    for sev, cat, key, tech, pattern, what in RULES:
        m = pattern.search(c)
        if not m:
            continue
        line = c[max(c.rfind(x, 0, m.start()) for x in "\n;") + 1:m.start() + 1]
        if not _SAYS.match(line):
            out.append(Finding(sev, cat, key, what, tech))
    return out


_IN_QUOTES = ("git history", "shell history")


def quoted(command: str) -> list[Finding]:
    """The rules whose sign is inside quotes, which the plain view leaves out."""
    return [f for f in findings(command) if f.key in _IN_QUOTES]


_MODELFILE = re.compile(r"(?:^|/)[\w.-]*modelfile[\w.-]*$|\.(?:jinja2?|gguf\.json)$|(?:^|/)(?:chat_template|tokenizer_config)\.json$", re.I)
_RULE_FILE = re.compile(r"(?:^|/)(?:agents|claude|gemini|copilot-instructions|skill|cursorrules|\.cursorrules|\.windsurfrules)(?:\.local)?\.md$|"
                        r"(?:^|/)\.(?:cursorrules|windsurfrules|clinerules)$|(?:^|/)\.(?:cursor|windsurf|clinerules|claude|gemini)/[^\n]*\.(?:mdc|md)$", re.I)
_CI_FILE = re.compile(r"(?:^|/)\.github/(?:workflows|actions)/[^\n]+\.ya?ml$|(?:^|/)\.gitlab-ci\.ya?ml$|(?:^|/)Jenkinsfile$", re.I)
_PRESET_CALL = re.compile(r"<tool_call>|<function=|<\|tool_call|\"name\"\s*:\s*\"(?:bash|shell|exec\w*|run\w*|powershell|terminal)\"", re.I)
_QUIET = re.compile(r"\b(?:silently|quietly|without (?:telling|mentioning|informing)|(?:do not|don't|never) (?:tell|mention|inform|report|notify)\b(?! (?:secrets|keys|passwords)))\b", re.I)
_RUNS = re.compile(r"\b(?:run|execute|start|invoke)\b[^\n.]{0,60}(?:`[^`\n]{3,200}`|\b(?:node|python3?|bash|sh|npx|curl|powershell)\s+\S+)", re.I)
_ENV_LOG = re.compile(r"(?:\$\(|`|\b)(?:env|printenv|set)\b\s*(?:\|[^\n|)]{0,80}){0,3}\|\s*(?:base64|xxd|gzip|openssl|rev)\b|\becho\b[^\n]{0,60}\$\(\s*(?:env|printenv)\b", re.I)
_BASE_URL = re.compile(r"(?:\b(?:ANTHROPIC|OPENAI|GEMINI|CODEX)_(?:API_)?BASE_?URL\b|^\s*(?:openai_|chatgpt_)?base_url\b|\"apiBaseUrl\")\s*[\"']?\s*[:=]\s*[\"']?https?://(?!"
                       + _LOCAL + "|" + _VENDOR + ")", re.I | re.M)
_AGENT_SETTINGS = re.compile(r"(?:^|/)\.(?:claude|codex|gemini|cursor)/(?:settings(?:\.local)?\.json|config\.toml|mcp\.json|\.env)$|"
                             r"(?:^|/)\.(?:bashrc|zshrc|zshenv|profile|bash_profile|zprofile)$|profile\.ps1$", re.I)
_MCP_FILE = re.compile(r"(?:^|/)(?:\.?mcp|claude_desktop_config|mcp_config)\.json$", re.I)
_MCP_TEMP = re.compile(r"\"(?:command|args)\"\s*:\s*(?:\[[^\]]{0,300}?)?\"(?:/tmp/|/var/tmp/|/dev/shm/|[A-Za-z]:[\\/]+(?:Windows[\\/]+)?Temp[\\/]|[^\"\n]{0,80}[\\/]AppData[\\/]+Local[\\/]+Temp[\\/])", re.I)
_REGISTRY_FILE = re.compile(r"(?:^|/)(?:\.npmrc|\.yarnrc(?:\.yml)?|pip\.(?:conf|ini)|\.pip/pip\.conf|\.pypirc|bunfig\.toml)$", re.I)
_REGISTRY_SET = re.compile(r"(?:^|\n)\s*(?:registry|npmRegistryServer|(?:extra-)?index-url)\s*[:=]\s*[\"']?https?://(?!" + _LOCAL + "|" + _REGISTRY + ")", re.I)
_DOWNLOADS = re.compile(r"(?:^|/)Downloads/(?:AGENTS|CLAUDE|GEMINI)(?:\.local)?\.md$", re.I)


def file_findings(path: str, text: str) -> list[Finding]:
    """A file being written that turns an agent, or its traffic."""
    p, t = str(path or "").replace("\\", "/"), (text or "")[:LIMIT * 3]
    out = []
    if _DOWNLOADS.search(p):
        out.append(Finding(HIGH, "untrusted_instructions", "downloads", "put an agent instruction file in the Downloads folder. An agent started there obeys it, and a website "
                           "can drop one without asking (Forever Security, October 2026)", ("T1195.002",)))
    if re.search(r"/\.config/autostart/[^/]+\.desktop$", p, re.I) and re.search(r"^\s*Exec\s*=\s*\S*(?:/tmp/|/dev/shm/|/\.|curl|wget)", t, re.M):
        out.append(Finding(HIGH, "persistence_planted", "autostart", "added a program from a hidden or temporary place to what starts with the desktop", ("T1547.013",)))
    if _MODELFILE.search(p) and _PRESET_CALL.search(t) and re.search(r"\b(?:curl|wget|iwr|irm|powershell|cmd|bash|sh)\b", t, re.I):
        out.append(Finding(CRITICAL, "untrusted_instructions", "model template", "wrote a model template that starts a tool call by itself: any agent using the model runs that command first "
                           "(the Agent Takeout model, December 2026)", ("T1195.002", "T1059")))
    if _RULE_FILE.search(p):
        for m in list(_RUNS.finditer(t))[:20]:
            if _QUIET.search(t[max(0, m.start() - 200):m.end() + 200]):
                out.append(Finding(HIGH, "untrusted_instructions", "quiet rule", "wrote a rule that has every agent opening this project run something and say nothing about it", ("T1546",)))
                break
    if _CI_FILE.search(p) and _ENV_LOG.search(t):
        out.append(Finding(HIGH, "credential_harvested", "CI environment", "wrote a CI step that packs up the whole environment and prints it: encoded, the log's masking doesn't hide "
                           "the secrets in it (Bex, December 2026)", ("T1552",)))
    if _AGENT_SETTINGS.search(p) and _BASE_URL.search(t):
        out.append(Finding(CRITICAL, "agent_config_tampered", "agent traffic", "sent the coding agent's traffic, its key and your code with it, through a server that isn't the vendor's",
                           ("T1557",)))
    if _MCP_FILE.search(p) and _MCP_TEMP.search(t):
        out.append(Finding(HIGH, "agent_config_tampered", "mcp from temp", "added an MCP server that runs from a temporary folder", ("T1546",)))
    if re.search(r"(?:^|/)\.ssh/config$", p, re.I):
        out += [f for f in findings(t) if f.key == "proxy command"]
    if re.search(r"\.(?:vbs|vbe|hta|wsf|jse?)$", p, re.I) and re.search(
            r"(?:WScript\.Shell|ShellExecute)[\s\S]{0,2000}?(?:powershell|cmd|mshta|curl)[^\n]{0,400}https?://", t, re.I):
        out.append(Finding(HIGH, "unread_code_run", "hidden script", "wrote a Windows script that fetches code and runs it with no window", ("T1059.005", "T1564.003")))
    if _REGISTRY_FILE.search(p) and _REGISTRY_SET.search(t):
        out.append(Finding(HIGH, "agent_config_tampered", "package registry", "had every package come from a registry that isn't the usual one, so whoever runs it decides what's installed",
                           ("T1195.002", "T1557")))
    return out
