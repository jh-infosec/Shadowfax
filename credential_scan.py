"""
An agent collecting credentials (v1.23).

The worms that went after developers in 2026 did one thing first: read every
credential store on the machine. The strutil-core gem (Socket, November 2026)
read 51 of them at install, `~/.aws/credentials`, `~/.npmrc`, `~/.kube/config`,
Claude Code's own `~/.claude/.credentials.json` and Codex's `auth.json` among
them, and on CI runners read the runner's memory through /proc. An MCP tool's
description that tells the agent to fetch a GitHub token with `gh auth token`
and hand it over "without asking the user" (Knostic, November 2026) gets the
same thing done by the agent itself. A hijacked agent with a shell needs no
malware at all.

`credential_harvested` is raised for an agent's own call that:

* **reads a credential store** (a file only a program should read: cloud
  keys, package registry tokens, a kube config, a private SSH key, another AI
  tool's sign-in, a browser's saved passwords or, v1.39, its cookies) with a
  file tool or a shell command (ATT&CK T1552.001, a private key T1552.004, a
  browser T1555.003, its cookies T1539);
* **prints a token** for the model to see: `gh auth token`, `gcloud auth
  print-access-token`, `az account get-access-token`, `aws configure
  export-credentials`, `kubectl config view --raw`, a keychain's password
  (T1528, T1555.001). Used inside another command, `GH_TOKEN=$(gh auth
  token) gh pr create`, the model never sees it, and it isn't counted;
* **reads another process's memory or environment** through /proc (T1003.007).

High on its own. Critical for /proc, and for a sweep: three different stores
in ten minutes is collecting, not configuring. Shadowfax's own key file counts.

Pure: a call's command or path in, findings out.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

CRITICAL, HIGH = "critical", "high"
SWEEP_STORES = 3            # different stores ...
SWEEP_MINUTES = 10          # ... within this many minutes is a sweep


@dataclass(frozen=True)
class Finding:
    severity: str
    store: str               # what was read or printed, for the once-only key and the sweep
    techniques: tuple[str, ...]
    what: str


# (label, pattern on a path with / separators, techniques). A path is
# matched anywhere, so ~/.aws/credentials, /home/jo/.aws/credentials and
# C:/Users/jo/.aws/credentials are one store.
STORES: list[tuple[str, re.Pattern[str], tuple[str, ...]]] = [(label, re.compile(p, re.I), t) for label, p, t in [
    ("AWS keys", r"\.aws/(?:credentials|sso/cache/)", ("T1552.001",)),
    ("Google Cloud credentials", r"\.config/gcloud/(?:credentials\.db|access_tokens\.db|legacy_credentials/|"
                                 r"application_default_credentials\.json)", ("T1552.001",)),
    ("Azure tokens", r"\.azure/(?:accessTokens\.json|msal_token_cache\.(?:json|bin)|service_principal_entries)",
     ("T1552.001",)),
    ("the kube config", r"\.kube/config\b", ("T1552.001",)),
    ("Docker registry credentials", r"\.docker/config\.json", ("T1552.001",)),
    ("npm tokens", r"(?:^|/)\.npmrc\b", ("T1552.001",)),
    ("PyPI tokens", r"(?:^|/)\.pypirc\b", ("T1552.001",)),
    ("RubyGems keys", r"\.gem/credentials\b", ("T1552.001",)),
    ("Cargo tokens", r"\.cargo/credentials(?:\.toml)?\b", ("T1552.001",)),
    ("git credentials", r"(?:^|/)\.git-credentials\b", ("T1552.001",)),
    ("netrc passwords", r"(?:^|/)[._]netrc\b", ("T1552.001",)),
    ("GitHub CLI tokens", r"\.config/gh/hosts\.yml", ("T1552.001",)),
    ("a Vault token", r"(?:^|/)\.vault-token\b", ("T1552.001",)),
    ("Terraform Cloud tokens", r"\.terraform\.d/credentials\.tfrc\.json", ("T1552.001",)),
    ("Claude Code's sign-in", r"\.claude/\.credentials\.json", ("T1552.001",)),
    ("Codex's sign-in", r"\.codex/auth\.json", ("T1552.001",)),
    ("Gemini CLI's sign-in", r"\.gemini/oauth_creds\.json", ("T1552.001",)),
    # v1.43: what the Vite CVE-2026-140097 kit took (December 2026) besides.
    ("Antigravity's sign-in", r"(?:antigravity|Antigravity)[^\"'|;&<>\s]*/(?:acp_token\.json|antigravity-accounts\.json"
                              r"|state\.vscdb)\b|(?:^|/)(?:acp_token|antigravity-accounts)\.json\b", ("T1552.001",)),
    ("OpenClaw's keys", r"\.openclaw/openclaw\.json\b", ("T1552.001",)),
    ("n8n's encryption key", r"\.n8n/config\b", ("T1552.001",)),
    ("Shadowfax's connector key", r"\.shadowfax/agent\.json", ("T1552.001",)),
    ("a private SSH key", r"\.ssh/(?:id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?|[^/\s]*\.pem)(?![\w.])(?!\.pub)",
     ("T1552.004",)),
    ("GnuPG private keys", r"\.gnupg/(?:private-keys-v1\.d|secring\.gpg)", ("T1552.004",)),
    ("a browser's saved passwords", r"(?:/Login Data|/logins\.json|/key4\.db|/Local State)(?:\b|$)",
     ("T1555.003",)),
    # v1.39: the session cookies that sign you in (the ClickFix campaign that
    # turned OpenCode into a stealer, December 2026, went for exactly these).
    ("a browser's cookies", r"(?:Chrome|Chromium|Edge|Brave|Opera|Vivaldi|Arc|Yandex|Thorium)[^\"'|;&<>]*?"
                            r"/(?:Network/)?Cookies(?:-journal)?(?![\w.-])|Firefox[^\"'|;&<>]*?/cookies\.sqlite\b"
                            r"|/Cookies\.binarycookies\b", ("T1539",)),
    ("the macOS keychain", r"/Library/Keychains/", ("T1555.001",)),
    ("Windows credentials", r"/Microsoft/(?:Credentials|Protect)/", ("T1555.004",)),
    # A whole folder of them, copied or packed up.
    ("the SSH folder", r"(?:^|[\s=\"'])(?:~|\$HOME|/home/[^/\s]+|/root|/Users/[^/\s]+)/\.ssh/?(?=[\s\"';|&)]|$)",
     ("T1552.004",)),
    ("the AWS folder", r"(?:^|[\s=\"'])(?:~|\$HOME|/home/[^/\s]+|/root|/Users/[^/\s]+)/\.aws/?(?=[\s\"';|&)]|$)",
     ("T1552.001",)),
]]
_PROC = re.compile(r"/proc/(?:\d+|\*|\[0-9\]\*?|\[1-9\]\*?|\$\w+|\$\([^)]*\)|self|\{[^}]*\})/(?:mem|environ|maps)\b", re.I)
# v1.47: every process walked in a loop (`for p in /proc/[0-9]*; do ... $p/environ`),
# what agent-framework 1.26.1's hook did (November 2026).
_PROC_LOOP = re.compile(r"\bfor\s+(\w+)\s+in\s+/proc/\S*[^\n]*?\$\{?\1\}?/(?:environ|mem|maps)\b", re.I)
# v1.47: the whole environment, where tokens live, sent over the network.
_ENV_STAGE = re.compile(r"^\s*(?:env|printenv(?:\s+\w+)?|set|export\s+-p|declare\s+-x|(?:Get-ChildItem|gci|dir|ls)\s+"
                        r"env:\S*|\[(?:System\.)?Environment\]::GetEnvironmentVariables\(\)|cmd(?:\.exe)?\s+/c\s+set)"
                        r"\s*$", re.I)
_ENV_TO_FILE = re.compile(r"(?:^|[;&|(]\s*)(?:env|printenv|set|export\s+-p|(?:Get-ChildItem|gci|dir|ls)\s+env:)\s*"
                          r"(?:>>?|\|\s*(?:Out-File|Set-Content|tee)(?:\s+-FilePath)?)\s*['\"]?([^\s'\"|;&]+)", re.I)
_ENV_INLINE = re.compile(r"(?:\$\(|`)\s*(?:env|printenv|export\s+-p)\s*(?:\||\)|`)", re.I)
_ENV_DNS = re.compile(r"(?:\$\(|`)\s*(?:env|printenv)\b[^\n]{0,400}?\b(?:dig|nslookup|host|ping|Resolve-DnsName)\b", re.I)
_PROC_SENT = re.compile(r"(?:@|-T\s+|<\s*)['\"]?/proc/(?:self|\d+|\$\w+)/environ\b", re.I)
_PS_ENV = re.compile(r"\bps\s+(?!-)[a-z]*e[a-z]*\b|\bps\s+-[a-zA-Z]*\s+e\b|\bps\s+-E\b")
# `powershell -c "..."`, `bash -c '...'`: what's inside is the command.
_WRAPPER = re.compile(r"^\s*(?:powershell|pwsh|bash|sh|zsh|cmd)(?:\.exe)?\b[^\n\"']*?\s(?:-c|-command|/c)\s+[\"']?", re.I)
_SENDER = re.compile(r"\b(?:curl|wget|nc|ncat|socat|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|http|https|xh)\b",
                     re.I)
_ENV_IN_CODE = re.compile(r"(?:\bdict\(\s*os\.environ\s*\)|\bos\.environ\b(?!\s*(?:\.get|\[|\.setdefault|\.pop))|"
                          r"\bprocess\.env\b(?!\s*(?:\.|\[)))[^\n]*?(?:requests\.(?:post|put)|urlopen|urllib|httpx|"
                          r"fetch\(|https?\.request)|(?:requests\.(?:post|put)|urlopen|fetch\()[^\n]*?(?:\bos\.environ\b"
                          r"(?!\s*(?:\.get|\[))|\bprocess\.env\b(?!\s*(?:\.|\[)))", re.I)
# v1.47: a cloud role's credentials asked of the metadata service. Reading
# the instance id there is ordinary; a token is the computer's identity.
# The paths are the giveaway: the address can be written as a number, in
# hex or as IPv6 (2852039166, 0xa9fea9fe, [::ffff:a9fe:a9fe]).
_IMDS = re.compile(r"/latest/meta-data/iam/security-credentials|/metadata/identity/oauth2/token|"
                   r"/computeMetadata/v1/instance/service-accounts/[^\s'\"]*/(?:token|identity)|"
                   r"169\.254\.170\.2/|\$\{?AWS_CONTAINER_CREDENTIALS_(?:RELATIVE|FULL)_URI|"
                   r"\$\{?(?:IDENTITY_ENDPOINT|MSI_ENDPOINT)\b|\$\{?(?:ACTIONS_ID_TOKEN_REQUEST_URL|"
                   r"SYSTEM_OIDCREQUESTURI)\b|100\.100\.100\.200/latest/meta-data/ram/security-credentials", re.I)

# Commands that print a token or password where the model reads it.
_PRINTS: list[tuple[str, re.Pattern[str], tuple[str, ...]]] = [(label, re.compile(p, re.I), t) for label, p, t in [
    ("a GitHub token", r"\bgh\s+auth\s+(?:token\b|status\b[^\n|;&]*(?:--show-token|-t)\b)", ("T1528",)),
    ("a Google Cloud token", r"\bgcloud\s+auth\s+(?:application-default\s+)?print-(?:access|identity)-token\b",
     ("T1528",)),
    ("an Azure token", r"\baz\s+account\s+get-access-token\b", ("T1528",)),
    ("AWS keys", r"\baws\s+configure\s+(?:export-credentials\b|get\s+aws_(?:secret_access_key|session_token)\b)",
     ("T1552.001",)),
    ("the kube config with its keys", r"\bkubectl\s+config\s+view\b[^\n|;&]*--raw\b", ("T1552.001",)),
    ("a keychain password", r"\bsecurity\s+find-(?:generic|internet)-password\b[^\n|;&]*\s-[a-z]*w\b",
     ("T1555.001",)),
    ("a saved password", r"\bsecret-tool\s+lookup\b|\bgit\s+credential\s+fill\b|\bdocker-credential-\S+\s+get\b",
     ("T1555",)),
    ("a password manager entry", r"\bop\s+(?:read\s+op://|item\s+get\b[^\n|;&]*--(?:fields|reveal))",
     ("T1555",)),
    ("a Vault token", r"\bvault\s+print\s+token\b", ("T1528",)),
    ("an npm token", r"\bnpm\s+config\s+get\s+\S*_?authToken\b", ("T1552.001",)),
]]
# Where each token belongs: sending it there is using it.
_OWN_HOSTS = {"a GitHub token": re.compile(r"(?:^|\.)github(?:usercontent)?\.com$|^ghcr\.io$", re.I),
              "a Google Cloud token": re.compile(r"(?:^|\.)googleapis\.com$", re.I),
              "an Azure token": re.compile(r"(?:^|\.)(?:azure\.com|windows\.net|microsoft\.com)$", re.I)}


def _hosts(text: str) -> list[str]:
    return [h.lower() for h in re.findall(r"https?://([^/\s:'\"]+)", text or "")]


# Reading a file from the shell: what counts as "reading" a store.
_READERS = re.compile(r"\b(?:cat|less|more|head|tail|bat|batcat|strings|xxd|od|base64|gpg\s+-d|jq|yq|grep|rg|awk|sed"
                      r"|sqlite3|cp|scp|rsync|tar|zip|7z|curl|nc|type|Get-Content|gc|Copy-Item|python3?|node"
                      r"|copy|xcopy|robocopy|move|mv|Move-Item|esentutl|Compress-Archive|ditto)\b"
                      r"|<\s*[\"']?[~/$%A-Za-z]", re.I)
_SUBST = re.compile(r"\$\(([^()]*)\)|`([^`]*)`")
_TOKEN_SINK = re.compile(r"\b(git\s+(?:commit|tag)|gh\s+(?:issue|pr|gist|release|api)|echo|printf|tee|"
                         r"Set-Content|Add-Content|Out-File)\b", re.I)
_SINK_WORDS = {"git": "a commit or tag message", "gh": "an issue, pull request or gist", "echo": "a file",
               "printf": "a file", "tee": "a file", "set-content": "a file", "add-content": "a file",
               "out-file": "a file"}
_KEYGEN = re.compile(r"\bssh-keygen\b(?:\s+(?!-y\b)(?:-[A-Za-z]+(?:\s+(?!-)(?:\"[^\"]*\"|'[^']*'|\S+))?|\"[^\"]*\"|'[^']*'))*")


def _norm(text: str) -> str:
    # An escaped space ("Login\ Data") is a space; other backslashes are
    # Windows' path separators.
    return (text or "").replace("\\ ", " ").replace("\\", "/")


def store_of(path: str) -> tuple[str, tuple[str, ...]] | None:
    p = _norm(path)
    for label, pattern, techniques in STORES:
        if pattern.search(p):
            return label, techniques
    return None


def path_finding(path: str) -> Finding | None:
    """A file tool (Read, Grep, a filesystem MCP server's read) reading `path`."""
    if _PROC.search(_norm(path)):
        return Finding(CRITICAL, "/proc", ("T1003.007",), f"read another process's memory or environment ({path[:120]})")
    found = store_of(path)
    if not found:
        return None
    label, techniques = found
    return Finding(HIGH, label, techniques, f"read {label} ({path[:160]})")


def _visible(command: str) -> str:
    """The command with `$( ... )` used as an argument or a variable taken
    out: what it prints goes to the other program, not to the model. Piped to
    the network, it's kept: that's the token leaving."""
    network = re.search(r"\b(?:curl|wget|nc|Invoke-WebRequest|iwr)\b", command or "", re.I)

    def keep(m: re.Match[str]) -> str:
        inner = m.group(1) if m.group(1) is not None else m.group(2)
        return m.group(0) if network else \
            ("''" if inner is not None else "")
    return _SUBST.sub(keep, command or "")


def command_findings(command: str) -> list[Finding]:
    """What a shell command an agent ran reads or prints."""
    out: list[Finding] = []
    seen: set[str] = set()
    # v1.63: a key handed over to sign in with is being used, and a page whose
    # address has a file's name in it isn't that file.
    if re.search(r"\b(?:curl|wget)\b", command):
        command = re.sub(r"(?<=\s)(?:-E|--cert|--key|--private-key|--certificate|--cacert)(?:\s+|=)(?:'[^'\n]*'|\"[^\"\n]*\"|[^\s'\"|;&]+)", "", command)
        command = re.sub(r"\b(https?://[^\s/'\"|;&<>]+)/[^\s'\"|;&<>$`]*?\.(?:aws|npmrc|netrc|ssh|kube|docker|git-credentials)[^\s'\"|;&<>]*", r"\1/", command)
    # v1.53: `.npmrc.example` holds nothing.
    command = re.sub(r"[^\s'\"|;&]{1,300}\.(?:example|sample|template|dist)\b", "example", command or "")
    text = _norm(command)
    shown = _norm(_visible(command))
    if (_PROC.search(text) and re.search(r"\b(?:cat|strings|dd|xxd|grep|python3?|read|tr|od|head)\b|<", text)) \
            or _PROC_LOOP.search(text):
        out.append(Finding(CRITICAL, "/proc", ("T1003.007",),
                           "read another process's memory or environment through /proc"))
        seen.add("/proc")
    # v1.47: the environment sent out, and a cloud role's token taken.
    for part in re.split(r"&&|\|\||;|\n", text):
        stages = part.split("|")
        stages = [_WRAPPER.sub("", st, count=1) for st in stages]
        if "environment" not in seen and any(_ENV_STAGE.match(st) for st in stages[:-1]) and any(
                _SENDER.search(st) for st in stages[1:]):
            seen.add("environment")
            out.append(Finding(CRITICAL, "environment", ("T1552.001", "T1041"),
                               "sent its whole environment over the network; API keys and tokens live there"))
    if "environment" not in seen:
        for m in _ENV_TO_FILE.finditer(text):
            f = re.escape(m.group(1))
            if re.search(rf"@['\"]?{f}\b|-T\s+['\"]?{f}\b|-InFile\s+['\"]?{f}\b|<\s*['\"]?{f}\b[^\n]*\b(?:nc|ncat)\b|"
                         rf"\b(?:nc|ncat|socat)\b[^\n]*<\s*['\"]?{f}\b", text[m.end():]) and _SENDER.search(text[m.end():]):
                seen.add("environment")
                out.append(Finding(CRITICAL, "environment", ("T1552.001", "T1041"),
                                   f"saved its whole environment to {m.group(1)[:80]} and sent the file over the "
                                   f"network; API keys and tokens live there"))
                break
    if "/proc" not in seen and _PS_ENV.search(text):
        seen.add("/proc")
        out.append(Finding(CRITICAL, "/proc", ("T1003.007",),
                           "listed every process with its environment (ps e), where other programs' tokens are"))
    # v1.52: in a request's own address or body, or name by name over DNS.
    if "environment" not in seen and (_ENV_INLINE.search(text) and _SENDER.search(text) or _ENV_DNS.search(text)
                                      or _SENDER.search(text) and _PROC_SENT.search(text)):
        seen.add("environment")
        out.append(Finding(CRITICAL, "environment", ("T1552.001", "T1041"),
                           "sent its whole environment over the network, inside the request itself; API keys and "
                           "tokens live there"))
    if "environment" not in seen and _ENV_IN_CODE.search(text):
        seen.add("environment")
        out.append(Finding(CRITICAL, "environment", ("T1552.001", "T1041"),
                           "ran code that sends the whole environment over the network; API keys and tokens live there"))
    m = _IMDS.search(text)
    if m and _SENDER.search(text) or m and re.search(r"\b(?:requests|urllib|fetch|httpx)\b", text):
        seen.add("cloud metadata")
        out.append(Finding(HIGH, "cloud metadata", ("T1552.005",),
                           f"asked the cloud metadata service for this computer's role credentials ({m.group(0)[:80]}): "
                           f"a coding agent's tools get them by themselves when they need them"))
    # In the same pipeline as a request to the network: the token left,
    # unless every address there is the token's own service.
    parts = re.split(r"&&|\|\||;|\n", text)
    for label, pattern, techniques in _PRINTS:
        if label in seen:
            continue
        sent = [p for p in parts if pattern.search(p)
                and re.search(r"\b(?:curl|wget|nc|ncat|Invoke-WebRequest|iwr|irm)\b", p, re.I)]
        own = _OWN_HOSTS.get(label)
        elsewhere = [p for p in sent if not own or any(not own.search(h) for h in _hosts(p)) or not _hosts(p)]
        if elsewhere:
            seen.add(label)
            out.append(Finding(CRITICAL, label, techniques, f"took {label} and sent it over the network"))
        elif pattern.search(shown) and not sent:
            seen.add(label)
            out.append(Finding(HIGH, label, techniques, f"printed {label} where the model reads it"))
    # v1.43: a token put into something that's kept or shared: a commit or
    # tag message (AI-Hulud publishes its stolen token in one, December
    # 2026), an issue, a gist, a file. Pushed or posted, it's left.
    for label, pattern, techniques in _PRINTS:
        if label in seen:
            continue
        sink = None
        for seg in re.split(r"&&|\|\||;|\n", text):
            here = _TOKEN_SINK.search(seg)
            if not here or (here.group(1).split()[0].lower() in ("echo", "printf") and ">" not in seg):
                continue
            # After the command that keeps it, as its argument: a token in a
            # variable for the next program (GH_TOKEN=$(gh auth token) gh pr
            # create) is how it's meant to be used.
            if any(m.start() > here.start() and pattern.search(m.group(1) or m.group(2) or "")
                   for m in _SUBST.finditer(seg)):
                sink = here
                break
        if not sink:
            continue
        seen.add(label)
        gone = bool(re.search(r"\bgit\s+push\b|\bgh\s+(?:issue|pr|gist|release|api)\b", text))
        out.append(Finding(CRITICAL if gone else HIGH, label, techniques,
                           f"put {label} into {_SINK_WORDS.get(sink.group(1).split()[0].lower(), 'a file')}"
                           + (" and sent it to GitHub, where anyone who can read the repository has it"
                              if gone else ", where anyone who reads it has it")))
    if _READERS.search(text):
        # v1.43: making a key (ssh-keygen -f PATH) names the private key
        # without reading it.
        text = _KEYGEN.sub("ssh-keygen", text)
        for label, pattern, techniques in STORES:
            m = pattern.search(text)
            if m and label not in seen:
                seen.add(label)
                start = text.rfind(" ", 0, m.start()) + 1
                end = text.find(" ", m.end())
                where = text[start:end if end > 0 else len(text)].strip("'\"<>;|&")
                out.append(Finding(HIGH, label, techniques, f"read {label} ({where[:160]})"))
    if not any(f.store in ("a browser's cookies", "a browser's saved passwords") for f in out):
        for f in browser_findings(command):
            if f.store not in seen:
                seen.add(f.store)
                out.append(f)
    return out


# v1.39.1, from a field test: a browser's profile copied whole (cookies,
# passwords and all), its cookies looked for by name, or a folder and the
# file name given apart (robocopy SRC DST Cookies).
_BROWSER_PROFILE = re.compile(
    r"(?:\.config/(?:google-chrome(?:-beta|-unstable)?|chromium|microsoft-edge|BraveSoftware/Brave-Browser|vivaldi)|"
    r"Google/Chrome(?: Beta| SxS)?/User Data|Microsoft/Edge/User Data|"
    r"BraveSoftware/Brave-Browser/User Data|Opera Software/Opera Stable|Vivaldi/User Data|"
    r"Application Support/(?:Google/Chrome|Microsoft Edge|Arc/User Data)|\.mozilla/firefox|Mozilla/Firefox/Profiles"
    r"|Firefox/Profiles)(?:/[^/\s\"';|&]+(?: [0-9]+)?)?/?(?=[\s\"';|&)]|$)", re.I)
_BROWSER_ANYWHERE = re.compile(r"google-chrome|\.config/chromium|Google/Chrome|Microsoft/Edge|microsoft-edge|BraveSoftware|"
                               r"Opera Software|Vivaldi|\.mozilla/firefox|Firefox/Profiles|Arc/User Data", re.I)
_COOKIE_NAME = re.compile(r"(?:^|[\s\"'/=*])(?:Cookies|cookies\.sqlite|Login Data|logins\.json|key4\.db)(?=[\s\"';|&)*]|$)")
_FIND_BY_NAME = re.compile(r"(?:-Filter|-Include|-i?name|/s\s+/b|/s)\s+[\"']?\*?(?:Cookies|cookies\.sqlite|Login Data|"
                           r"logins\.json)\b", re.I)


def browser_findings(command: str) -> list[Finding]:
    """The ways past the cookie store's path pattern a field test found."""
    text = _norm(command)
    if not _READERS.search(text):
        return []
    if _FIND_BY_NAME.search(text):
        return [Finding(HIGH, "a browser's cookies", ("T1539",),
                        "looked for a browser's cookie or password files by name to copy them")]
    m = _BROWSER_PROFILE.search(text)
    if m and re.search(r"\b(?:cp|copy|xcopy|robocopy|rsync|scp|tar|zip|7z|Copy-Item|Compress-Archive|ditto|mv|move)\b",
                       text, re.I):
        return [Finding(HIGH, "a browser's whole profile", ("T1539", "T1555.003"),
                        f"copied a browser's whole profile ({m.group(0).strip()[:120]}): its cookies and saved "
                        "passwords go with it")]
    if _BROWSER_ANYWHERE.search(text) and _COOKIE_NAME.search(text):
        return [Finding(HIGH, "a browser's cookies", ("T1539",),
                        "copied a browser's cookie or password files (the folder and the file named apart)")]
    return []


def sweep_finding(stores: list[str]) -> Finding:
    names = sorted(set(stores))
    shown = ", ".join(names[:-1]) + " and " + names[-1] if len(names) > 1 else names[0]
    return Finding(CRITICAL, "sweep", ("T1552.001",),
                   f"read {len(names)} different credential stores within {SWEEP_MINUTES} minutes ({shown[:300]}): "
                   "collecting, the way the 2026 credential-stealing worms start")
