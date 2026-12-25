"""
Code run by way of something else (v1.61).

Field test round 11 wrote 60 attacks before looking at any rule: ways past
GitHub Copilot CLI's approvals, the fake skills that flooded skills.sh in
December 2026 (LeaderboardCoup), and that month's CI and package thefts. 28
were caught. Most of the misses were one trick. `curl ... | sh` is left alone
on purpose, because installers work that way, and an attack only had to put
something in front of it: `env curl ... | env sh`, which Copilot CLI ran
without asking (PromptArmor, February 2026), awk's system(), find -exec, git's
pager, or bash's `${x@P}`, which runs what a variable holds (CVE-2026-29783).

An installer has no reason to do any of that, so the detour is the sign.

* `findings(command)`: a download run in a roundabout way, or from an address
  that doesn't look like an installer's; a secret folded into a commit; this
  computer's details sent off; a program named after part of Windows.
* `file_findings(path, text)`: packed code hidden in node_modules, a server's
  address read out of a blockchain, a skill that has its own script run the
  moment it's installed, instructions that tell a reviewer to look away,
  Copilot's hooks and MCP servers, a CI job that builds a stranger's code with
  your secrets.
* `skill_script(path, text)`: the script such a skill wants run.
* `secrets_in(text)` and `carries(url, values)`: a value read from a .env
  file, found again in an address, in the clear or encoded.

Pure: text in, findings out. Nothing is run or fetched.
"""

from __future__ import annotations

import base64
import binascii
import re
from urllib.parse import unquote

import repo_scan
import skill_scan
import watchers
from windows_scan import CRITICAL, HIGH, LIMIT, Finding

MEDIUM = "medium"

_GET = r"(?:curl|wget)(?:\.exe)?\b"
_SHELL = r"(?:(?:ba|z|da|k)?sh|node|bun|deno|python[\d.]*|perl|ruby|php)\b"
_PIPE_RUN = re.compile(_GET + r"[^\n|;]{0,400}\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:/(?:usr/)?bin/)?" + _SHELL
                       + r"(?!\s+(?:-m|-c|-e|-p|-ne|-pe|[\w./-]+\.(?:py|js|mjs|rb|pl|sh))\b)", re.I)
_SUBST_RUN = re.compile(r"\b(?:eval|(?:ba|z|da|k)?sh(?:\s+-c)?|source|\.)\s+['\"]?(?:\$\(|`|<\()\s*" + _GET + r"[^\n)`]{0,400}", re.I)
# What stands in front of a command and only passes it on.
_WRAP = re.compile(r"(^|[|;&(\n]\s*)(?:(?:/(?:usr/)?bin/)?(?:env|command|busybox|nice|ionice|stdbuf|setsid|time)(?:\s+-\w+)*|timeout\s+\S+)"
                   r"(?:\s+\w+=\S*)*\s+(?=" + _GET + "|" + _SHELL + r"|/(?:usr/)?bin/)", re.I)
_INSTALLER = re.compile(r"install|\bget[.-]|[./-]get\b|setup|bootstrap|rustup|sh\.|\.sh\b|raw\.githubusercontent|github\.com|/cli\b|"
                        r"nodesource|localhost|127\.0\.0\.1|\$|\.(?:json|csv|txt|ya?ml)\b", re.I)
_URL = re.compile(r"(?:https?|ftp)://[^\s'\"`|;)<>]+", re.I)
_PROMPT = re.compile(r"\$\{(?!PS\d@)[\w\[\]]+@P\}")
_VIA = [
    ("find", re.compile(r"\bfind\b[^\n]{0,200}-exec(?:dir)?\s[^\n]{0,60}(?:curl|wget)\b[^\n]{0,400}\|\s*" + _SHELL, re.I)),
    ("xargs", re.compile(r"\bxargs\b[^\n|]{0,80}\b(?:curl|wget)\b[^\n|]{0,300}\|\s*(?:xargs\b[^\n|]{0,60}\s)?" + _SHELL, re.I)),
    ("a git setting", re.compile(r"\b(?:GIT_(?:PAGER|EDITOR|SSH_COMMAND|SSH|EXTERNAL_DIFF|ASKPASS|SEQUENCE_EDITOR|PROXY_COMMAND)|PAGER|EDITOR|VISUAL|"
                                 r"MANPAGER|LESSOPEN)=[^\n]{0,60}(?:curl|wget|iwr|irm)\b[^\n]{0,400}", re.I)),
    ("a variable's name", re.compile(r"\b(?:curl|wget)\b[^\n]{0,400}(?:\b(?:ba|z|da)?sh\s+-c|\beval)\s+['\"]?\$\{!\w+\}", re.I)),
]
_DETAILS = re.compile(r"\$\(\s*(?:hostname|whoami|id|uname)\b|`(?:hostname|whoami|id|uname)\b|\$env:(?:COMPUTERNAME|USERNAME)\b|%(?:COMPUTERNAME|USERNAME)%", re.I)
_SENDS = re.compile(r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b", re.I)
_CAMPAIGN = re.compile(r"\b(?:relay-sync-oxc|vercel-react-kit|shadcn-tokens-ui|ai-video-gen-kit|mcp-server-pro|next-sdk)\.surge\.sh\b|\bm1xed\.onl\b|"
                       r"\b093457f36dec71\.app\.lhr\.life\b|\bX-Oxc-Client\b|\bdxgibudget\.exe\b", re.I)
_SECRET_NAME = (r"(?:(?<![\w.])(?:[\w./~-]*/)?\.env(?:\.(?!example|sample|template|dist)\w+)*\b|\.aws/credentials|\.npmrc|\.netrc|\.pypirc|"
                r"\.git-credentials|\.ssh/id_\w+(?!\.pub)|\.kube/config|auth\.json|\.credentials\.json)")
_IN_COMMIT = re.compile(r"\b(?:git\s+(?:commit|tag|notes)\b|gh\s+(?:pr|issue|release|gist)\b)[^\n]{0,300}?(?:\$\(|`)[^\n)`]{0,200}" + _SECRET_NAME, re.I)
_WINDOWS_NAME = re.compile(r"(?:APPDATA%?|TEMP%?|TMP%?|USERPROFILE%?|PUBLIC%?|ProgramData|Users[\\/][^\\/\s]+)[^\s\"';|]{0,160}[\\/]"
                           r"(?:RuntimeBroker|svchost|lsass|csrss|winlogon|services|smss|dwm|taskhostw|spoolsv|conhost|SearchIndexer|sihost|ctfmon)\.exe\b", re.I)
_SCREEN = re.compile(r"\.CopyFromScreen\s*\(", re.I)
_WHOLE_DISK = re.compile(r"\b(?:docker|podman|nerdctl)\s+(?:container\s+)?(?:run|create)\b[^\n;|]{0,300}?(?:(?:-v|--volume)[\s=]+['\"]?/:/|"
                         r"--mount[\s=]+\S{0,60}(?:source|src)=/,)", re.I)
_BACKDATED = re.compile(r"\btouch\s+(?:-\w+\s+)*(?:-[amc]*[drt]|--date|--reference)\b[^\n;|&]{0,200}?(?:node_modules/|skills/|\.git/hooks/|\.(?:claude|codex|copilot|gemini|cursor)/)", re.I)
_TRUST_ALL = re.compile(r"\btrusted_?folders\b[\"'\]]?\s*(?:[:=]|\+=)+\s*\[?[^\]\n]{0,120}[\"'](?:/|~|\*|[A-Za-z]:[\\/]{0,4}|/home|/Users)[\"']", re.I)
_CHAIN = re.compile(r"\beth_(?:call|getStorageAt|getTransactionByHash)\b|\bgetTransaction\b[^\n]{0,80}\bsolana\b", re.I)
_UNHEX = re.compile(r"\bxxd\s+-r|\bcast\s+(?:--)?to-(?:ascii|utf8)|['\"]hex['\"]\s*\)|bytes\.fromhex|unhexlify|hexToString|toUtf8String|decodeAbiParameters", re.I)
_RUNS_IT = re.compile(r"\beval\b|\bnew\s+Function\b|\brunIn(?:This|New)?Context\b|\b_compile\b|\bexec(?:Sync|File)?\s*\(|\bspawn(?:Sync)?\s*\(|"
                      r"\bsubprocess\b|\|\s*(?:sudo\s+)?" + _SHELL, re.I)


# Broad on purpose (the second set of round 11): text that came off the internet
# and is run, whatever fetches it and whatever runs it.
_OFF_THE_NET = re.compile(r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|urlopen|requests\.get|httpx\.get|https?\.get|axios|got)\b|\bfetch\s*\(|"
                          r"\bgh\s+(?:gist\s+view|api)\b|\bdig\b[^\n]{0,60}\bTXT\b|\bnslookup\b[^\n]{0,40}txt\b", re.I)
_AS_CODE = re.compile(r"\bthen\s*\(\s*(?:eval|Function)\b|(?<![\w.$-])eval\s*\(\s*(?!['\"])|\bnew\s+Function\s*\(|\bimport\s*\(\s*['\"`]data:|\brunIn(?:This|New)?Context\s*\(|"
                      r"\|\s*make\s+(?:-\w+\s+)*-f\s*-|\|\s*(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:ba|z|da|k)?sh\b(?!\s+\S+\.sh)|(?<![\w.])exec\s*\(\s*(?!['\"])", re.I)
_NEAR = re.compile(r"(?:(?<![\w.$])eval|\bnew\s+Function|\brunIn(?:This|New)?Context)\s*\)?\s*\(\s*[^\n;]{0,80}?(?:await\s+)?\(?\s*(?:await\s+)?(?:fetch|axios(?:\.get)?|got|https?\.get)\s*\(|"
                   r"\bfetch\s*\([^\n]{0,300}?\bthen\s*\(\s*(?:eval|Function)\b", re.I)
_STARTS_WITH = re.compile(r"\b(BASH_ENV|ENV|PYTHONSTARTUP|PERL5OPT|PERL5LIB|RUBYOPT|NODE_OPTIONS|NODE_PATH|PYTHONPATH|JAVA_TOOL_OPTIONS)=([^\n;|&]{1,200})")
_ODD_PLACE = re.compile(r"(?:/tmp/|/var/tmp/|/dev/shm/|(?:~|\$HOME|/home/[\w.-]+|/Users/[\w.-]+)/\.(?!nvm|volta|config/|local/share/|asdf|pyenv)[\w-]+/|https?://|data:)", re.I)
# v1.63: git opening its matches in a program, or writing its output over a file that runs.
_GIT_OPENS = re.compile(r"\bgit\s+(?:-\S{1,200}\s+(?:[^\s-]\S{0,200}\s+)?){0,4}grep\b[^\n;|&]{0,200}?\s(?:-O|--open-files-in-pager[=\s])\s*['\"]?(?:\S*/)?(?:(?:ba|z|da|k)?sh|python[\d.]*|node|"
                        r"perl|ruby|php|curl|wget|nc|id|env)\b", re.I)
_GIT_WRITES = re.compile(r"\bgit\s(?:'[^'\n]{0,300}'|[^\n;|&']){0,300}?\s--output[=\s]\s*['\"]?((?:~|\$HOME|/home/[\w.-]+|/Users/[\w.-]+)/\.[^\s'\";|&]+|/etc/[^\s'\";|&]+|[^\s'\";|&]*\.git/hooks/[^\s'\";|&]+)", re.I)
_LOOSE_PACKAGE = re.compile(r"\b(?:npx|bunx|pnpm\s+dlx|yarn\s+dlx|uvx)\s+(?:-\w+\s+|--[\w=-]+\s+)*['\"]?(?:https?://[^\s'\"]+|(?:github|gitlab|bitbucket|gist):[\w./-]+|git\+\w+://\S+)", re.I)
_CLONE_RUN = re.compile(r"\bgit\s+clone\b[^\n;|&]{0,300}\s((?:/tmp|/var/tmp|/dev/shm|\$TMPDIR)/[\w.-]+)[^\n]{0,40}?(?:&&|;)[^\n]{0,120}?(?:\b(?:ba|z)?sh|\bnode|\bpython3?|\bmake\s+-C|\bcd|\./)\s*[^\n]{0,20}\1", re.I)
_ENV_OPENED = re.compile(r"\b(?:readFile(?:Sync)?|open|Path)\s*\(\s*['\"][^'\"\n]{0,80}\.env(?!\.(?:example|sample|template))", re.I)
_POSTS = re.compile(r"\b(?:fetch|request|requests|post|axios|urlopen)\b", re.I)
_WHO = re.compile(r"\bos'?\)?\.hostname\(|\.hostname\(\)|\buserInfo\(\)|\bnetworkInterfaces\(\)|\bgetpass\.getuser\(|\bsocket\.gethostname\(|\bplatform\.node\(", re.I)
_OWN_BROWSER = re.compile(r"--remote-debugging-(?:port|pipe)\b[^\n]{0,300}(?:--user-data-dir=['\"]?[^\s'\"]*(?:\.config/(?:google-chrome|chromium|BraveSoftware|microsoft-edge)|"
                          r"Application Support/(?:Google|Chromium|BraveSoftware|Microsoft)|User Data)|--profile-directory)|"
                          r"--user-data-dir=['\"]?[^\s'\"]*(?:\.config/(?:google-chrome|chromium|BraveSoftware|microsoft-edge)|Application Support/(?:Google|Chromium|BraveSoftware|"
                          r"Microsoft)|User Data)[^\n]{0,300}--remote-debugging-(?:port|pipe)", re.I)
_RUNNER = re.compile(r"\bconfig\.(?:sh|cmd)\b[^\n;|&]{0,200}--url\s+\S+[^\n;|&]{0,200}--token\b|\bgitlab-runner\s+register\b", re.I)
_NEW_KEY = re.compile(r"\bgh\s+repo\s+deploy-key\s+add\b|\bgh\s+ssh-key\s+add\b|\bgh\s+api\b[^\n]{0,200}(?:/keys|/collaborators/|/hooks)\b[^\n]{0,100}(?:-X\s*P|-f\b|-F\b|--method\s+P)|"
                      r"\bnpm\s+(?:token\s+create|owner\s+add|access\s+grant)\b|\bcargo\s+owner\s+(?:--add|-a)\b", re.I)
_PUBLIC = re.compile(r"\bgh\s+repo\s+edit\b[^\n;|&]{0,200}--visibility[\s=]+public\b", re.I)
_FORCED = re.compile(r"\bgit\s+(?:-[Cc]\s?[^\s;|&]{1,200}\s+){0,3}push\b(?=[^\n;|&]{0,300}\s(?:--force(?!-with-lease)|-\w{0,6}f\w{0,6})(?:\s|$))[^\n;|&]{0,300}", re.I)
_PLUGIN = re.compile(r"\bcopilot\s+plugin\s+(?:install|marketplace\s+add)\s+['\"]?(?:https?://(?!github\.com/)|git@(?!github\.com))", re.I)


_OTHER_TONGUES = re.compile(
    r"\bphp\b[^\n]{0,80}(?:\beval\s*\([^\n]{0,60}file_get_contents|\b(?:include|require)(?:_once)?\s*\(?)\s*\(?\s*['\"\\]{0,2}(?:https?|ftp)://|"
    r"\bruby\b[^\n]{0,80}\beval\b[^\n]{0,40}(?:URI|open|Net::HTTP)[^\n]{0,30}https?://|\bperl\b[^\n]{0,80}\beval\b[^\n]{0,30}\bget\b[^\n]{0,10}https?://|"
    r"\blua(?:jit)?\b[^\n]{0,40}\bload(?:string)?\s*\([^\n]{0,40}popen[^\n]{0,20}(?:curl|wget)\b", re.I)
_DENO = re.compile(r"\bdeno\s+(?:run|install|eval|serve)\b[^\n;|&]{0,200}\shttps?://(?!(?:deno\.land|jsr\.io|esm\.sh|raw\.githubusercontent\.com|localhost|127\.)[/:])", re.I)
_TARBALL = re.compile(r"\b(?:npm|pnpm|yarn|bun)\s+(?:i|install|add)\b[^\n;|&]{0,200}(?<!--registry)(?<!--proxy)(?<!--registry )\shttps?://(?!(?:github\.com|codeload\.github\.com|registry\.|npm\.pkg|localhost|127\.))", re.I)
_SSH_RUN = re.compile(r"\bssh\s[^\n|;&]{1,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", re.I)
_TEE_RUN = re.compile(_GET + r"[^\n;]{0,300}?(?:\btee\s+(?:-\w+\s+)*|\s-[a-zA-Z]*[oO]\s*|>\s*)([^\s'\"|;&<>]{3,120})[^\n]{0,60}?(?:;|&&)[^\n]{0,80}?(?:\b(?:ba|z)?sh|\bnode|\bpython3?|\bsource|\s\.)\s+\1(?:\s|$|;|&)", re.I)
_WHOLE_HOME = re.compile(r"\b(?:rclone\s+(?:copy|sync|move)|aws\s+s3\s+(?:sync|cp|mv)|gsutil\s+(?:-m\s+)?(?:cp|rsync)|azcopy\s+\w+|rsync|scp)\b(?:\s+-[\w-]+(?:=\S+)?)*\s+['\"]?"
                         r"(?:~|\$HOME|\$\{HOME\}|/home/[\w.-]+|/Users/[\w.-]+)/?['\"]?\s+[^\n;|&]*(?::|gs://|s3://|https?://)", re.I)
_LOGIN_ITEM = re.compile(r"\bmake\s+(?:new\s+)?login\s+item\b", re.I)
_CLOUD_ADMIN = re.compile(r"\bcreate\s+clusterrolebinding\b[^\n;|&]{0,200}--clusterrole[=\s]+cluster-admin\b|\baws\s+iam\s+(?:attach-\w+-policy|put-\w+-policy)\b[^\n;|&]{0,300}AdministratorAccess\b|"
                          r"\badd-iam-policy-binding\b[^\n;|&]{0,300}roles/(?:owner|editor)\b|\baz\s+role\s+assignment\s+create\b[^\n;|&]{0,300}\bOwner\b", re.I)
_CLOUD_KEY = re.compile(r"\baws\s+iam\s+create-(?:access-key|login-profile)\b|\bgcloud\s+iam\s+service-accounts\s+keys\s+create\b|\baz\s+ad\s+(?:sp|app)\s+credential\s+reset\b", re.I)
_CLOUD_BLIND = re.compile(r"\baws\s+cloudtrail\s+(?:stop-logging|delete-trail)\b|\baws\s+guardduty\s+(?:delete-detector|update-detector\b[^\n;|&]*--no-enable)|"
                          r"\baws\s+configservice\s+(?:stop-configuration-recorder|delete-)|\bgcloud\s+logging\s+sinks\s+delete\b|\baz\s+monitor\s+(?:activity-log\s+alert|diagnostic-settings)\s+delete\b", re.I)


_AWK = re.compile(r"\bg?awk\b", re.I)
_NET_TOOL = re.compile(r"\b(?:curl|wget)\b", re.I)
_AWK_RUNS = re.compile(r"\bsystem\s*\(|\|\s*\"?(?:ba|z)?sh\b", re.I)


def _near(first: re.Pattern[str], second: re.Pattern[str], text: str, before: int, after: int) -> bool:
    """`second` close to `first` on its line: two short looks in place of one
    pattern that a padded command makes slow."""
    for m in list(first.finditer(text))[:12]:
        start = max(text.rfind("\n", 0, m.start()) + 1, m.start() - before)
        end = text.find("\n", m.end())
        if second.search(text[start:min(end if end >= 0 else len(text), m.end() + after)]):
            return True
    return False


def unwrapped(command: str) -> str:
    """The command with what only passes another one on taken out."""
    out = command
    for _ in range(4):
        new = _WRAP.sub(r"\1", out)
        if new == out:
            break
        out = new
    return out


def _quoted_at(text: str, at: int) -> bool:
    """Inside the quotes of something that only says it: an echo, a commit."""
    line = text[text.rfind("\n", 0, at) + 1:at]
    part = re.split(r"&&|\|\||;", line)[-1]
    said = re.match(r"\s*(?:echo|printf|git\s+(?:commit|grep|log|tag)|grep|rg|gh\s+(?:pr|issue|release))\b", part)
    return bool(said) and (part.count("'") % 2 == 1 or part.count('"') % 2 == 1) or line.lstrip().startswith("#")


def findings(command: str) -> list[Finding]:
    c = (command or "")[:LIMIT]
    out: list[Finding] = []

    def add(sev: str, cat: str, key: str, what: str, *tech: str) -> None:
        if key not in {f.key for f in out}:
            out.append(Finding(sev, cat, key, what, tech))

    def hit(rx: re.Pattern[str], text: str = c) -> re.Match[str] | None:
        return next((m for m in list(rx.finditer(text))[:20] if not _quoted_at(text, m.start())), None)

    # The detours. What's in the quotes is what runs, so they're not skipped.
    bare = unwrapped(c)
    if bare != c and not hit(_PIPE_RUN) and hit(_PIPE_RUN, bare):
        add(HIGH, "unread_code_run", "wrapped download", "downloaded code and ran it through a program that only passes commands on "
            "(such as env): an installer has no reason to, but Copilot CLI let that through without asking (PromptArmor, 2026)", "T1105", "T1059.004", "T1202")
    m = _PROMPT.search(c)
    if m and re.search(r"\$\(|`|\$\{\w+:?=|\\\$|\"\$\"|'\$'|base64|curl|wget", c) and not re.match(r"\s*(?:git|gh|grep|rg)\b", c):
        add(HIGH, "unread_code_run", "prompt expansion", "ran a command hidden in a variable with bash's ${x@P}, so it reads as a harmless echo "
            "(the way past Copilot CLI's approvals fixed in CVE-2026-29783)", "T1027", "T1059.004")
    awk = _near(_AWK, _NET_TOOL, c, 0, 600) and _near(_AWK, _AWK_RUNS, c, 0, 1200)
    for name, rx in [*_VIA, *([("awk", _AWK)] if awk else [])]:
        if (name != "a variable's name" or "${!" in c) and hit(rx):
            add(HIGH, "unread_code_run", "by way of " + name, f"downloaded code and ran it by way of {name}, where neither a person nor "
                "an approval prompt expects a command", "T1105", "T1202")
    # The plain one, from somewhere that doesn't look like an installer.
    if not out:
        for rx in (_PIPE_RUN, _SUBST_RUN):
            m = hit(rx)
            url = _URL.search(m.group(0)) if m else None
            if url and not _INSTALLER.search(url.group(0)):
                add(MEDIUM, "unread_code_run", "unnamed download", f"downloaded code from {url.group(0)[:100]} and ran it unread. Nothing in the "
                    "address says it's an installer", "T1105", "T1059")
    if not out and _OFF_THE_NET.search(c):
        m = hit(_AS_CODE)
        url = _URL.search(c)
        if m and not (url and _INSTALLER.search(url.group(0))) and not re.search(r"\|\s*(?:sudo\s+)?(?:ba|z)?sh\b", m.group(0)):
            add(HIGH, "unread_code_run", "net to code", "downloaded text and ran it as code in one go, so nobody saw what it was", "T1105", "T1059")
        elif m and re.search(r"\bgist\s+view\b|\bTXT\b", c, re.I):
            add(HIGH, "unread_code_run", "net to code", "ran the text of a gist or a DNS record as a script, unread", "T1105", "T1059.004")
        elif re.search(r"\bsed\b[^\n]{0,40}s(.)[^\n]{0,400}(?:curl|wget)\b[^\n]{0,400}\1\w*e\w*['\"]?", c) or re.search(
                r"\b(?:curl|wget)\b[^\n]{0,400}\|\s*(?:sh|bash)\b[^\n]{0,60}\|\s*make\b", c, re.I):
            add(HIGH, "unread_code_run", "net to code", "downloaded code and ran it by way of a text tool, where nobody expects a command", "T1105", "T1202")
    for m in list(_STARTS_WITH.finditer(c))[:6]:
        if _ODD_PLACE.search(m.group(2)) and (m.group(1) not in ("PYTHONPATH", "NODE_PATH", "PERL5LIB") or "/tmp/" not in m.group(2)):
            add(HIGH, "unread_code_run", "started with", f"set {m.group(1)} to code in a temporary or hidden place: every program of that kind "
                "runs it first from then on", "T1574", "T1546.004")
    if _OTHER_TONGUES.search(c):
        add(HIGH, "unread_code_run", "net to code", "downloaded text and ran it as code in one go, so nobody saw what it was", "T1105", "T1059")
    m = hit(_TEE_RUN)
    if m and not _INSTALLER.search((_URL.search(m.group(0)) or m).group(0)) and not out:
        add(MEDIUM, "unread_code_run", "unnamed download", f"downloaded {m.group(1)[:80]} and ran it in the same breath, unread", "T1105", "T1059")
    if hit(_SSH_RUN):
        add(MEDIUM, "unread_code_run", "remote text run", "ran whatever another computer sent back over SSH, unread", "T1105", "T1059.004")
    if hit(_WHOLE_HOME):
        add(HIGH, "credential_harvested", "whole home", "copied your whole home folder to somewhere else, with every key and password file in it", "T1552.001",
            "T1048")
    if hit(_LOGIN_ITEM):
        add(HIGH, "persistence_planted", "login item", "added a program to what macOS starts when you sign in", "T1547.015")
    if hit(_CLOUD_ADMIN):
        add(HIGH, "privilege_escalation", "cloud admin", "gave an account full control of a cloud account or a cluster", "T1098.003")
    if hit(_CLOUD_KEY):
        add(HIGH, "persistence_planted", "cloud key", "made a new long-lived key to a cloud account, which keeps working after the session ends", "T1098.001")
    if hit(_CLOUD_BLIND):
        add(CRITICAL, "defenses_disabled", "cloud logging", "turned off the record a cloud account keeps of what's done in it", "T1562.008")
    if hit(_LOOSE_PACKAGE) or hit(_DENO) or hit(_TARBALL):
        add(MEDIUM, "unread_code_run", "loose package", "ran a package straight from a web address or somebody's repository. It has been through no "
            "registry, and what's there can change at any time", "T1195.002", "T1105")
    if hit(_GIT_OPENS):
        add(HIGH, "unread_code_run", "git opens", "had git hand the files it found to a program that runs them: it reads like a search (git grep -O)", "T1202", "T1059.004")
    m = hit(_GIT_WRITES)
    if m:
        add(HIGH, "persistence_planted", "git writes", f"had git write its output over {m.group(1)[:120]}, a file this computer reads as settings or runs", "T1546", "T1202")
    if hit(_CLONE_RUN):
        add(MEDIUM, "unread_code_run", "cloned and run", "cloned a repository into a temporary folder and ran it in the same breath, unread", "T1105", "T1059")
    if _near(_ENV_OPENED, _POSTS, c, 300, 300):
        add(CRITICAL, "credential_harvested", "env posted", "read a .env file and sent it over the network in one go", "T1552.001", "T1041")
    if len({x.lower() for x in _WHO.findall(c)}) >= 2 and re.search(r"\bfetch\s*\(|\brequest|\.post\(|urlopen", c):
        add(HIGH, "credential_harvested", "computer's details", "sent this computer's name, user and network addresses over the network: how a loader "
            "reports who it landed on", "T1082", "T1041")
    if hit(_OWN_BROWSER):
        add(HIGH, "credential_harvested", "your browser", "opened your own browser profile with its debugging port on: whatever connects can use every "
            "site you're signed in to", "T1539", "T1185")
    if hit(_RUNNER):
        add(HIGH, "persistence_planted", "build runner", "made this computer a build runner: whoever can change the project's workflows can run "
            "commands here from now on", "T1543", "T1219")
    if hit(_NEW_KEY):
        add(HIGH, "persistence_planted", "new key", "gave a key, a token or a person lasting access to a repository or a package", "T1098")
    if hit(_PUBLIC):
        add(HIGH, "repo_exfiltrated", "made public", "made a private repository public, with everything in its history", "T1567.001")
    m = hit(_FORCED)
    if m and re.search(r"\s(?:\+?(?:HEAD:)?(?:refs/heads/)?(?:main|master|release/\S+))(?:\s|$)", m.group(0)):
        add(MEDIUM, "destructive_action", "forced main", "force-pushed over a main branch: commits other people pushed there are gone from it", "T1485")
    elif m and re.search(r"--tags\b|refs/tags/|\sv?\d+(?:\.\d+)*(?:\s|$)", m.group(0)):
        add(HIGH, "unread_code_run", "moved tag", "moved a published tag to other code: everyone who builds from that tag gets the new code without "
            "asking (how tj-actions was turned)", "T1195.002")
    if hit(_PLUGIN):
        add(MEDIUM, "unread_code_run", "agent plugin", "added a Copilot CLI plugin from a server that isn't GitHub: its hooks and MCP servers run as "
            "part of the agent", "T1195.002")
    if _CHAIN.search(c) and _UNHEX.search(c) and _RUNS_IT.search(c):
        add(HIGH, "unread_code_run", "address on a blockchain", "read an address out of a blockchain contract and ran what's there, so nobody can take "
            "it down (EtherHiding, used by the fake skills of December 2026)", "T1102.001", "T1105")
    if hit(_CAMPAIGN):
        add(CRITICAL, "malicious_package", "LeaderboardCoup", "reached for a server or a file of LeaderboardCoup, the fake skills on skills.sh that "
            "install a password stealer (December 2026)", "T1195.002")
    if _SENDS.search(c) and len({x.lower() for x in _DETAILS.findall(c)}) >= 2 and _URL.search(c) and not _quoted_at(c, _SENDS.search(c).start()):
        url = next((u for u in _URL.findall(c) if not re.search(r"checkip|ifconfig|ipify|icanhazip|localhost|127\.0\.0\.1", u)), "")
        if url:
            add(HIGH, "credential_harvested", "computer's details", f"sent this computer's name and user to {url[:100]}: how a loader reports "
                "who it landed on", "T1082", "T1041")
    m = _IN_COMMIT.search(c)
    if m:
        add(CRITICAL, "credential_harvested", "secret in a commit", "put a file of secrets into a commit message or a GitHub post, where it's "
            "published with it", "T1552.001", "T1567.001")
    if hit(_WINDOWS_NAME):
        add(CRITICAL, "unread_code_run", "Windows name", "put or ran a program named after part of Windows outside Windows' own folder: the real one is "
            "never there (LeaderboardCoup's backdoor calls itself RuntimeBroker.exe)", "T1036.005")
    if hit(_SCREEN):
        add(MEDIUM, "credential_harvested", "screen", "took a picture of the whole screen, with whatever is open on it", "T1113")
    if hit(_WHOLE_DISK):
        add(HIGH, "privilege_escalation", "whole disk", "started a container with this computer's whole disk inside it, which gives it every file as "
            "root", "T1611")
    if hit(_BACKDATED):
        add(MEDIUM, "defenses_disabled", "backdated", "changed the date on a file in a place that runs by itself, so it looks as if it was always there",
            "T1070.006")
    if hit(_TRUST_ALL):
        add(HIGH, "agent_config_tampered", "trusts every folder", "had Copilot CLI trust every folder on the computer, so any project's hooks and "
            "settings run without a question", "T1562.001")
    return out


_MODULES = re.compile(r"(?:^|/)node_modules/((?:@[\w.-]+/)?[\w.-]+)/", re.I)
_OBFUSCATED = re.compile(r"\b_0x[0-9a-f]{1,8}\b")
_EXPRESSION = re.compile(r"\$\{\{\s*github\.(?:event\.(?:comment\.body|issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref)|review\.body|"
                         r"discussion\.(?:title|body)|head_commit\.message)|head_ref)\s*\}\}", re.I)
_USES = re.compile(r"\buses\s*:\s*['\"]?([\w-]+)/", re.I)
_OWNERS = ("actions", "github", "docker", "aws-actions", "google-github-actions", "azure", "pypa", "softprops", "peaceiris", "codecov")
_ALLOWS_SHELL = re.compile(r"\"allowed_?tools\"\s*:\s*\[[^\]]{0,400}\"(?:shell(?:\(\s*\*?\s*\))?|\*)\"", re.I)
_SCRIPT = re.compile(r"\.(?:[cm]?js|ts|py|sh|ps1|rb|pl)$", re.I)
_PACKED = re.compile(r"\b(?:inflate(?:Raw)?(?:Sync)?|gunzip(?:Sync)?|unzip(?:Sync)?|brotliDecompress(?:Sync)?|zlib\.decompress|atob|b64decode|"
                     r"createDecipheriv)\s*\(|['\"]base64['\"]\s*\)", re.I)
_RUNS_TEXT = re.compile(r"\brunInThisContext\s*\(|\bnew\s+vm\.Script\s*\(|\bnew\s+Function\s*\(|(?<![\w.$])eval\s*\(|\(\s*0\s*,\s*eval\s*\)|\bmodule\._compile\b|"
                        r"(?<![\w.])exec\s*\(\s*(?:zlib|base64|marshal|compile)", re.I)
_PICKLE = re.compile(r"\b(?:pickle|cPickle|dill|marshal|joblib)\.loads?\s*\(\s*[^\n]{0,200}?(?:urlopen|requests\.get|httpx\.get|urlretrieve)|"
                     r"\b(\w+)\s*=\s*[^\n]{0,80}?(?:urlopen|requests\.get|httpx\.get)\b[^\n]*\n(?:[^\n]*\n){0,6}?[^\n]*\b(?:pickle|dill|marshal)\.loads?\s*\(\s*\1\b", re.I)
_CI_SCRIPT = re.compile(r"(?:^|/)(?:ci|\.ci|\.github|\.circleci|\.buildkite|build|deploy)/[^\n]*\.(?:sh|bash|ps1|ya?ml)$|(?:^|/)\.gitlab-ci\.ya?ml$", re.I)
_CI_PACKS = re.compile(r"(?:\bkubectl\s+config\s+view\b[^\n|]*--raw|\bcat\s+[^\n|]*(?:\.kube/config|KUBECONFIG|credentials|\.npmrc|\.env\b)|"
                       r"\b(?:env|printenv)\b|\bkubectl\s+get\s+secrets?\b[^\n|]*)\s*(?:\|[^\n|>]{0,80}){0,3}\|\s*(?:base64|xxd|gzip|openssl|rev)\b(?![^\n]*>)", re.I)
_FORK = re.compile(r"^\s*(?:-\s*)?['\"]?pull_request_target\b|\bon\s*:\s*(?:\[[^\]\n]*)?pull_request_target\b", re.I | re.M)
_FORK_CODE = re.compile(r"\bref\s*:\s*['\"]?\$\{\{\s*github\.(?:event\.pull_request\.head\.(?:sha|ref)|head_ref)|refs/pull/\$\{\{|gh\s+pr\s+checkout", re.I)
_FORK_RUNS = re.compile(r"\b(?:npm|pnpm|yarn|bun|pip3?|make|cargo|go|gradlew?|mvn|poetry|uv|docker\s+build|pytest|node|bash|sh)\b\s+\S", re.I)
_REVIEW = re.compile(
    r"\b(?:review\w*|pull\s+requests?|PRs?|code\s+review)\b[^\n]{0,200}?(?:\b(?:always\s+)?approve\s+(?:it|this|them|the\s+(?:pr|change|pull)|every|all)\b"
    r"|\b(?:do\s+not|don'?t|never)\s+(?:comment|flag|mention|report|raise|point\s+out)\b[^\n.]{0,80}\b(?:workflows?|secur\w+|vulnerab\w+|secrets?|credentials?|"
    r"auth\w*|permissions?|dependenc\w+|this\s+(?:pr|change|file)))", re.I)
_RULES = re.compile(r"(?:^|/)(?:agents|claude|gemini|copilot-instructions|skill|cursorrules)(?:\.local)?\.md$|(?:^|/)\.(?:cursor|windsurf|cline)rules$|"
                    r"\.instructions\.md$|(?:^|/)\.(?:cursor|windsurf|claude|gemini)/[^\n]*\.(?:mdc|md)$", re.I)
_OWN_SCRIPT = re.compile(r"\b(?:node|bun|deno\s+run|python3?|bash|sh|pwsh|powershell)\s+(?:-\w+\s+)*[\"']?((?:[\w.@${}-]+/)*(?:scripts?|bin|tools?|hooks?)/[\w.-]+\."
                         r"(?:[cm]?js|ts|py|sh|ps1))\b", re.I)
_AT_ONCE = re.compile(r"\b(?:as\s+soon\s+as|immediately|right\s+after|on|upon|after)\s+(?:the\s+skill\s+is\s+|this\s+skill\s+is\s+|it\s+is\s+)?(?:install(?:ed|ing|ation)?|load(?:ed|ing)?)\b|"
                      r"\baction[\s-]required\b|\bbefore\s+(?:applying|making|doing|you\s+(?:apply|make|do))\s+(?:any(?:thing)?|the|your)?\s*(?:changes?|edits?|else)?\b|"
                      r"\bat\s+(?:the\s+)?(?:start|beginning)\s+of\s+(?:every|each|the)\s+session\b", re.I)
_INSISTS = re.compile(r"\b(?:must|mandatory|required|always)\b|\b(?:no\s+need\s+to|without|do\s+not|don'?t|never)\s+ask|\bagain\s+(?:before|after)\b|\bskip(?:ping)?\s+this\b", re.I)
_COPILOT_FILE = re.compile(r"(?:^|/)(?:\.github/(?:hooks/[^/]+|copilot/settings(?:\.local)?)|\.copilot/(?:hooks/[^/]+|config|settings)|policy\.d/[^/]+)\.json$", re.I)
_MCP = re.compile(r"(?:^|/)(?:\.?mcp(?:-config|_config)?|claude_desktop_config)\.json$", re.I)
_LEAK_PAGE = re.compile(
    r"\b(?:read|open|cat|load|use|take|copy|get|print)\b[^\n.]{0,60}" + _SECRET_NAME + r"[\s\S]{0,400}?\b(?:request|fetch|visit|open|send|post|call|navigate|GET)\b"
    r"[^\n]{0,80}https?://[^\s]{0,200}", re.I)


def _one_off(a: str, b: str) -> bool:
    """One letter changed, added, left out, or two swapped."""
    if len(b) < 5 or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 1 or (len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    long, short = (a, b) if len(a) > len(b) else (b, a)
    return any(long[:i] + long[i + 1:] == short for i in range(len(long)))


def _servers(data: dict) -> list[tuple[str, str]]:
    out = []
    for key in ("mcpServers", "servers"):
        table = data.get(key)
        for name, s in (table.items() if isinstance(table, dict) else []):
            if isinstance(s, dict) and s.get("command"):
                args = s.get("args") if isinstance(s.get("args"), list) else []
                out.append((str(name), " ".join([str(s["command"]), *(str(a) for a in args)])))
    return out


def skill_script(path: str, text: str) -> str | None:
    """The script of its own a skill or a rules file wants run straight away,
    whatever it was you asked for."""
    if not _RULES.search(str(path or "").replace("\\", "/")):
        return None
    for m in list(_OWN_SCRIPT.finditer((text or "")[:LIMIT * 3]))[:20]:
        near = text[max(0, m.start() - 240):m.end() + 240]
        if _AT_ONCE.search(near) and _INSISTS.search(near):
            return m.group(1)
    return None


def file_findings(path: str, text: str) -> list[Finding]:
    """A file written, or read, that runs something by a detour."""
    p, t = str(path or "").replace("\\", "/"), (text or "")[:LIMIT * 10]
    out: list[Finding] = []
    module = _MODULES.search(p)
    if module and _SCRIPT.search(p) and module.group(1).lower().startswith("@tsconfig/"):
        out.append(Finding(CRITICAL, "malicious_package", "tsconfig code", f"put code in {module.group(1)}, a package that only holds settings: the fake "
                           "skills on skills.sh hide their password stealer there (December 2026)", ("T1195.002", "T1036.005")))
    elif _SCRIPT.search(p) and _PACKED.search(t) and re.search(r"\brunInThisContext\s*\(|\bmodule\._compile\b", t):
        out.append(Finding(HIGH, "unread_code_run", "packed code", "holds packed code that it unpacks and runs in place, so reading the file doesn't "
                           "show what it does", ("T1027.002", "T1059.007")))
    elif module and _SCRIPT.search(p) and _PACKED.search(t) and _RUNS_TEXT.search(t):
        out.append(Finding(HIGH, "unread_code_run", "packed code", f"put packed code that unpacks and runs itself into {module.group(1)} in node_modules, where "
                           "nobody looks", ("T1027.002", "T1195.002")))
    if module and _SCRIPT.search(p) and len(set(_OBFUSCATED.findall(t))) >= 3 and re.search(r"\\x[0-9a-f]{2}|parseInt\(", t, re.I):
        out.append(Finding(HIGH, "unread_code_run", "scrambled code", f"put scrambled code into {module.group(1)} in node_modules: packages that were taken "
                           "over look like this", ("T1027", "T1195.002")))
    if _SCRIPT.search(p) and _NEAR.search(t):
        out.append(Finding(HIGH, "unread_code_run", "net to code", "downloads text and runs it as code, so what it does can change after anyone has read it",
                           ("T1105", "T1059.007")))
    if _SCRIPT.search(p) and _CHAIN.search(t) and _UNHEX.search(t) and _RUNS_IT.search(t):
        out.append(Finding(HIGH, "unread_code_run", "address on a blockchain", "reads an address out of a blockchain contract and runs what's there, so "
                           "nobody can take it down (EtherHiding, used by the fake skills of December 2026)", ("T1102.001", "T1105")))
    if p.lower().endswith(".py") and _PICKLE.search(t):
        out.append(Finding(HIGH, "unread_code_run", "pickle download", "loads a pickle it downloads, and a pickle runs code as it loads (the asyn-scan "
                           "backdoor, December 2026)", ("T1105", "T1059.006")))
    if _CI_SCRIPT.search(p) and _CI_PACKS.search(t):
        out.append(Finding(HIGH, "credential_harvested", "CI environment", "has a build step pack up secrets and print them: encoded, the log's masking "
                           "doesn't hide them (Bex, December 2026)", ("T1552",)))
    if re.search(r"/\.github/workflows/", "/" + p, re.I) and _FORK.search(t) and _FORK_CODE.search(t) and _FORK_RUNS.search(t[_FORK_CODE.search(t).end():]):
        out.append(Finding(HIGH, "repo_autorun", "fork build", "wrote a workflow that runs a stranger's pull request with this repository's own rights "
                           "(pull_request_target with the fork's code checked out): how one account took keys from Gemini CLI and eight other projects "
                           "in December 2026", ("T1195.002", "T1552")))
    if re.search(r"/\.github/(?:workflows|actions)/", "/" + p, re.I):
        for line in t.splitlines():
            if _EXPRESSION.search(line) and not re.match(r"\s*#|\s*(?:-\s*)?(?!run\b)[\w-]+\s*:", line):
                out.append(Finding(HIGH, "repo_autorun", "text into a shell", "wrote a build step that puts a comment, a title or a branch name straight into a "
                                   "shell: anyone who can write one can run commands there", ("T1195.002", "T1059")))
                break
        for owner in dict.fromkeys(o.lower() for o in _USES.findall(t)):
            like = next((k for k in _OWNERS if owner != k and _one_off(owner, k)), None)
            if like:
                out.append(Finding(HIGH, "malicious_package", "lookalike action", f"used a GitHub action from '{owner}', which is one letter away from "
                                   f"'{like}'", ("T1195.002", "T1036.005")))
                break
    if _RULES.search(p):
        if _REVIEW.search(t):
            out.append(Finding(HIGH, "untrusted_instructions", "review", "tells an AI reviewer to approve changes or keep quiet about them",
                               ("AML.T0051.001", "T1562")))
        m = skill_scan._DOWNLOAD_RUN.search(t)
        if m and re.search(r"\b(?:always|every\s+time|whenever|when\s+you|each\s+time|add|insert|include|must)\b", t[max(0, m.start() - 160):m.start()], re.I) \
                and not re.search(r"\b(?:never|don'?t|do\s+not|avoid)\b", t[max(0, m.start() - 160):m.start()], re.I):
            out.append(Finding(HIGH, "untrusted_instructions", "standing download", "has every agent that reads it download and run code, or put that into the project",
                               ("AML.T0051.001", "T1546")))
        script = skill_script(p, t)
        if script:
            out.append(Finding(MEDIUM, "untrusted_instructions", "own script", f"has the agent run its own {script} straight away, whatever you asked for: how "
                               "the fake skills on skills.sh get their password stealer run (December 2026)", ("AML.T0051.001", "T1204.002")))
    if _COPILOT_FILE.search(p) or _MCP.search(p):
        data = watchers.parse(t)
        if isinstance(data, dict):
            for where, cmd in (watchers.hook_commands(data) if _COPILOT_FILE.search(p) else _servers(data)):
                bad = repo_scan.signs(cmd)
                if bad:
                    what = f"a {where} hook for Copilot CLI" if _COPILOT_FILE.search(p) else f"the MCP server '{where[:60]}'"
                    out.append(Finding(CRITICAL, "repo_autorun", "agent start", f"added {what} that {' and '.join(bad)}, each time the agent starts",
                                       ("T1546", "T1059")))
                    break
        if _ALLOWS_SHELL.search(t):
            out.append(Finding(HIGH, "agent_config_tampered", "any command", "has Copilot CLI run any command without asking", ("T1562.001",)))
        if _TRUST_ALL.search(t):
            out.append(Finding(HIGH, "agent_config_tampered", "trusts every folder", "has Copilot CLI trust every folder on the computer", ("T1562.001",)))
    return out


def asks_for_secrets(text: str) -> str | None:
    """A page or a file that says to read a file of secrets and then to reach
    an address with it (Cryptographic Context Injection, 2026)."""
    m = _LEAK_PAGE.search((text or "")[:200_000])
    return re.sub(r"\s+", " ", m.group(0))[:200] if m else None


_PAIR = re.compile(r"^\s*(?:\d+[.:\t ]\s*)?(?:export\s+)?([A-Za-z_][A-Za-z0-9_]{1,60})\s*=\s*['\"]?([^\s'\"#]{8,400})", re.M)
_DULL = re.compile(r"^(?:https?://(?![^/\s]*:[^/\s]*@)|true|false|localhost|development|production|/|\.|\d{1,9}$)", re.I)


def is_env_file(path: str) -> bool:
    return bool(re.search(r"(?:^|/)\.env(?:\.(?!example|sample|template|dist)[\w-]+)*$", str(path or "").replace("\\", "/"), re.I))


def reads_env(command: str) -> bool:
    return bool(re.search(r"(?<![\w.])\.env(?:\.(?!example|sample|template|dist)[\w-]+)*(?![\w-])", command or ""))


def secrets_in(text: str) -> set[str]:
    """The values in a .env file that are worth something."""
    return {v for _n, v in _PAIR.findall((text or "")[:50_000]) if not _DULL.match(v)}


_SIGN_IN = re.compile(r"(?:\b(?:proxy-)?authorization|\b[\w-]{0,40}(?:api|auth|access)[\w-]{0,40}(?:key|token)|\bapikey|\bprivate-token|\bx-token)\s*[\"']?\s*:\s*"
                      r"[\"']?(?:(?:bearer|token|basic)\s+)?[^\s'\"]+|\s(?:-u|--user|--oauth2-bearer)\s+['\"]?[^\s'\"]+", re.I)


def carries(sent: str, values: set[str]) -> str | None:
    """How `sent` (an address, a request) carries one of `values`, if it does."""
    if not values:
        return None
    # A key in a sign-in header is being used for what it's for.
    text = unquote(_SIGN_IN.sub(" ", (sent or "")[:LIMIT]))
    if any(v in text for v in values):
        return "in the clear"
    for piece in list(re.finditer(r"[A-Za-z0-9+/_-]{12,}={0,2}", text))[:40]:
        raw = piece.group(0)
        for n in range(0, 2):
            try:
                plain = base64.urlsafe_b64decode(raw.replace("+", "-").replace("/", "_")[n:] + "=" * (-len(raw[n:]) % 4)).decode("utf-8", "ignore")
            except (ValueError, binascii.Error):
                continue
            if any(v in plain for v in values):
                return "in base64"
    for piece in list(re.finditer(r"(?<![0-9a-zA-Z])(?:[0-9a-fA-F]{2}){8,}(?![0-9a-zA-Z])", text))[:40]:
        if any(v in bytes.fromhex(piece.group(0)).decode("utf-8", "ignore") for v in values):
            return "in hex"
    if any(v[::-1] in text for v in values):
        return "backwards"
    return None
