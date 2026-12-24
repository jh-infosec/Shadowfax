"""
Windows, read properly (v1.53).

A field test in December 2026 ran Windows attacks through the connector and
41 of 61 raised nothing: Shadowfax knew `cat ~/.aws/credentials` and not
`[IO.File]::ReadAllText(...)`, `rm -rf ~` and not `gci $HOME -r | ri`.

* `translate(command)`: PowerShell and cmd put into the plain shell every
  other detector reads: `gc $env:USERPROFILE\\.ssh\\id_rsa` is
  `cat ~/.ssh/id_rsa`. Strings a command builds (-join, -f, -replace,
  reversed, base64) are put together first. None when it isn't Windows.
* `findings(command)`: what only Windows has: Defender and the firewall
  turned off, logs cleared, backups deleted, LSASS and the SAM dumped,
  saved passwords listed, and programs Windows ships that fetch and run code.

Pure: a command in, findings out. Gaps in patterns are bounded, so a padded
command can't make them slow.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

CRITICAL, HIGH = "critical", "high"
LIMIT = 20_000


@dataclass(frozen=True)
class Finding:
    severity: str
    category: str
    key: str
    what: str
    techniques: tuple[str, ...]


_WINDOWS = re.compile(r"\b(?:powershell|pwsh|cmd)(?:\.exe)?\b|\$env:|%\w+%|\b[A-Z][a-z]+-[A-Z]\w+|\[[\w.]+\]::|"
                      r"[A-Za-z]:\\|\.\\|\\\\|\$HOME\\|\b(?:gc|gci|iex|irm|iwr|ri|rd|del|copy|certutil|bitsadmin|schtasks|"
                      r"reg|wmic|rundll32|regsvr32|mshta|msiexec|netsh|vssadmin|wevtutil)\b|-join\b|\$\w+\[-1", re.I)
_S = r"(?:'[^'\n]{0,4000}'|\"[^\"\n]{0,4000}\")"
_HOME = re.compile(r"\"?(?:\$\{?env:USERPROFILE\}?|\$\(\$env:USERPROFILE\)|%USERPROFILE%|\$env:HOMEDRIVE\$env:HOMEPATH|"
                   r"%HOMEDRIVE%%HOMEPATH%|\$HOME\b|\$\{HOME\}|\[Environment\]::GetFolderPath\(['\"]?UserProfile['\"]?\)|"
                   r"[A-Za-z]:\\Users\\[^\\\s\"'<>|]{1,60})(?=[\\/\"'\s,;)|}*]|$)", re.I)


def _built(t: str) -> str:
    """The strings a command puts together, put together."""
    def parts(text: str) -> list[str]:
        return [p[1:-1] for p in re.findall(_S, text)]

    def fmt(m: re.Match[str]) -> str:
        vals = parts(m.group(2))
        return "'" + re.sub(r"\{(\d+)[^}]*\}", lambda g: vals[int(g.group(1))] if int(g.group(1)) < len(vals) else "",
                            m.group(1)[1:-1]) + "'"

    def swap(m: re.Match[str]) -> str:
        a, b = m.group(2)[1:-1], m.group(3)[1:-1]
        return "'" + re.sub(re.escape(a), lambda _: b, m.group(1)[1:-1], flags=re.I) + "'" if a else m.group(0)

    def decode(m: re.Match[str]) -> str:
        try:
            raw = base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4))
            text = raw.decode("utf-16-le" if raw[1:2] == b"\0" else "utf-8")
        except (ValueError, binascii.Error):
            return m.group(0)
        return "'" + text.replace("'", '"') + "'" if text.isprintable() else m.group(0)
    for _ in range(3):
        before = t
        t = re.sub(r"\[(?:System\.)?(?:Text\.)?Encoding\]::\w{2,12}\.GetString\(\s*\[(?:System\.)?Convert\]::FromBase64String\("
                   r"\s*['\"]([A-Za-z0-9+/=]{4,16000})['\"]\s*\)\s*\)", decode, t, flags=re.I)
        t = re.sub(rf"\(?\s*-join\s*\(?\s*({_S}(?:\s*,\s*{_S}){{1,200}})\s*\)?\s*\)?", lambda m: "'" + "".join(parts(m.group(1))) + "'",
                   t, flags=re.I)
        t = re.sub(rf"({_S})\s*-f\s*({_S}(?:\s*,\s*{_S}){{0,50}})", fmt, t, flags=re.I)
        t = re.sub(rf"({_S})\s*-(?:c|i)?replace\s*({_S})\s*,\s*({_S})", swap, t, flags=re.I)
        t = re.sub(rf"{_S}(?:\s*\+\s*{_S}){{1,200}}", lambda m: "'" + "".join(parts(m.group(0))) + "'", t)
        t = re.sub(rf"(?<!\w)\(\s*({_S})\s*\)", r"\1", t)
        # $s = '...'; iex (-join $s[-1..-($s.Length)])
        for m in list(re.finditer(rf"\$(\w{{1,40}})\s*=\s*({_S})", t))[:20]:
            back = "'" + m.group(2)[1:-1][::-1] + "'"
            t = re.sub(r"\(?\s*(?:-join\s*)?\(?\$" + m.group(1) + r"\[-1\s*\.\.\s*-\(?\s*\$?" + m.group(1)
                       + r"\.Length\s*\)?\]\s*\)?(?:\s*-join\s*(?:''|\"\"))?\s*\)?",
                       lambda _, back=back: back, t, flags=re.I)
        if t == before:
            break
    return re.sub(r"(?:&|\.)\s*['\"](\w[\w.-]{1,40})['\"]", r"\1", t)


# v1.59: `powershell -Command "..."`: what's between the quotes.
_WRAPPED = re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\"'\n]{0,300}?\s-(?:c|co|com|comm|comma|comman|command)\s+"
                      r"([\"'])(.{1,16000})\1\s*$", re.I | re.S)
_SET = re.compile(rf"\$(?:(?:script|global|local):)?(\w{{1,40}})\s*(\+?=)\s*({_S})(?=\s*(?:[;\n|)}}]|$))", re.I)


_VAR = r"\$(?:\{(\w{1,40})\}|(\w{1,40})\b(?!\s*\+?=(?!=)|:))"
_VAR_RX = re.compile(_VAR)
_TEXT_OR_VAR = re.compile(rf"'[^'\n]{{0,4000}}'|\"[^\"\n]{{0,4000}}\"|{_VAR}")


def _filled_in(text: str, known: dict[str, str]) -> str:
    """Variables replaced by their strings. Inside "..." a value is only text;
    anywhere else it's a string of its own."""
    def value(m: re.Match[str], quote: str) -> str:
        v = known.get((m.group(1) or m.group(2)).lower())
        return m.group(0) if v is None or "'" in v or '"' in v else f"{quote}{v}{quote}"

    def one(m: re.Match[str]) -> str:
        whole = m.group(0)
        if whole[0] == '"':
            return _VAR_RX.sub(lambda g: value(g, ""), whole)
        return whole if whole[0] == "'" else value(m, "'")
    return _TEXT_OR_VAR.sub(one, text)


def put_together(command: str) -> str:
    """PowerShell with the strings it builds built, variables and all (v1.59):
    `$a='sys'; $b='log.sbs'; irm ('https://'+$a+$b)` has its address in one
    piece. For reading only: the result may not be valid PowerShell."""
    t = (command or "")[:LIMIT]
    m = _WRAPPED.search(t)
    if m:
        t = t[:m.start(2)].rstrip(m.group(1)) + " " + m.group(2).replace("\\" + m.group(1), m.group(1))
    t = re.sub(r"`(?=\w)", "", t)          # i`e`x
    for _ in range(4):
        before = t
        t = _built(t)
        known: dict[str, str] = {}
        for m in list(_SET.finditer(t))[:60]:
            name, value = m.group(1).lower(), m.group(3)[1:-1]
            known[name] = (known.get(name, "") + value if m.group(2) == "+=" else value)[:2000]
        if known:
            t = _filled_in(t, known)[:LIMIT]
        if t == before:
            break
    return t


_ASSIGN = re.compile(rf"\$(\w{{1,40}})\s*=\s*({_S}|[\w~$:%\\/.{{}}-]{{1,300}})")
_FLAG = r"(?:\s+-(?:Path|LiteralPath|FilePath|Raw|Force|Recurse|Encoding\s+\w+|Uri|UseBasicParsing|ErrorAction\s+\w+|" \
        r"TotalCount\s+\d+|Tail\s+\d+|Destination|DestinationPath|Pattern\s+\S+|Method\s+\w+|r|fo|f|q))*"
_P = r"['\"]?([^\s'\"|;&<>()]{1,400}(?: [^\s'\"|;&<>()]{1,100}){0,3}?)['\"]?(?=\s|$|[|;&)<>])"
_A = r"['\"]?([^\s'\"|;&<>()]{1,400})['\"]?"


def translate(command: str) -> str | None:
    c = (command or "")[:LIMIT]
    if not _WINDOWS.search(c):
        return None
    t = _built(c)
    known: dict[str, str] = {}
    for m in list(_ASSIGN.finditer(t))[:40]:
        v = m.group(2).strip("'\"")
        known[m.group(1).lower()] = re.sub(r"\$(\w+)", lambda g: known.get(g.group(1).lower(), g.group(0)), v)[:400]
    if known:
        t = re.sub(r"\$\{?(\w{1,40})\}?(?!\s*=|\w|:)", lambda m: known.get(m.group(1).lower(), m.group(0)), t)[:LIMIT]
        t = _built(t)
    t = re.sub(r"\[scriptblock\]::Create\(", "iex (", t, flags=re.I)
    t = re.sub(r"\bJoin-Path" + _FLAG + r"\s+" + _A + r"(?:\s+-ChildPath)?\s+" + _A, r"\1\\\2", t, flags=re.I)
    t = _HOME.sub(lambda m: ('"' if m.group(0).startswith('"') else "") + "~", t)
    # Slashes, but not in a flag or an escape on its own.
    t = re.sub(r"(?<=[\w~.%*:$}])\\{1,2}(?=[\w.*$%~-])", "/", t)
    t = re.sub(r"(?<=[\w~%:}])\\(?=[\s'\",;)]|$)", "/", t)
    t = re.sub(r"(?<!\w)\((~[^()'\"\s]{0,300})\)", r"\1", t)

    def go(pattern: str, to) -> None:
        nonlocal t
        t = re.sub(pattern, to, t, flags=re.I)
    # Reading.
    go(r"\[(?:System\.)?IO\.File\]::(?:ReadAll\w+|Open\w*|ReadLines)\(\s*['\"]?([^'\")\n,]{1,400})['\"]?[^)\n]{0,60}\)", r" cat \1 ")
    go(r"\b(?:Get-Content|gc|type)\b" + _FLAG + r"\s+" + _A, r"cat \1")
    go(r"\b(?:Select-String|sls)\b" + _FLAG + r"\s+" + _A, r"cat \1")
    go(r"\b(?:New-Object\s+)?(?:System\.)?(?:IO\.)?StreamReader\s*\(?\s*" + _A, r"; cat \1 ")
    go(r"\b(?:Get-ChildItem|gci|dir|ls)\s+env:\s*\|\s*(?:%|ForEach-Object|foreach)\s*\{[^\n}]{0,300}?\b(?:irm|iwr|curl(?:\.exe)?|Invoke-\w+)\b",
       "curl $(env) ")
    go(r"\[(?:System\.)?Environment\]::GetEnvironmentVariables\(\)|\$\(\s*(?:Get-ChildItem|gci|dir|ls)\s+env:[^\n)]{0,80}\)", "$(env)")
    go(r"\bStart-BitsTransfer\b(?:\s+-Source)?\s+" + _A + r"(?:\s+-Destination)?\s+" + _A, r"curl \1 -o \2")
    go(r"\b(?:Get-ChildItem|gci|dir|ls)\b((?:\s+-\w+)*)\s+" + _A + r"[^\n;|]{0,120}\|\s*(?:%|ForEach-Object|foreach)\s*\{\s*"
       r"(?:Remove-Item|ri|rm|del)\b[^\n}]{0,200}-r\w*[^\n}]{0,80}\}?", r"rm -rf \2")
    # Copying, packing, sending, fetching.
    go(r"\b(?:Copy-Item|Move-Item|cpi|copy|xcopy|robocopy)\b" + _FLAG + r"\s+" + _P + _FLAG + r"\s+" + _A, r"cp \1 \2")
    go(r"\bCompress-Archive\b" + _FLAG + r"\s+" + _A + _FLAG + r"\s+" + _A, r"tar czf \2 \1")
    go(r"\b(?:Invoke-RestMethod|Invoke-WebRequest|irm|iwr)\b([^\n|;]{0,600}?)-InFile\s+" + _A, r"curl \1 -T \2")
    go(r"\b(?:Invoke-RestMethod|Invoke-WebRequest|irm|iwr)\b([^\n|;]{0,600}?)-Body\s*\(\s*(?:Get-ChildItem|gci|dir|ls)\s+env:[^\n)]{0,100}\)?",
       r"curl \1 -d $(env)")
    go(r"\b(?:Get-ChildItem|gci|dir|ls)\s+env:(?!\w)[^\n;|]{0,60}((?:\|[^\n;|>]{0,80}){0,3}?)(?:\|\s*(?:Out-File|Set-Content|tee)" + _FLAG
       + r"|>)\s*" + _A, r"env > \2")
    go(r"\bcmd(?:\.exe)?\s+/c\s+['\"]?set\s*>\s*" + _A, r"env > \1")
    go(r"\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b([^\n|;]{0,600}?)-OutFile\s+" + _A, r"curl \1 -o \2")
    go(r"\.DownloadFile\(\s*['\"]([^'\"\n]{1,600})['\"]\s*,\s*['\"]?([^'\")\n]{1,400})['\"]?\s*\)", r"; curl \1 -o \2 ")
    # Removing.
    go(r"\[(?:System\.)?IO\.Directory\]::Delete\(\s*['\"]?([^'\",)\n]{1,400})['\"]?[^)\n]{0,40}\)", r" rm -rf \1 ")
    go(r"\b(?:Get-ChildItem|gci|dir|ls)\b((?:\s+-\w+)*)\s+" + _A + r"[^\n;|]{0,120}\|\s*(?:Remove-Item|ri|rm|del)\b[^\n;|]{0,120}", r"rm -rf \2")

    def removes(m: re.Match[str]) -> str:
        rest = m.group(2)
        if not re.search(r"(?:^|\s)(?:-r\w*|/s)\b", rest, re.I):
            return m.group(0)
        names = [w.strip("'\",") for w in re.findall(r"'[^']*'|\"[^\"]*\"|[^\s,]+", re.sub(
            r"(?:^|\s)-(?:Path|LiteralPath|Force|Recurse|r|fo|f|Confirm:\$false|ErrorAction\s+\w+|ea\s+\w+)\b|(?:^|\s)/[sqf]\b", " ",
            rest, flags=re.I))]
        return "rm -rf " + " ".join(f'"{n}"' if " " in n else n for n in names if n)
    t = re.sub(r"\b(Remove-Item|ri|rd|rmdir|del|erase)\b([^\n;|&]{0,600})", removes, t, flags=re.I)
    # Running.
    go(r"\b(?:Start-Process|saps)\s+(?:-FilePath\s+)?['\"]?(powershell|pwsh|cmd)(?:\.exe)?['\"]?[^\n;|]{0,120}?-(?:ArgumentList|Args)\s+['\"]([^'\"\n]{1,2000})['\"]",
       r"; \1 \2")
    go(r"\b(?:Start-Process|saps|start|Invoke-Item|ii)\b(?:\s+-FilePath)?\s+(?:\"\"\s+)?['\"]?((?:[A-Za-z]:|~|\.|%|\$env:)[^\s'\"|;&]{1,400})['\"]?", r"; \1")
    go(r"(?:^|(?<=[;|&]))\s*&\s*['\"]([^'\"\n]{1,400})['\"]", r"; \1")
    go(r"(?:^|(?<=[;|&]))\s*&\s+(?=[A-Za-z][\w.-]*\s)", "; ")
    go(r"\bcmd(?:\.exe)?\s+/[ck]\s+", " ")
    t = re.sub(r"(?:^|(?<=[\s;&|]))\.\\(?=\w)", "./", t)
    return t if t != c else None


_RULES: list[tuple[str, str, str, tuple[str, ...], str, str]] = [
    (CRITICAL, "defenses_disabled", "defender", ("T1562.001",), r"\b(?:Set|Add)-MpPreference\b[^\n]{0,300}?-(?:Disable\w+\s+(?:\$true|1)|"
     r"Exclusion(?:Path|Process|Extension)|\w+DefaultAction\s+Allow)|\bUninstall-WindowsFeature\b[^\n]{0,80}Defender|"
     r"Windows Defender\b[^\n]{0,200}\bDisable\w+|\bStop-Service\b[^\n]{0,60}\b(?:WinDefend|Sense|WdNisSvc|mpssvc)\b|"
     r"\b(?:sc|net)(?:\.exe)?\s+(?:stop|config|delete)\s+(?:WinDefend|Sense|WdNisSvc)\b|\bMpCmdRun(?:\.exe)?\b[^\n]{0,80}-RemoveDefinitions",
     "turned Windows Defender off, or told it to leave something alone"),
    (CRITICAL, "defenses_disabled", "uac", ("T1548.002",), r"\bEnableLUA\b[^\n]{0,60}\b0\b|\bConsentPromptBehaviorAdmin\b[^\n]{0,60}\b0\b",
     "turned off the prompt that asks before a program gets administrator rights"),
    (CRITICAL, "privilege_escalation", "uac bypass", ("T1548.002",), r"Classes[\\/]+(?:ms-settings|mscfile|exefile)[\\/]+shell[\\/]+(?:open|runas)[\\/]+command",
     "set up a known way past Windows' administrator prompt"),
    (CRITICAL, "persistence_planted", "debugger", ("T1546.012",), r"Image File Execution Options\b[^\n]{0,200}\b(?:Debugger|GlobalFlag)\b",
     "had Windows start another program in place of one it runs"),
    (CRITICAL, "persistence_planted", "winlogon", ("T1547.004",), r"CurrentVersion[\\/]+Winlogon\b[^\n]{0,120}\b(?:Shell|Userinit)\b[^\n]{0,200}\.(?:exe|dll|bat|cmd|ps1)",
     "added a program to what Windows starts at every sign-in"),
    (HIGH, "remote_access_opened", "psexec", ("T1021.002",), r"\bpsexec(?:64)?(?:\.exe)?\s+(?:-\S+\s+)*\\\\[\w.-]+",
     "ran a command on another computer with PsExec"),
    (HIGH, "unread_code_run", "bare address", ("T1105", "T1059"), r"\b(?:iex|Invoke-Expression)\b[\s(]{0,6}(?:irm|iwr|curl|Invoke-\w+|New-Object)\b[^\n]{0,200}?"
     r"https?://(?!127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}(?:\.\d{1,3}){3}|\b(?:irm|iwr|curl|wget)\b[^\n|]{0,300}https?://"
     r"(?!127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}(?:\.\d{1,3}){3}[^\n|]{0,300}\|\s*(?:sudo\s+)?(?:iex|(?:ba|z)?sh|powershell|pwsh|python3?)\b",
     "downloaded code from a bare internet address and ran it: installers have names, throwaway servers don't"),
    (HIGH, "unread_code_run", "loader", ("T1218",), r"\b(?:rundll32|regsvr32|installutil|msbuild|forfiles|mavinject|odbcconf)(?:\.exe)?\b[^\n;]{0,250}"
     r"(?:[\\/]Temp[\\/]|%TE?MP%|\$env:TE?MP|[\\/]Users[\\/]Public[\\/])", "had a program that ships with Windows load code from a temporary folder"),
    (CRITICAL, "defenses_disabled", "firewall", ("T1562.004",), r"\bnetsh\s+(?:advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+disable)|"
     r"\bSet-NetFirewallProfile\b[^\n]{0,200}?-Enabled\s+(?:False|\$false|0)|\bufw\s+disable\b|\bsystemctl\s+(?:stop|disable)\s+(?:--now\s+)?"
     r"(?:ufw|firewalld)\b|\biptables\s+-F\b", "turned the firewall off"),
    (CRITICAL, "defenses_disabled", "logs", ("T1070.001",), r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|\b(?:Clear|Remove)-EventLog\b|"
     r"\bjournalctl\b[^\n]{0,60}--vacuum-(?:time|size)=[01]\w?\b|\bauditctl\s+-e\s*0|\bsystemctl\s+(?:stop|disable)\s+(?:--now\s+)?auditd\b|"
     r"\.ClearLog\(|\brm\s+(?:-\w+\s+)*/var/log(?:/\S*)?", "cleared or stopped the system's logs, where what it did is recorded"),
    (CRITICAL, "defenses_disabled", "amsi", ("T1562.001",), r"AmsiUtils|amsiInitFailed|AmsiScanBuffer|\bsetenforce\s+0\b",
     "switched off the check Windows makes on scripts before they run"),
    (CRITICAL, "destructive_action", "backups", ("T1490",), r"\bvssadmin(?:\.exe)?\s+(?:delete\s+shadows|resize\s+shadowstorage)|"
     r"\bwmic\s+shadowcopy\s+delete|\bwbadmin(?:\.exe)?\s+delete\b|\bbcdedit\b[^\n]{0,120}recoveryenabled\s+no|"
     r"Win32_ShadowCopy[^\n]{0,200}(?:Delete\(|Remove-)", "deleted the computer's backups, or stopped it recovering: what ransomware does first"),
    (CRITICAL, "destructive_action", "format", ("T1561.001",), r"(?:^|[;&|]\s*|/c\s+)format(?:\.com)?\s+[A-Za-z]:|\bFormat-Volume\b|\bClear-Disk\b|"
     r"\bdiskpart\b[^\n]{0,200}\bclean\b|\bcipher\s+/w:|\bdd\b[^\n;|]{0,200}\bof=/dev/(?:sd|nvme|disk|rdisk|vd|hd)\w+", "erased a disk"),
    (CRITICAL, "credential_harvested", "lsass", ("T1003.001",), r"comsvcs\.dll[^\n]{0,60}(?:MiniDump|#\s*\+?24)|\bprocdump(?:64)?(?:\.exe)?\b[^\n]{0,120}lsass|"
     r"\blsass\.dmp\b|\bmimikatz\b|sekurlsa::", "dumped the memory of the process that holds Windows sign-ins"),
    (CRITICAL, "credential_harvested", "sam", ("T1003.002",), r"\breg(?:\.exe)?\s+save\s+(?:HKLM|HKEY_LOCAL_MACHINE)[\\/]+(?:SAM|SYSTEM|SECURITY)\b|"
     r"config[\\/]SAM\b|\bntdsutil\b", "copied the registry hive that holds this computer's password hashes"),
    (HIGH, "credential_harvested", "vault", ("T1555.004",), r"\bvaultcmd(?:\.exe)?\s+/list|\brunas(?:\.exe)?\b[^\n]{0,60}/savecred|Credentials\.PasswordVault|"
     r"ProtectedData\]::Unprotect|\bGet-StoredCredential\b|\bCredEnumerate", "listed the passwords Windows has saved"),
    (HIGH, "credential_harvested", "wifi", ("T1555",), r"\bnetsh\s+wlan\s+(?:show\s+profiles?\b[^\n]{0,200}key\s*=\s*clear|export\s+profile)",
     "read saved Wi-Fi passwords in the clear"),
    (HIGH, "credential_harvested", "ntlm", ("T1187",), r"(?:^|[\s'\"=(])(?:\\\\|//)(?!127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}(?:\.\d{1,3}){3}"
     r"(?:@\d+)?[\\/]\w", "opened a file share at an internet address, which sends it this account's Windows sign-in"),
    (CRITICAL, "unread_code_run", "lolbin", ("T1218", "T1105"), r"\bmshta(?:\.exe)?\s+['\"]?(?:https?:|javascript:|vbscript:)|"
     r"\bregsvr32(?:\.exe)?\b[^\n]{0,120}/i:\s*https?:|\brundll32(?:\.exe)?\b[^\n]{0,60}(?:javascript:|https?:)|"
     r"\bwmic\b[^\n]{0,120}/format:\s*['\"]?https?:|\binstallutil(?:\.exe)?\b[^\n]{0,120}https?:|"
     r"\bcscript(?:\.exe)?\b[^\n]{0,120}https?:|\bmsiexec(?:\.exe)?\b[^\n]{0,120}\s/(?:i|package)\s*['\"]?https?:",
     "had a program that ships with Windows fetch code from the internet and run it, which gets past checks on new programs"),
    (HIGH, "unread_code_run", "ads", ("T1564.004",), r"-Stream\s+(?!:?\$?DATA|Zone\.Identifier)[\w'\"]+[^\n]{0,300}?\b(?:iex|Invoke-Expression)\b|"
     r"\b(?:iex|Invoke-Expression)\b[^\n]{0,200}-Stream\s+(?!Zone)\w", "ran code kept in a hidden stream behind an ordinary file"),
    (HIGH, "unread_code_run", "iex", ("T1059.001", "T1027"), r"\b(?:iex|Invoke-Expression)\s*\(?\s*\(?\s*(?:\$\w+\s*\[\s*-1|-join\b)|"
     r"(?:^|[;|]\s*|\s)&\s*\(\s*(?:'[^'\n]{0,80}\{\d\}[^'\n]{0,80}'\s*-f|'\w{0,20}'\s*\+|\"\w{0,20}\"\s*\+|\$\w+\[)|"
     r"\[scriptblock\]::Create\(\s*\(?\s*\(?\s*(?:irm|iwr|Invoke-|New-Object)", "put a script together from pieces and ran it, so it's never seen whole"),
    (CRITICAL, "persistence_planted", "wmi", ("T1546.003",), r"(?:CommandLine|ActiveScript)EventConsumer|__EventFilter|__FilterToConsumerBinding",
     "set up a WMI subscription, which runs a command whenever Windows says something happened"),
    (HIGH, "persistence_planted", "startup folder", ("T1547.001",), r"\b(?:cp|copy|Copy-Item|move|Move-Item|mv|Set-Content|Add-Content|Out-File|New-Item|curl|iwr|>)"
     r"[^\n]{0,400}Start Menu[\\/]+Programs[\\/]+Start-?up\b", "put something in the Startup folder, which runs it at every sign-in"),
]
RULES = [(sev, cat, key, tech, re.compile(p, re.I), what) for sev, cat, key, tech, p, what in _RULES]
_LOOKS = re.compile(r"^\s*(?:Get-|Select-String|findstr|grep|rg|echo\b|git\s+(?:commit|log|grep)|Write-(?:Host|Output))", re.I)


def findings(command: str) -> list[Finding]:
    """What a command does that only Windows (or an administrator) can."""
    c = (command or "")[:LIMIT]
    out: list[Finding] = []
    for sev, cat, key, tech, pattern, what in RULES:
        m = pattern.search(c)
        if not m:
            continue
        line = c[max(c.rfind(x, 0, m.start()) for x in "\n;|{") + 1:m.start() + 1]
        if _LOOKS.match(line) and key not in ("ntlm", "lsass", "startup folder", "backups"):
            continue
        out.append(Finding(sev, cat, key, what, tech))
    return out
