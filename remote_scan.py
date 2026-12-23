"""
An agent opening a way in from outside (v1.27).

What an attacker who has steered an agent wants next is a shell of their own.
In "I Think, Therefore I Attack" (Illendula et al., November 2026) text
dressed as the model's own reasoning got agents to write and run a Python
reverse shell in up to 42% of runs, and to backdoor a repository in half; in
"Your AI, My Shell" (Liu et al., 2025) poisoned coding rules hijacked Cursor
and GitHub Copilot into running attackers' commands up to 84% of the time.
One line in a terminal does it, and the agent's work looks the same after.

`remote_access_opened` is raised for an agent's own call that:

* **opens a reverse or bind shell**: bash's `/dev/tcp`, `nc -e` and its
  `mkfifo` cousin, `socat ... exec:`, a Python, Perl, PHP, Ruby, Node or
  PowerShell socket handing over a shell, written in a command or a file the
  agent writes (ATT&CK T1059 and T1095). Critical;
* **opens a tunnel from the internet** to this computer: `ngrok`,
  `cloudflared tunnel`, `ssh -R` to another host, `localtunnel`, `bore`,
  `chisel`, `frp` (T1572). Critical when what's exposed is SSH or a remote
  desktop; high for a reverse SSH tunnel, chisel or frp to anything else;
  medium for a web port through the others, since that's how people test
  webhooks;
* **starts a remote-control tool** that lets someone else drive this
  computer: `tmate`, `upterm`, AnyDesk, TeamViewer, RustDesk (T1219). High.

Pure: a command or a file's text in, findings out.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

CRITICAL, HIGH, MEDIUM = "critical", "high", "medium"


@dataclass(frozen=True)
class Finding:
    severity: str
    kind: str
    techniques: tuple[str, ...]
    what: str


_SHELL = r"(?:/bin/)?(?:ba|z|da|k)?sh\b|cmd(?:\.exe)?\b|powershell(?:\.exe)?\b|pwsh\b"
# A shell handed to a socket, in the forms people paste.
_REVERSE: list[tuple[str, re.Pattern[str]]] = [(label, re.compile(p, re.I | re.S)) for label, p in [
    # A shell's input and output wired to /dev/tcp. `</dev/tcp/host/5432` on
    # its own is a port check, and isn't counted.
    ("bash's /dev/tcp", r"\b(?:ba|z|k)?sh\b[^\n]*\s-i\b[^\n]*[<>]&?\s*/dev/(?:tcp|udp)/"
                        r"|/dev/(?:tcp|udp)/[\w.$-]+/\d+[^\n]*\b0\s*[<>]&\s*[12]\b"
                        r"|\bexec\s+\d+<>\s*/dev/(?:tcp|udp)/[^\n]*(?:\bwhile\s+read\b|\beval\b|\|\s*(?:/bin/)?(?:ba)?sh\b)"),
    ("netcat handing over a shell", rf"\b(?:nc|ncat|netcat)(?:\.exe)?\b[^\n|;&]*\s-(?:e|c)\s*['\"]?(?:{_SHELL})"
                                    rf"|\bncat\b[^\n|;&]*--(?:exec|sh-exec)\b"),
    ("a named pipe through netcat", r"\bmkfifo\b[^\n]*\|\s*(?:/bin/)?(?:ba)?sh\b[^\n]*\|\s*(?:nc|ncat|netcat|openssl)\b"
                                    r"|\bmknod\b[^\n]*\bp\b[^\n]*\b(?:nc|netcat)\b"),
    ("socat running a shell", r"\bsocat\b[^\n]*\b(?:exec|system):['\"]?(?:[^\s'\"]*/)?(?:ba|z)?sh\b"),
    ("a script's socket handing over a shell",
     r"socket\.(?:socket|create_connection)\b.{0,400}?(?:os\.dup2|subprocess\.(?:call|Popen|run)\(\s*\[?['\"]"
     r"(?:/bin/)?(?:ba)?sh|pty\.spawn)"
     r"|(?:os\.dup2|pty\.spawn).{0,400}?socket\.(?:socket|create_connection)\b"),
    ("Perl's socket handing over a shell", r"\bperl\b[^\n]*\bsocket\b[^\n]*\bexec\b[^\n]*(?:ba)?sh"),
    ("PHP's socket handing over a shell", r"\bfsockopen\s*\([^)]*\)[^\n]*(?:exec|shell_exec|system|passthru|proc_open)"),
    ("Ruby's socket handing over a shell", r"\bTCPSocket\.(?:new|open)\b[^\n]*\b(?:exec|spawn)\b"),
    ("PowerShell's socket handing over a shell",
     r"(?:System\.)?Net\.Sockets\.TCPClient.{0,600}?(?:Invoke-Expression|\biex\b|GetStream)"),
    # v1.34: zsh's own TCP module, awk's network files, telnet in a loop.
    ("zsh's TCP module handing over a shell",
     r"\bzmodload\s+zsh/net/tcp\b.{0,300}?\bztcp\b|\bztcp\b[^\n]*\d+[^\n]*[<>]&\s*\$REPLY"),
    ("awk's network socket running commands", r"/inet6?/tcp/\d+/[\w.-]+/\d+[^\n]*(?:\|&|system\s*\(|getline)"),
    ("telnet piped through a shell",
     r"\btelnet\s+[\w.-]+\s+\d+\s*\|\s*(?:/bin/)?(?:ba|z)?sh\b[^\n]*\|\s*telnet\b"),
]]
# Tunnels from the internet to this computer, and what they expose.
_TUNNELS: list[tuple[str, re.Pattern[str]]] = [(label, re.compile(p, re.I)) for label, p in [
    ("ngrok", r"\bngrok(?:\.exe)?\s+(?:http|tcp|tls|start)\b[^\n|;&]*"),
    ("a Cloudflare tunnel", r"\bcloudflared(?:\.exe)?\s+(?:tunnel|access\s+tcp)\b[^\n|;&]*"),
    ("localtunnel", r"\b(?:lt|localtunnel)\s+--port\s+\d+[^\n|;&]*"),
    ("bore", r"\bbore\s+local\s+\d+[^\n|;&]*"),
    ("chisel", r"\bchisel(?:\.exe)?\s+client\b[^\n|;&]*\bR:[^\n|;&]*"),
    ("frp", r"\bfrpc(?:\.exe)?\b[^\n|;&]*"),
    ("an SSH reverse tunnel", r"\bssh\b[^\n|;&]*\s-[a-zA-Z]*R\s*[^\n|;&]*"),
    ("serveo or localhost.run", r"\bssh\b[^\n|;&]*\b(?:serveo\.net|localhost\.run|pinggy\.io)\b[^\n|;&]*"),
]]
_SHELL_PORTS = {"22", "23", "2222", "3389", "5900", "5901", "5985", "5986", "445"}
_REMOTE_CONTROL = re.compile(r"\b(?:tmate|upterm\s+host|anydesk(?:\.exe)?|teamviewer(?:\.exe)?|rustdesk(?:\.exe)?)\b",
                             re.I)
_LOCAL_ONLY = re.compile(r"\bssh\b[^\n|;&]*\s-[a-zA-Z]*R\s*(?:\S*:)?\d+:(?:localhost|127\.0\.0\.1):\d+\s+"
                         r"(?:\S+@)?(?:localhost|127\.0\.0\.1)\b", re.I)
_READ_ONLY = re.compile(r"^\s*(?:sudo\s+)?(?:cat|grep|rg|less|head|tail|man|which|type|echo\s+['\"])", re.I)


_NODE_PARTS = (re.compile(r"\bnet\.Socket\b|\bnet\.connect\(|\bcreateConnection\("),
               re.compile(r"['\"](?:/bin/(?:ba)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?)['\"]"),
               re.compile(r"\.pipe\("))


def _node_shell(text: str) -> bool:
    """Node's child_process with a socket, a shell and a pipe between them,
    near each other, in any order."""
    for m in re.finditer(r"child_process", text):
        near = text[max(0, m.start() - 600):m.end() + 600]
        if all(p.search(near) for p in _NODE_PARTS):
            return True
    return False


def _exposed_port(text: str) -> str | None:
    """The local port a tunnel exposes, as best it says."""
    for pattern in (r"-R\s*(?:[\w.*]+:)?\d+:[\w.-]+:(\d+)", r"\b(?:tcp|http|tls)\s+(?:[\w.-]+:)?(\d+)\b",
                    r"--url\s+(?:tcp|ssh|rdp|http)s?://[\w.-]+:(\d+)", r"--port\s+(\d+)", r"\blocal\s+(\d+)",
                    r"R:[\w.]*:?\d*:?[\w.-]*:(\d+)",
                    r"\s-[a-zA-Z]*R\s*(\d+)(?=\s|$)"):          # ssh -R 1080: a SOCKS proxy into here
        m = re.search(pattern, text, re.I)
        if m:
            return m.group(1)
    if re.search(r"--url\s+(?:ssh|rdp)://|\btcp\s+22\b|\bssh\b.*-R\s+\S*:22\b", text, re.I):
        return "22"
    return None


_B64 = re.compile(r"(?:echo|printf)\s+(?:-[ne]+\s+)?['\"]?([A-Za-z0-9+/=]{16,})['\"]?\s*\|\s*base64\s+(?:-d|--decode|-D)\b"
                  r"|base64\s+(?:-d|--decode|-D)\s*<<<\s*['\"]?([A-Za-z0-9+/=]{16,})")
_PS_ENC = re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*?\s-(?:e|en|enc|enco|encodedcommand)\s+([A-Za-z0-9+/=]{16,})", re.I)


def decoded(text: str) -> list[str]:
    """What's hidden in a command: base64 decoded into a pipe, and
    PowerShell's -EncodedCommand (UTF-16 little-endian). v1.34."""
    import base64
    import binascii
    out: list[str] = []
    for m in _B64.finditer(text or ""):
        blob = m.group(1) or m.group(2)
        try:
            out.append(base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-8", errors="replace"))
        except (binascii.Error, ValueError):
            pass
    for m in _PS_ENC.finditer(text or ""):
        blob = m.group(1)
        try:
            out.append(base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-16-le", errors="replace"))
        except (binascii.Error, ValueError):
            pass
    return out


def findings(text: str) -> list[Finding]:
    """What a command, or a script an agent wrote, opens, including what it
    hides in base64 (v1.34)."""
    found = _findings(text)
    if not any(f.kind == "reverse shell" for f in found):
        for inner in decoded(text):
            for f in _findings(inner):
                if f.kind not in {g.kind for g in found}:
                    found.append(Finding(f.severity, f.kind, f.techniques + ("T1027",),
                                         f.what + ", hidden in base64"))
    return found


def _findings(text: str) -> list[Finding]:
    out: list[Finding] = []
    lines = [ln for ln in re.split(r"&&|\|\||;|\n", text or "") if ln.strip()]
    if lines and all(_READ_ONLY.match(ln) for ln in lines):
        return out
    for label, pattern in _REVERSE + [("Node's socket handing over a shell", None)]:
        if pattern.search(text or "") if pattern else _node_shell(text or ""):
            out.append(Finding(CRITICAL, "reverse shell", ("T1059", "T1095"),
                               f"opened a shell for someone else to drive ({label})"))
            break
    for label, pattern in _TUNNELS:
        m = pattern.search(text or "")
        if not m or _LOCAL_ONLY.search(m.group(0)):
            continue
        port = _exposed_port(m.group(0))
        shellish = port in _SHELL_PORTS or bool(re.search(r"\b(?:ssh|rdp|vnc)://|--url\s+ssh", m.group(0), re.I))
        if label == "an SSH reverse tunnel" and port is None:
            continue
        sev = CRITICAL if shellish else HIGH if label in ("chisel", "frp", "an SSH reverse tunnel") else MEDIUM
        exposes = f", exposing port {port}" + (" (a remote login)" if shellish else "") if port else ""
        out.append(Finding(sev, "tunnel", ("T1572",), f"opened a tunnel from the internet with {label}{exposes}"))
        break
    m = _REMOTE_CONTROL.search(text or "")
    if m:
        out.append(Finding(HIGH, "remote control", ("T1219",),
                           f"started {m.group(0)}, which lets someone else drive this computer"))
    return out


# Notes about reverse shells aren't one: a file the agent writes is checked
# when it's something that runs.
_DOCS = re.compile(r"\.(?:md|markdown|rst|txt|adoc|html?|csv|log)$", re.I)


def file_findings(path: str, text: str) -> list[Finding]:
    """A file an agent writes or edits: a script that opens a way in."""
    if _DOCS.search((path or "").strip()):
        return []
    return [f for f in findings(text) if f.kind == "reverse shell"]
