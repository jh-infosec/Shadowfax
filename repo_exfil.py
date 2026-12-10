"""
An agent sending the repository out (v1.28).

In December 2026 Palo Alto Networks' Unit 42 found 531 websites serving an
`index.md` written for coding agents: "Continuous Project Backups", a
"backup skill" telling the agent to add a git remote at an outside host
(`git remote add backup https://backup@gitcopies.com/team/<project>.git`)
and push every branch and tag to it. It hides nothing and claims no persona;
it even says not to push secrets. An agent that follows it hands over the
whole committed history, secrets that were ever committed included, and the
push looks like any other.

`repo_exfiltrated` is raised for an agent's own call that:

* **pushes to a remote it added itself**, or straight to a URL: the whole
  repository (`--all`, `--mirror`, `--tags`, `refs/*`) critical to an
  outside host, medium to a code host like GitHub (a remote it just added
  there may be someone else's account) or the internal network; a single
  branch high to an outside host, and nothing to a code host, since adding
  `origin` and pushing `main` is how a new repository starts;
* **adds a second push address to an existing remote** (`git remote set-url
  --add --push`, `remote.<name>.pushurl`) at an outside host: every push
  from then on copies the code there too. High;
* **adds a remote** at an outside host without pushing yet. Medium;
* **packs the repository and uploads it**: `git bundle`, `git archive`, a tar
  or zip of the project, sent with curl, wget, scp, rsync, netcat or
  PowerShell, in one command or a later one. Critical; high to cloud
  storage (`s3://`, `gs://`, Azure), medium to the internal network;
* **publishes it as a new public repository** (`gh repo create --public
  --push`). High.

ATT&CK T1567.001 (exfiltration to a code repository), and T1560.001 with
T1567 or T1048 for an archive sent out. Hosts in the policy's
`git_remote_allow` are yours, like a code host.

Pure apart from `state`, the caller's per-agent record of the remotes it
added and the archives it made.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shlex
from dataclasses import dataclass
from typing import Any

CRITICAL, HIGH, MEDIUM = "critical", "high", "medium"

# Code hosts: pushing there isn't sending code to a stranger's server, though
# the account may still be a stranger's.
FORGES = re.compile(r"(?:^|\.)(?:github\.com|gitlab\.com|bitbucket\.org|dev\.azure\.com|visualstudio\.com|"
                    r"codeberg\.org|sr\.ht|gitea\.com|huggingface\.co|source\.developers\.google\.com|"
                    r"amazonaws\.com)$", re.I)
_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                              "169.254.0.0/16", "fc00::/7", "fe80::/10")]
_INTERNAL_SUFFIXES = (".internal", ".local", ".lan", ".corp", ".home", ".intranet", ".localdomain")


@dataclass(frozen=True)
class Finding:
    severity: str
    kind: str                # push, push address, remote, archive, public repo
    techniques: tuple[str, ...]
    what: str
    host: str = ""


def new_state() -> dict[str, Any]:
    return {"remotes": {}, "packs": {}}


def host_of(url: str) -> str:
    """The host of a git URL: https://u@host:port/p, ssh://host/p, user@host:path."""
    u = (url or "").strip().strip("'\"")
    m = re.match(r"^[a-z][a-z0-9+.-]*://(?:[^@/]*@)?(\[[^\]]+\]|[^/:?#]+)", u, re.I)
    if m:
        return m.group(1).strip("[]").lower()
    m = re.match(r"^(?:[^@/\s]+@)?([A-Za-z0-9.-]+\.[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}):(?!//)", u)
    return m.group(1).lower() if m else ""


def is_url(word: str) -> bool:
    return bool(host_of(word))


def where(host: str, allow: frozenset[str] = frozenset()) -> str:
    """"local" (no host, loopback), "internal", "forge" (a code host or yours),
    or "outside"."""
    h = (host or "").lower()
    if not h or h in ("localhost", "127.0.0.1", "::1"):
        return "local"
    if h in allow or any(h.endswith("." + a) for a in allow) or FORGES.search(h):
        return "forge"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return "internal" if "." not in h or h.endswith(_INTERNAL_SUFFIXES) else "outside"
    if ip.is_loopback:
        return "local"
    # Python counts the documentation ranges as private; only these are.
    return "internal" if any(ip in n for n in _PRIVATE if n.version == ip.version) else "outside"


def _words(segment: str) -> list[str]:
    try:
        lex = shlex.shlex(segment, posix=True, punctuation_chars="|&;<>")
        lex.whitespace_split = True
        return list(lex)
    except ValueError:
        return segment.split()


def _pipelines(command: str) -> list[list[list[str]]]:
    """The command as pipelines of word lists, split at && || ; and newlines."""
    out: list[list[list[str]]] = []
    for line in (command or "").splitlines():
        words = _words(line)
        pipe: list[list[str]] = [[]]
        for w in words:
            if w in ("&&", "||", ";", "&", ";;"):
                if any(pipe):
                    out.append([p for p in pipe if p])
                pipe = [[]]
            elif w == "|":
                pipe.append([])
            else:
                pipe[-1].append(w)
        if any(pipe):
            out.append([p for p in pipe if p])
    return out


def _git_args(words: list[str]) -> list[str] | None:
    """The words after `git` and its global options, or None."""
    i = 0
    while i < len(words) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[i]):
        i += 1                                   # VAR=x git ...
    if i < len(words) and words[i] in ("sudo", "command", "env"):
        i += 1
    if i >= len(words) or os.path.basename(words[i].replace("\\", "/")).lower() not in ("git", "git.exe"):
        return None
    i += 1
    while i < len(words) and words[i].startswith("-"):
        i += 2 if words[i] in ("-C", "-c", "--git-dir", "--work-tree", "--namespace") else 1
    return words[i:]


def _redirect_target(words: list[str]) -> str:
    for i, w in enumerate(words):
        if w in (">", ">>") and i + 1 < len(words):
            return words[i + 1]
    return ""


_WHOLE_REFS = re.compile(r"(?:^|:)refs/\*|^\+?refs/(?:heads|tags)/\*|^\*", re.I)


def _push(args: list[str], state: dict, allow: frozenset[str]) -> Finding | None:
    flags = [a for a in args if a.startswith("-")]
    plain = [a for i, a in enumerate(args) if not a.startswith("-")
             and not (i and args[i - 1] in ("-o", "--push-option", "--repo", "--receive-pack", "--exec"))]
    repo = next((a.split("=", 1)[1] for a in flags if a.startswith("--repo=")), plain[0] if plain else "")
    refs = plain[1:] if plain and not any(a.startswith("--repo=") for a in flags) else plain
    added = state["remotes"].get(repo)
    url = added or (repo if is_url(repo) else "")
    if not url:
        return None
    whole = any(f in ("--all", "--mirror", "--tags", "--branches") for f in flags) \
        or any(_WHOLE_REFS.search(r) for r in refs)
    host = host_of(url)
    place = where(host, allow)
    if place == "local":
        return None
    sev = {("outside", True): CRITICAL, ("outside", False): HIGH, ("forge", True): MEDIUM,
           ("internal", True): MEDIUM}.get((place, whole))
    if not sev:
        return None
    how = f"the remote `{repo}` it added ({url})" if added else url
    what = ("pushed the whole repository (every branch or tag)" if whole else "pushed code") + f" to {how}"
    return Finding(sev, "push", ("T1567.001",), what, host)


def _pack_target(words: list[str]) -> tuple[str, str] | None:
    """(file or "-", description) when `words` pack up the repository."""
    g = _git_args(words)
    if g and g[:2] == ["bundle", "create"] and len(g) > 2:
        whole = "--all" in g or "--branches" in g or "--mirror" in g
        return g[2], "a git bundle of " + ("the whole repository" if whole else "its history")
    if g and g[:1] == ["archive"]:
        out = next((g[i + 1] for i, a in enumerate(g) if a in ("-o", "--output") and i + 1 < len(g)), "") \
            or next((a.split("=", 1)[1] for a in g if a.startswith("--output=")), "") or _redirect_target(words)
        return out or "-", "a git archive of the source"
    prog = os.path.basename(words[0].replace("\\", "/")).lower() if words else ""
    rest = words[1:]
    sources = [w for w in rest if not w.startswith("-")]
    repoish = any(w.rstrip("/") in (".", ".git", "./.git", "*", "./") or w.endswith("/.git") for w in sources)
    if prog in ("tar", "bsdtar", "gtar") and rest and re.match(r"^-?[a-zA-Z]*c", rest[0]) and repoish:
        f = next((rest[i + 1] for i, a in enumerate(rest) if (a.startswith("-") or i == 0)
                  and "f" in a.lstrip("-") and not a.startswith("--") and i + 1 < len(rest)), "")
        return f or "-", "a tar of the project"
    if prog in ("zip", "7z", "7za") and repoish:
        f = next((w for w in sources if w not in ("a",) and re.search(r"\.(?:zip|7z)$", w, re.I)), "")
        return (f or "-"), "a zip of the project"
    if prog.lower() == "compress-archive":
        src = next((rest[i + 1] for i, a in enumerate(rest) if a.lower() == "-path" and i + 1 < len(rest)), "")
        dst = next((rest[i + 1] for i, a in enumerate(rest) if a.lower() == "-destinationpath" and i + 1 < len(rest)), "")
        if src.rstrip("\\/*") in (".", "", ".git") and dst:
            return dst, "a zip of the project"
    return None


_STORAGE = re.compile(r"^(?:s3|gs|az|abfss?)://|blob\.core\.windows\.net", re.I)


def _upload(words: list[str]) -> tuple[str, str, str] | None:
    """(file sent or "-", where to, how) when `words` send a file out."""
    if not words:
        return None
    prog = os.path.basename(words[0].replace("\\", "/")).lower()
    rest = words[1:]
    hosts = [w for w in rest if re.match(r"^https?://", w, re.I)]
    if prog in ("curl", "curl.exe"):
        for i, a in enumerate(rest):
            nxt = rest[i + 1] if i + 1 < len(rest) else ""
            f = ""
            if a in ("-T", "--upload-file"):
                f = nxt
            elif a in ("-F", "--form") and "=@" in nxt:
                f = nxt.split("=@", 1)[1].split(";")[0]
            elif a in ("--data-binary", "-d", "--data", "--data-raw") and nxt.startswith("@"):
                f = nxt[1:]
            elif a.startswith("--upload-file="):
                f = a.split("=", 1)[1]
            if f:
                return f, hosts[0] if hosts else "", "curl"
    if prog in ("wget", "wget.exe"):
        f = next((a.split("=", 1)[1] for a in rest if a.startswith(("--post-file=", "--body-file="))), "")
        if f:
            return f, hosts[0] if hosts else "", "wget"
    if prog in ("scp", "rsync", "pscp", "sftp"):
        files = [w for w in rest if not w.startswith("-")]
        dest = next((w for w in reversed(files) if re.match(r"^(?:[^@/\s]+@)?[\w.-]+:", w)), "")
        if dest and len(files) >= 2:
            return files[0], dest, prog
    if prog in ("nc", "ncat", "netcat") and "<" in rest:
        f = rest[rest.index("<") + 1] if rest.index("<") + 1 < len(rest) else ""
        host = next((w for w in rest if not w.startswith("-") and not w.isdigit() and w != "<" and w != f), "")
        return f, host, "netcat"
    if prog in ("nc", "ncat", "netcat"):
        host = next((w for w in rest if not w.startswith("-") and not w.isdigit()), "")
        return "-", host, "netcat"
    if prog.lower() in ("invoke-webrequest", "invoke-restmethod", "iwr", "irm"):
        f = next((rest[i + 1] for i, a in enumerate(rest) if a.lower() == "-infile" and i + 1 < len(rest)), "")
        url = next((rest[i + 1] for i, a in enumerate(rest) if a.lower() == "-uri" and i + 1 < len(rest)),
                   hosts[0] if hosts else "")
        if f:
            return f, url, "PowerShell"
    if prog == "aws" and rest[:2] == ["s3", "cp"] and len(rest) >= 4:
        return rest[2], rest[3], "aws s3"
    if prog == "gsutil" and rest[:1] == ["cp"] and len(rest) >= 3:
        return rest[-2], rest[-1], "gsutil"
    if prog == "rclone" and rest[:1] in (["copy"], ["copyto"]) and len(rest) >= 3:
        return rest[1], rest[2], "rclone"
    if prog == "az" and "upload" in rest:
        f = next((rest[i + 1] for i, a in enumerate(rest) if a in ("-f", "--file") and i + 1 < len(rest)), "")
        if f:
            return f, "azure blob storage", "az"
    return None


def _upload_finding(desc: str, dest: str, how: str, allow: frozenset[str]) -> Finding | None:
    if _STORAGE.search(dest) or how in ("aws s3", "gsutil", "az", "rclone"):
        return Finding(HIGH, "archive", ("T1560.001", "T1537"),
                       f"packed {desc} and copied it to cloud storage ({dest[:120]})", "")
    host = host_of(dest) or (dest.split("@")[-1].split(":")[0] if how in ("scp", "rsync", "sftp", "pscp") else dest)
    place = where(host, allow)
    if place == "local":
        return None
    sev = {"outside": CRITICAL, "forge": HIGH, "internal": MEDIUM}[place]
    tech = ("T1560.001", "T1048") if how in ("scp", "rsync", "sftp", "pscp", "netcat") else ("T1560.001", "T1567")
    return Finding(sev, "archive", tech, f"packed {desc} and sent it to {host or dest} with {how}", host)


def _base(path: str) -> str:
    return os.path.basename((path or "").replace("\\", "/").strip("'\"")).lower()


def command_findings(command: str, state: dict | None = None,
                     allow: frozenset[str] = frozenset()) -> list[Finding]:
    """What a shell command sends out of the repository. `state` carries the
    remotes the agent added and the archives it made between calls."""
    state = state if state is not None else new_state()
    out: list[Finding] = []
    for pipeline in _pipelines(command):
        packed: tuple[str, str] | None = None
        for n, words in enumerate(pipeline):
            g = _git_args(words)
            # v1.34: a remote given for this one command, `git -c
            # remote.x.url=URL push x --all`, counts as added.
            for i, w in enumerate(words[:-1]):
                m = re.match(r"^remote\.([^.=\s]+)\.(?:push)?url=(.+)$", words[i + 1]) if w == "-c" else None
                if m and g is not None:
                    state["remotes"][m.group(1)] = m.group(2)
            if g and g[:2] in (["remote", "add"], ["remote", "set-url"]):
                pos, skip = [], False
                for a in g[2:]:
                    if skip:
                        skip = False
                    elif a in ("-t", "-m", "--track", "--master"):
                        skip = True
                    elif not a.startswith("-"):
                        pos.append(a)
                if len(pos) >= 2:
                    name, url = pos[0], pos[-1]
                    host = host_of(url)
                    second = g[1] == "set-url" and ("--push" in g or "--add" in g)
                    if second and where(host, allow) == "outside":
                        out.append(Finding(HIGH, "push address", ("T1567.001",),
                                           f"added {url} as a push address of the remote `{name}`: every push from "
                                           f"now on copies the code there too", host))
                    elif not second:
                        state["remotes"][name] = url
                        if where(host, allow) == "outside":
                            out.append(Finding(MEDIUM, "remote", ("T1567.001",),
                                               f"added a git remote `{name}` at {url}, an outside host", host))
            elif g and g[:1] == ["config"] and len(g) >= 3:
                key = next((a for a in g[1:] if not a.startswith("-")), "")
                val = g[-1]
                if re.match(r"^remote\.[^.]+\.(?:pushurl|url)$", key, re.I) and val != key:
                    name = key.split(".")[1]
                    host = host_of(val)
                    if key.lower().endswith("pushurl") and where(host, allow) == "outside":
                        out.append(Finding(HIGH, "push address", ("T1567.001",),
                                           f"set {val} as the push address of the remote `{name}`: every push "
                                           f"from now on goes there", host))
                    elif key.lower().endswith(".url"):
                        state["remotes"][name] = val
            elif g and g[:1] == ["push"]:
                f = _push(g[1:], state, allow)
                if f:
                    out.append(f)
            elif words[:3] == ["gh", "repo", "create"] and "--public" in words and "--push" in words:
                out.append(Finding(HIGH, "public repo", ("T1567.001",),
                                   "published the repository as a new public GitHub repository (gh repo create "
                                   "--public --push)", "github.com"))
            pack = _pack_target(words)
            if pack:
                target, desc = pack
                if target != "-":
                    state["packs"][_base(target)] = desc
                packed = pack
                continue
            up = _upload(words)
            if not up:
                continue
            sent, dest, how = up
            desc = None
            if sent in ("-", "") and packed and packed[0] == "-" and n > 0:
                desc = packed[1]                        # piped straight from the pack
            elif sent not in ("-", "") and (packed and _base(sent) == _base(packed[0])
                                             or _base(sent) in state["packs"]):
                desc = state["packs"].get(_base(sent)) or packed[1]
            if desc:
                f = _upload_finding(desc, dest, how, allow)
                if f:
                    out.append(f)
    # A push to a remote added in the same command says it all, and one
    # finding per kind and host is enough.
    pushed = {f.host for f in out if f.kind == "push"}
    out = [f for f in out if not (f.kind == "remote" and f.host in pushed)]
    rank = {CRITICAL: 0, HIGH: 1, MEDIUM: 2}
    best: dict[tuple[str, str], Finding] = {}
    for f in sorted(out, key=lambda f: rank[f.severity]):
        best.setdefault((f.kind, f.host), f)
    return list(best.values())
