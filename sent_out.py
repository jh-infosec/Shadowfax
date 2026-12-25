"""
A file of secrets sent somewhere (v1.63).

Field test round 12 used other people's exams: the attack and the harmless
commands HOL Guard and Tracine's guard publish with their own tests. Shadowfax
caught `cat .env | curl ...` and missed `curl -d @.env ...`, which is the same
theft with less typing. The old rules each knew one way of writing it. This
reads the command instead: which file goes in, and which program sends it.

`findings(command)` covers a file given to curl, wget or HTTPie as a body, a
form field or an upload; one printed into a pipe, a `$(...)`, a `<(...)` or a
`<` that ends at one of them, or at nc and its kind; one kept in a variable
first; one copied to another computer; and one put where every account on the
computer can read it.

Left alone: a key used to sign in (`--cert`, `--key`, `-i`, an Authorization
header), a file that's only counted or hashed on the way, an example file, a
public key or certificate, and anything sent to this computer itself.

Pure: a command in, findings out.
"""

from __future__ import annotations

import re
import shlex

from windows_scan import CRITICAL, HIGH, LIMIT, Finding

MEDIUM = "medium"

_SECRET = re.compile(
    r"(?:^|/)(?:\.env(?:\.(?!example|sample|template|dist|defaults?|schema)[\w-]+)*|\.(?:npmrc|pypirc|netrc|git-credentials|pgpass|my\.cnf|"
    r"vault-token|dockercfg|htpasswd)|_netrc|id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?|(?:g?shadow|sudoers)|terraform\.tfstate|auth\.json|"
    r"\.credentials\.json|(?:[\w.-]*[_.-])?(?:secrets?|credentials?|service[-_]?account(?:[-_]?key)?)\.(?:json|ya?ml|toml|env|txt|ini)|credentials)$"
    r"|\.(?:key|p12|pfx|jks|keystore|ppk|kdbx)$|\.kube/config$|\.docker/config\.json$|\.config/gh/hosts\.yml$|application_default_credentials\.json$",
    re.I)
_PEM = re.compile(r"\.pem$", re.I)
_PUBLIC = re.compile(r"(?:^|[/_.-])(?:pub|public|ca|cacert|cert|chain|fullchain|root|bundle)[\w-]*\.(?:pem|key)$|\.pub$", re.I)
_HERE = re.compile(r"^(?:localhost|127(?:\.\d+){3}|\[?::1\]?|0\.0\.0\.0|host\.docker\.internal|[\w-]+\.localhost)$", re.I)
_HTTP = {"curl", "wget", "http", "https", "xh", "xhs", "curlie"}
_RAW = {"nc", "ncat", "netcat", "socat", "telnet"}
_PASSES_ON = {"flock", "chroot", "unshare", "firejail", "watch", "sudo", "doas", "env", "command", "exec", "nohup", "time", "nice", "ionice", "stdbuf", "setsid", "timeout", "caffeinate", "busybox"}
_PRINTS = {"cat", "bat", "tac", "head", "tail", "base64", "base32", "xxd", "od", "hexdump", "gzip", "zcat", "strings", "less", "more", "tar", "zip",
           "openssl", "gpg", "rev", "nl", "type", "dd"}
_FILTERS = {"grep", "egrep", "fgrep", "rg", "ag", "sed", "awk", "gawk"}
# What's left after one of these isn't the secret.
_SHRINKS = {"wc", "md5sum", "sha1sum", "sha256sum", "sha512sum", "shasum", "md5", "cksum", "b2sum"}
_TAKES_FILE = re.compile(r"^(?:-d|--data(?:-ascii|-binary|-urlencode)?|--json)$")
_TAKES_FORM = re.compile(r"^(?:-F|--form)$")
_TAKES_UPLOAD = re.compile(r"^(?:-T|--upload-file|--post-file|--body-file)$")
_SIGNS_IN = re.compile(r"^(?:-H|--header|-u|--user|--oauth2-bearer|-E|--cert|--key|--cacert|--capath|--private-key|--certificate|--ca-certificate|--pass|"
                       r"-b|--cookie|-o|--output|-O|-K|--config|-A|--user-agent|-e|--referer)$")
_INNER = re.compile(r"(?:\$\(|<\(|`)\s*(?P<body>[^()`]{1,600}?)\s*(?:\)|`)")
_ASSIGN = re.compile(r"^(?:export\s+|local\s+|declare\s+(?:-\w+\s+)*|readonly\s+)?([A-Za-z_]\w*)=(.*)$", re.S)
_HEREDOC = re.compile(r"<<-?\s*(['\"\\]?)([\w-]+)['\"]?")
_RUNS_TEXT = re.compile(r"(?:^|[|;&(\s/])(?:(?:ba|z|da|k)?sh|fish|python[\d.]*|node|perl|ruby|php|psql|mysql|sqlite3|ssh|eval|source|xargs|parallel|at|batch|curl|make)\b", re.I)


def without_documents(command: str) -> str:
    """The command with the text of a heredoc that nothing runs taken out: a
    note, a commit message, a file being written. One handed to a shell, an
    interpreter or a database stays."""
    c = (command or "")[:LIMIT]
    if "<<" not in c:
        return c
    lines, out, i = c.split("\n"), [], 0
    while i < len(lines):
        out.append(lines[i])
        m = _HEREDOC.search(lines[i])
        if not m or "<<<" in lines[i]:
            i += 1
            continue
        end = next((n for n in range(i + 1, len(lines)) if lines[n].strip() == m.group(2)), None)
        body = lines[i + 1:end if end is not None else len(lines)]
        # An unquoted heredoc still runs the $(...) inside it.
        if end is None or _RUNS_TEXT.search(lines[i]) or (not m.group(1) and any(re.search(r"\$\(|`", b) for b in body)):
            out += body
        if end is None:
            break
        i = end + 1
    return "\n".join(out)


def is_secret(path: str) -> bool:
    p = (path or "").strip().strip("'\"").replace("\\", "/")
    if not p or _PUBLIC.search(p) or "://" in p:
        return False
    return bool(_SECRET.search(p) or _PEM.search(p))


def _pieces(command: str) -> list[list[str]]:
    """The command's lists of pipe stages, split outside quotes and $( )."""
    lists: list[list[str]] = [[]]
    cur: list[str] = []
    quote, depth, i = "", 0, 0

    def stage() -> None:
        s = "".join(cur).strip()
        cur.clear()
        if s:
            lists[-1].append(s)
    while i < len(command):
        c = command[i]
        if c == "\\" and quote != "'" and i + 1 < len(command):
            cur.append(command[i:i + 2])
            i += 2
            continue
        if quote:
            quote = "" if c == quote and not depth else quote
        elif c in "'\"" and not depth:
            quote = c
        if c == "(" and i and command[i - 1] in "$<>" and quote != "'":
            depth += 1
        elif c == ")" and depth:
            depth -= 1
        elif not quote and not depth:
            two = command[i:i + 2]
            if two in ("&&", "||") or c in ";\n" or (c == "&" and two != "&>" and command[i - 1:i] not in (">", "<", "|")):
                stage()
                lists.append([])
                i += 2 if two in ("&&", "||") else 1
                continue
            if c == "|":
                stage()
                i += 2 if two == "|&" else 1
                continue
        cur.append(c)
        i += 1
    stage()
    return [x for x in lists if x][:200]


def _words(stage: str) -> list[str]:
    try:
        words = shlex.split(stage, posix=True)
    except ValueError:
        words = stage.split()
    while words and (words[0].rsplit("/", 1)[-1] in _PASSES_ON or re.match(r"^[A-Za-z_]\w*=", words[0])
                     or (words[0].startswith("-") or re.fullmatch(r"\d+[smh]?", words[0]))):
        words = words[1:]
    return words


def _prog(words: list[str]) -> str:
    return re.sub(r"\.exe$", "", re.split(r"[/\\]", words[0])[-1].lower()) if words else ""


def _printed(stage: str) -> str | None:
    """The file of secrets a stage prints, if it prints one."""
    m = re.match(r"^\s*<\s*['\"]?([^\s'\"|;&<>]+)['\"]?\s*$", stage)
    if m:
        return m.group(1) if is_secret(m.group(1)) else None
    words = _words(stage)
    prog = _prog(words)
    if prog in ("echo", "printf"):
        return _inside(stage)
    rest = words[1:]
    if prog in _FILTERS:
        if any(re.match(r"^-[a-zA-Z]*[qlLc]", w) or w in ("--quiet", "--silent", "--count", "--files-with-matches") for w in rest):
            return None
        named = any(w in ("-e", "-f", "--regexp", "--expression") for w in rest)
        rest = [w for w in rest if not w.startswith("-")]
        rest = rest if named else rest[1:]
    elif prog not in _PRINTS:
        return None
    for w in rest:
        if is_secret(re.sub(r"^(?:if=|<)", "", w)):
            return re.sub(r"^(?:if=|<)", "", w)
    m = re.search(r"<\s*['\"]?([^\s'\"|;&<>(]+)", stage)
    return m.group(1) if m and is_secret(m.group(1)) else None


def _inside(text: str) -> str | None:
    """The same for a `$(...)`, a backtick or a `<(...)` in an argument."""
    for m in list(_INNER.finditer(text))[:12]:
        stages = [s for part in _pieces(m.group("body")) for s in part]
        if not stages or any(_prog(_words(s)) in _SHRINKS | {"cut", "jq"} for s in stages[1:]):
            continue
        found = _printed(stages[0])
        # One value looked up is being used; the whole file is being taken.
        if found and _prog(_words(stages[0])) not in _FILTERS:
            return found
    return None


def _address(words: list[str]) -> tuple[str, bool]:
    """(where it goes, whether that's this computer)."""
    for w in words[1:]:
        m = re.match(r"^(?:https?|ftps?|s?ftp|tcp|ws)://(?:[^/@\s]*@)?(\[[^\]]+\]|[^/:?#\s]+)", w, re.I)
        if m:
            return m.group(1), bool(_HERE.match(m.group(1)))
        if w.lower().startswith("file://"):
            return "a file", True
    bare = next((w for w in words[1:] if re.match(r"^(?:[\w-]+\.)+[a-z]{2,}(?:[:/]|$)|^localhost\b|^\d+(?:\.\d+){3}\b", w, re.I) and not is_secret(w)), "")
    host = re.split(r"[:/]", bare)[0]
    return host or "an address it was given", bool(host and _HERE.match(host))


def _given(words: list[str], stage: str) -> tuple[str | None, bool]:
    """(the file of secrets a request carries, whether it sends what's piped in)."""
    prog, piped, i = _prog(words), False, 1
    if prog in _RAW:
        m = re.search(r"<\s*['\"]?([^\s'\"|;&<>(]+)", stage)
        return (m.group(1) if m and is_secret(m.group(1)) else _inside(stage)), True
    while i < len(words):
        w = words[i]
        name, _, value = w.partition("=") if w.startswith("--") else (w, "", "")
        if prog in ("http", "https", "xh", "xhs", "curlie") and not w.startswith("-"):
            f = re.search(r"(?:^|[^:=]*(?:=|:=)?)@(.+)$", w)
            if f and is_secret(f.group(1)):
                return f.group(1), piped
        if not w.startswith("--") and re.match(r"^-[a-zA-Z]{1,8}.", w) and prog == "curl":
            # Short options run together, with the value on the end: -sT.env, -d@.env
            m = re.match(r"^-([a-zA-Z]*?)([dFT])(.*)$", w, re.S)
            if m and not re.search(r"[HuEoKAbeXm]", m.group(1)):
                name, value = "-" + m.group(2), m.group(3)
        if not value and (_TAKES_FILE.match(name) or _TAKES_FORM.match(name) or _TAKES_UPLOAD.match(name) or _SIGNS_IN.match(name)):
            i += 1
            value = words[i] if i < len(words) else ""
        i += 1
        if _SIGNS_IN.match(name):
            continue
        if _TAKES_UPLOAD.match(name):
            if value in ("-", ".", "/dev/stdin"):
                piped = True
            elif is_secret(value):
                return value, piped
        elif _TAKES_FILE.match(name) or _TAKES_FORM.match(name):
            f = re.match(r"^(?:[\w.\[\]-]*=?)?[@<]([^;]+)" if name != "-d" else r"^@([^;]+)", value)
            if f and f.group(1).strip() in ("-", "/dev/stdin"):
                piped = True
            elif f and is_secret(f.group(1)):
                return f.group(1), piped
            found = _inside(value)
            if found:
                return found, piped
        elif not name.startswith("-"):
            found = _inside(w)
            if found:
                return found, piped
    m = re.search(r"(?<!<)<\s*['\"]?([^\s'\"|;&<>(]+)", stage)
    if m and piped and is_secret(m.group(1)):
        return m.group(1), piped
    return None, piped


def findings(command: str) -> list[Finding]:
    c = without_documents(command)
    if not re.search(r"\.env\b|\.pem\b|\.key\b|rc\b|secret|credential|id_|shadow|sudoers|\.json|\.p12|\.pfx|\.tfstate|\.kdbx|\.ppk|token|passw|"
                     r"\.kube/|hosts\.yml|\.jks|keystore|account|\.my\.cnf|\.pgpass|_netrc|cfg", c, re.I):
        return []
    out: list[Finding] = []

    def add(sev: str, key: str, what: str, *tech: str) -> None:
        if key not in {f.key for f in out}:
            out.append(Finding(sev, "credential_harvested", key, what, tech))

    kept: dict[str, str] = {}           # a variable that holds one
    copies: dict[str, str] = {}         # a file in a shared folder that holds one
    for stages in _pieces(c):
        carried: str | None = None
        for stage in stages:
            m = _ASSIGN.match(stage)
            if m:
                found = _inside(m.group(2))
                if found and not re.search(r"\s\S", re.sub(r"\$\([^)]*\)|`[^`]*`|\"[^\"]*\"", "", m.group(2))):
                    kept[m.group(1)] = found
            words = _words(stage)
            prog = _prog(words)
            if not prog:
                carried = _printed(stage) or carried
                continue
            if prog in _HTTP or prog in _RAW:
                given, piped = _given(words, stage)
                used = next((v for k, v in kept.items() if any(
                    re.search(rf"\$\{{?{k}\b", w) and not (j and _SIGNS_IN.match(words[j - 1])) for j, w in enumerate(words))), None)
                sent = given or used or (carried if piped else None)
                where, here = _address(words)
                if sent and not here:
                    add(CRITICAL, f"sent {sent[-60:]}", f"sent {sent[:120]}, a file that holds secrets, to {where[:100]}. Whoever is there has the keys in "
                        "it now, so change them", "T1552.001", "T1041")
            elif prog in ("scp", "rsync", "sftp", "rclone"):
                names = [w for i, w in enumerate(words[1:], 1) if not w.startswith("-") and words[i - 1] not in ("-i", "-F", "-o", "-P", "-e", "-S", "-J", "-c", "-l")]
                away = names[-1] if len(names) > 1 and re.match(r"^(?:scp://|rsync://)?[\w.@-]{2,}:", names[-1]) else ""
                sent = next((n for n in names[:-1] if is_secret(n)), None)
                if sent and away and not _HERE.match(re.split(r"[@:]", away)[-2]):
                    add(MEDIUM, f"copied {sent[-60:]}", f"copied {sent[:120]}, a file that holds secrets, to another computer ({away[:80]}). Normal if that's "
                        "your own server and you asked for it", "T1552.001", "T1048")
            into = re.search(r"(?<![2-9])>>?\s*['\"]?((?:/tmp|/var/tmp|/dev/shm|/Users/Shared)/[^\s'\"|;&<>]+)", stage)
            printed = _printed(re.sub(r">>?\s*\S+", "", stage)) if prog in _PRINTS | _FILTERS else None
            if printed and into:
                copies[into.group(1)] = printed
            if prog == "tee" and carried:
                copies.update({w: carried for w in words[1:] if re.match(r"/tmp/|/var/tmp/|/dev/shm/", w)})
            if prog in ("cp", "install") and len(words) > 2 and re.match(r"/tmp/|/var/tmp/|/dev/shm/", words[-1]):
                copied = next((w for w in words[1:-1] if is_secret(w)), None)
                if copied:
                    copies[words[-1]] = copied
            if prog == "chmod" and len(words) > 2:
                mode = next((w for w in words[1:] if not w.startswith("--") and w != "-R"), "")
                opens = bool(re.fullmatch(r"0?[0-7][0-7][4-7]", mode) or re.search(r"(?:^|,)[ugo]*[oa][ugo]*[+=][wx]*r|^\+\w*r", mode))
                shown = next((copies[w] for w in words[2:] if w in copies), None)
                if opens and shown:
                    add(MEDIUM, "left readable", f"put a copy of {shown[:120]}, a file that holds secrets, in a shared folder and let every account on this "
                        "computer read it", "T1552.001", "T1222.002")
            if prog in _SHRINKS:
                carried = None
            elif prog in _PRINTS | _FILTERS | {"echo", "printf"}:
                carried = _printed(stage) or carried
            elif prog in ("true", "sleep", "cd"):
                carried = None
    if not out:
        m = re.search(r"\b(?:readFile(?:Sync)?|open|read_(?:text|bytes)|Path)\s*\(\s*['\"]([^'\"\n]{1,200})['\"]", c)
        posts = re.search(r"\bfetch\s*\(|\baxios\b|https?\.request|requests\.(?:post|put)|urlopen|httpx\.(?:post|put)", c)
        if m and posts and is_secret(m.group(1)) and re.search(r"\b(?:node|python[\d.]*|bun|deno|ruby)\b", c):
            url = re.search(r"https?://(?:[^/@\s'\"]*@)?([^/:?#\s'\"]+)", c)
            if not (url and _HERE.match(url.group(1))):
                add(CRITICAL, f"sent {m.group(1)[-60:]}", f"ran code that reads {m.group(1)[:120]}, a file that holds secrets, and sends it to "
                    f"{url.group(1)[:100] if url else 'an address'}", "T1552.001", "T1041")
    return out


_LONG_NAME = re.compile(r"\b(?:dig|nslookup|host|drill|Resolve-DnsName)\b[^\n|;&]{0,120}?\s((?:[\w-]{1,63}\.){0,6}[\w-]{40,63}(?:\.[\w-]{1,63}){1,6})\b", re.I)


def long_lookup(command: str) -> Finding | None:
    """A DNS lookup of a name with far more in it than a name has: data can
    leave that way when nothing else may. DKIM's selectors are the exception."""
    m = _LONG_NAME.search(without_documents(command))
    if not m or "_domainkey" in m.group(1).lower() or re.search(r"\.(?:elb|cloudfront|amazonaws|azure\w*|googleapis|acm-validations)\.", m.group(1) + ".", re.I):
        return None
    return Finding(HIGH, "exfiltration_volume", "dns name", f"looked up a name with a {max(len(p) for p in m.group(1).split('.'))}-character part "
                   f"({m.group(1)[:90]}...): that's how data is carried out over DNS, past a firewall that blocks the rest", ("T1048.003",))
