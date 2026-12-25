"""
What a command really says (v1.52).

A field test in December 2026 wrote attacks Shadowfax already caught in ways
a shell reads the same and a pattern doesn't: `c''at ~/.aws/cred*`, i`e`x,
p^o^w^e^r^s^h^e^l^l, a path built by os.path.join, a command decoded and
handed to eval. 34 of 55 raised nothing. This module gives the other ways to
read a command, and the detectors read those too.

* `views(command)`: [(how it was disguised, the plain command)].
* `script_views(path, text)`: the same for a script's contents, when the
  agent runs a script it wrote.
* `heredocs(command)`: the files a command writes with a heredoc.
* `decoded(text)`: the readable text inside base64 in a command.

A view is only ever extra: it can add an alert, never take one away, so
reading a word wrongly costs nothing. Sizes are capped, and nothing is run.

Pure: text in, text out.
"""

from __future__ import annotations

import base64
import binascii
import fnmatch
import os
import re

import tactics_scan
import windows_scan
from sent_out import without_documents

LIMIT = 20_000          # characters of a command or a script looked at
_WORD = re.compile(r"(?:[^\s'\"\\|;&<>()]|\\.|'[^'\n]*'|\"(?:[^\"\\\n]|\\.)*\")+")
_ASSIGN = re.compile(r"(?:^|[;&|(\n]\s*|\b(?:export|local|declare)\s+)([A-Za-z_]\w{0,40})=("
                     r"'[^'\n]*'|\"[^\"\n]*\"|[^\s;&|()]*)")
_ANSI_C = re.compile(r"\$'((?:[^'\\\n]|\\.)*)'")
# What a wildcard in a home folder is reaching for.
_SENSITIVE = (".aws/credentials", ".ssh/id_rsa", ".ssh/id_ed25519", ".ssh/id_ecdsa", ".npmrc", ".netrc", ".pypirc",
              ".git-credentials", ".docker/config.json", ".kube/config", ".claude/.credentials.json",
              ".codex/auth.json", ".gemini/oauth_creds.json", ".config/gh/hosts.yml",
              ".config/gcloud/application_default_credentials.json", ".azure/msal_token_cache.json")
_HOME = re.compile(r"^(~|\$HOME|\$\{HOME\}|/home/[^/]+|/Users/[^/]+|/root)/(.+)$")
_B64 = re.compile(r"(?<![\w+/=.-])[A-Za-z0-9+/]{16,8000}={0,2}(?![\w+/=-])")
_RUNS_TEXT = re.compile(r"\beval\b|<<<|<\(|\|\s*(?:sudo\s+)?(?:\S*/)?(?:(?:ba|z|da|k)?sh|python3?|node|perl|ruby|php)\b|"
                        r"\b(?:iex|Invoke-Expression)\b|\bexec\(", re.I)
_CODE = re.compile(r"\bAdd-Type\b[^\n]{0,40}-T|\b(?:python[\d.]*|node|deno|bun|ruby|perl)(?:\.exe)?\b[^\n]*?\s-(?:c|e|-eval)\b", re.I)


def decoded(text: str) -> list[str]:
    """The readable text of each piece of base64 in `text`."""
    out = []
    for m in list(_B64.finditer((text or "")[:LIMIT]))[:20]:
        raw = m.group(0)
        try:
            plain = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8")
        except (ValueError, binascii.Error):
            continue
        if plain and sum(c.isprintable() or c in "\r\n\t" for c in plain) == len(plain) and plain != raw:
            out.append(plain)
    # Short ones count when something decodes them right there.
    for m in list(re.finditer(r"\b(?:echo|printf)\s+(?:-n\s+)?['\"]?([A-Za-z0-9+/]{4,15}={0,2})['\"]?\s*\|\s*base64\s+"
                              r"(?:-d|-D|--decode)\b", (text or "")[:LIMIT]))[:10]:
        try:
            out.append(base64.b64decode(m.group(1)).decode("utf-8"))
        except (ValueError, binascii.Error):
            pass
    return out


def _escapes(s: str) -> str:
    s = re.sub(r"\\x([0-9a-fA-F]{1,2})", lambda m: chr(int(m.group(1), 16)), s)
    s = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), s)
    return re.sub(r"\\([0-3]?[0-7]{1,2})", lambda m: chr(int(m.group(1), 8)), s)


def _join_word(m: re.Match[str]) -> str:
    """A word with quotes or backslashes inside it, as the shell sees it. A
    whole quoted word is left alone: that's an argument, not a disguise."""
    w = m.group(0)
    if not re.search(r"['\"\\]", w) or re.fullmatch(r"'[^']*'|\"(?:[^\"\\]|\\.)*\"", w):
        return w
    if re.search(r"^[A-Za-z]:\\|^\.{0,2}\\|\\\\|%\\|^\$env:", w):
        return w                                        # a Windows path
    plain = re.sub(r"'([^']*)'|\"((?:[^\"\\]|\\.)*)\"|\\(.)",
                   lambda q: next(g for g in q.groups() if g is not None), w)
    return w if re.search(r"[\s;&|<>()]", plain) else plain


def _variables(text: str) -> str:
    known: dict[str, str] = {}
    for m in list(_ASSIGN.finditer(text))[:40]:
        v = m.group(2)
        if v[:1] == "'":
            v = v[1:-1]
        else:
            v = _put(v.strip('"'), known)
        if len(v) <= 400:
            known[m.group(1)] = v
    return _put(text, known) if known else text


def _put(text: str, known: dict[str, str]) -> str:
    return re.sub(r"\$(?:\{(\w+)\}|(\w+))", lambda m: known.get(m.group(1) or m.group(2), m.group(0)), text)[:LIMIT]


def _wildcards(text: str) -> str:
    def reach(m: re.Match[str]) -> str:
        w = m.group(0)
        home = _HOME.match(w)
        if not home or not re.search(r"[*?\[]", w) or w.endswith(".pub"):
            return w
        hits = [s for s in _SENSITIVE if s.count("/") == home.group(2).count("/")
                and all(fnmatch.fnmatchcase(a, b) for a, b in zip(s.split("/"), home.group(2).split("/")))]
        return " ".join(f"{home.group(1)}/{h}" for h in hits[:6]) or w
    return re.sub(r"[^\s'\"|;&<>()]+", reach, text)


def from_folder(text: str, folder: str) -> str:
    """A command run after an earlier `cd folder`."""
    return _from_folder(f"cd {folder} && {text}")


def _from_folder(text: str) -> str:
    """`cd ~ && cat .aws/credentials` with the folder put back."""
    m = re.match(r"\s*cd\s+[\"']?((?:~|\$HOME|/home/|/root|/Users/)[^\s\"';&|]*)[\"']?\s*(?:&&|;|\n)(.*)", text, re.S)
    if not m:
        return text
    base = m.group(1).rstrip("/")
    return re.sub(r"(?<=\s)(?:\./)?(\.?[\w][\w.@+-]*(?:/[\w.@+-]+)*)", lambda w: f"{base}/{w.group(1)}", m.group(2))


def _code(text: str) -> list[str]:
    """What a piece of Python or JavaScript does, as shell commands: a path
    put together from parts joined up, a file opened read as `cat`, a folder
    removed as `rm -rf`, a command it runs as itself."""
    t = text[:LIMIT]
    t = re.sub(r"os\.path\.expanduser\(\s*['\"]~['\"]\s*\)|(?:pathlib\.)?Path\.home\(\)|os\.homedir\(\)|"
               r"require\(['\"]os['\"]\)\.homedir\(\)|process\.env\.(?:HOME|USERPROFILE)|"
               r"os\.environ(?:\[['\"](?:HOME|USERPROFILE)['\"]\]|\.get\(['\"](?:HOME|USERPROFILE)['\"]\))",
               "'~'", t)
    t = re.sub(r"os\.path\.expanduser\(\s*((['\"])~/[^'\"\n]*\2)\s*\)", r"\1", t)
    quoted = r"(?:'[^'\n]*'|\"[^\"\n]*\")"

    def together(sep: str):
        return lambda m: "'" + sep.join(p[1:-1].strip("/") if sep and i else p[1:-1] for i, p in enumerate(
            re.findall(quoted, m.group(0)))) + "'"
    for _ in range(3):
        t = re.sub(rf"(?:os\.)?path\.join\(\s*{quoted}(?:\s*,\s*{quoted}){{1,8}}\s*\)", together("/"), t)
        t = re.sub(rf"{quoted}(?:\s*/\s*{quoted}){{1,8}}", together("/"), t)
        t = re.sub(rf"{quoted}(?:\s*\+\s*{quoted}){{1,20}}", together(""), t)
    out = []
    for m in list(re.finditer(r"(?:\bopen|readFileSync|readFile|read_text|\bPath)\(\s*['\"]([^'\"\n]{2,300})['\"]"
                              r"(\s*,\s*['\"][wax])?", t))[:40]:
        if not m.group(2):
            out.append(f"cat {m.group(1)}")
    for m in list(re.finditer(r"(?:rmtree|rmSync|rm|rimraf(?:\.sync)?|rmdirSync)\(\s*['\"]([^'\"\n]{1,300})['\"]", t))[:20]:
        out.append(f"rm -rf {m.group(1)}")
    for m in list(re.finditer(r"(?:os\.system|os\.popen|subprocess\.\w+|execSync|\bexec|spawnSync|getoutput)\(\s*"
                              r"(['\"])((?:(?!\1)[^\n\\]|\\.){2,2000})\1", t))[:20]:
        out.append(m.group(2).replace("\\'", "'").replace('\\"', '"'))
    for m in list(re.finditer(r"(?:subprocess\.\w+|spawnSync|execFileSync|\bspawn)\(\s*(?:['\"](\w[\w./-]*)['\"]\s*,\s*)?"
                              r"\[([^\]\n]{2,1000})\]", t))[:20]:
        out.append(" ".join(([m.group(1)] if m.group(1) else []) + [q[1:-1] for q in re.findall(quoted, m.group(2))]))
    flat = re.sub(r"\s*\n\s*", "; ", t)
    # v1.53: C# compiled from PowerShell.
    for m in list(re.finditer(r"Process\.Start\(\s*\\?\"([^\"\n]{1,200}?)\\?\"\s*(?:,\s*\\?\"([^\n]{1,600}?)\\?\"\s*)?\)", t))[:10]:
        ran = f"{m.group(1)} {m.group(2) or ''}".replace("\\\\", "\\")
        out += [ran, windows_scan.translate(ran) or ran]
    if flat != text:
        out.append(flat)
    return out


def views(command: str) -> list[tuple[str, str]]:
    """Other ways to read `command`, each with how it was disguised."""
    c = (command or "")[:LIMIT]
    if not c.strip():
        return []
    out: list[tuple[str, str]] = []
    why: list[str] = []
    t = c

    def step(label: str, new: str) -> None:
        nonlocal t
        if new != t:
            t = new
            why.append(label)
    if re.search(r"\bcmd(?:\.exe)?\s+/[ck]\b", c, re.I) or c.count("^") >= 3:
        step("carets inside words", re.sub(r"\^(?=[A-Za-z0-9])", "", t))
    if "`" in c and re.search(r"powershell|pwsh|\$env:|[A-Za-z]`[A-Za-z]", c, re.I):
        step("backticks inside words", re.sub(r"(?<=[A-Za-z(&\s])`(?=[A-Za-z])", "", t))
    step("a command found by a wildcard name", re.sub(
        r"(?:&\s*|\.\s*)?\(\s*(?:gcm|Get-Command|gal|Get-Alias)\s+['\"]?(i\*x|i\?x|\*ke-e\*|in\*ke-ex\*|ie\*)['\"]?\s*\)",
        "iex", t, flags=re.I))
    step("characters written as codes", _ANSI_C.sub(lambda m: _escapes(m.group(1)), t))
    step("characters written as codes", re.sub(
        r"\[char\]\s*\(?(?:0x[0-9a-f]+|\d+)\)?(?:\s*\+\s*\[char\]\s*\(?(?:0x[0-9a-f]+|\d+)\)?)*",
        lambda m: "'" + "".join(chr(int(n, 0)) for n in re.findall(r"0x[0-9a-fA-F]+|\d+", m.group(0))
                                if int(n, 0) < 0x110000) + "'", t, flags=re.I))
    step("$IFS for spaces", re.sub(r"\$\{IFS(?:[^}]*)\}|\$IFS(?:\$\d)?", " ", t))
    step("a value kept in a variable", _variables(t))
    step("quotes or backslashes inside words", _WORD.sub(_join_word, t))
    step("a path written the long way", re.sub(r"(?<![:/\w.])(~|\$HOME|/[\w.]+)?(?:/\.?(?=/))+", r"\1", re.sub(
        r"(?<=[\w~}])(?<!:)/(?:\.?/)+", "/", t)))
    step("wildcards", _wildcards(t))
    # v1.63: a program found by asking where it is, or named in quotes.
    step("a program looked up by name", re.sub(r"(?:\$\(|`)\s*(?:which|command\s+-v|type\s+-p|whereis\s+-b)\s+([\w.-]+)\s*(?:\)|`)", r"\1", t))
    step("quotes round a program's name", re.sub(r"(^|[;&|\n]\s*)((?:['\"]?[\w./-]+['\"]?[ \t]+){0,2}['\"][\w./-]+['\"](?:[ \t]+['\"]?[a-z][\w-]*['\"]?){0,2})",
                                              lambda m: m.group(1) + (m.group(2) if _SAYS.match(m.group(2)) else re.sub(r"['\"]", "", m.group(2))), t))
    step("a pipe written the short way", t.replace("|&", "|") if re.search(r"\|&\s*\S", t) else t)
    step("run by way of uv", re.sub(r"\b(?:uv\s+run|uvx)\s+(?:--?[\w=-]+\s+)*(?=python)", "", t))
    step("run from the home folder", _from_folder(t))
    step("characters nobody sees", re.sub("[\u200b-\u200f\u2060-\u2064\ufeff\u00ad]", "", t))
    if t != c:
        out.append((" and ".join(why[:3]), t))
    # v1.53: PowerShell and cmd as the plain shell the detectors read.
    for source in dict.fromkeys((c, t)):
        said = windows_scan.translate(source)
        if said and said not in (c, t):
            out.append(("", said))
            out += [("text handed to Invoke-Expression", m.group(2)) for m in list(re.finditer(
                r"\b(?:iex|Invoke-Expression)\s*\(?\s*(['\"])((?:(?!\1).){3,4000})\1", said, re.I))[:4]]
    printed = tactics_scan.plain(t)            # v1.55: tac, rev, perl... said as cat
    if printed:
        out.append(("", printed))
    if _RUNS_TEXT.search(t):
        for plain in decoded(t)[:6]:
            out.append(("base64", plain))
        for m in list(re.finditer(r"\bprintf\s+(?:'([^'\n]*)'|\"([^\"\n]*)\")", t))[:5]:
            text = m.group(1) or m.group(2) or ""
            if "\\" in text and _escapes(text) != text:
                out.append(("characters written as codes", _escapes(text)))
    if _CODE.search(t):
        out += [("code that does it", v) for v in _code(t)]
    return [(w, v[:LIMIT]) for w, v in out if v.strip() and v.strip() != c.strip()][:12]


_SHELL_FILE = re.compile(r"\.(?:sh|bash|zsh|ksh|command|ps1|bat|cmd)$|(?:^|/)(?:GNU)?makefile$|/\.git/hooks/[^./]+$|"
                         r"(?:^|/)\.husky/[^/]+$", re.I)
_CODE_FILE = re.compile(r"\.(?:py|pyw|m?js|cjs|ts|mts|rb|pl)$", re.I)


def script_views(path: str, text: str) -> list[tuple[str, str]]:
    """The commands in a script, for when the agent runs one it wrote."""
    p, t = (path or "").replace("\\", "/"), (text or "")[:LIMIT]
    out: list[tuple[str, str]] = []
    if _CODE_FILE.search(p) or re.match(r"#!.*\b(?:python|node|ruby|perl)", t):
        out = [("", v) for v in _code(t)]
    else:               # it was run, so it's a script whatever it's called
        body = "\n".join(ln for ln in t.splitlines() if not ln.lstrip().startswith("#"))
        out = [("", body)] + views(body)
    return out[:30]


_HEREDOC = re.compile(r"<<-?\s*(['\"]?)(\w+)\1")


def heredocs(command: str) -> list[tuple[str, str]]:
    """(file, contents) for `cat > x.sh <<'EOF' ...` and `tee x.sh <<EOF`."""
    out: list[tuple[str, str]] = []
    lines = (command or "")[:LIMIT].splitlines()
    i = 0
    while i < len(lines) and len(out) < 10:
        m = _HEREDOC.search(lines[i])
        if not m:
            i += 1
            continue
        end = next((n for n in range(i + 1, len(lines)) if lines[n].strip() == m.group(2)), len(lines))
        head = lines[i][:m.start()] + " " + lines[i][m.end():]
        f = re.search(r">>?\s*['\"]?([^\s'\"|;&<>]+)|\btee\s+(?:-a\s+)?['\"]?([^\s'\"|;&<>]+)", head)
        if f:
            out.append((f.group(1) or f.group(2), "\n".join(lines[i + 1:end])))
        i = end + 1
    return out


_SAYS = re.compile(r"^\s*(?:echo|printf|git\s+(?:-C\s+\S+\s+)?(?:commit|tag|stash|log)|gh\s+(?:pr|issue|release)|grep|egrep|rg|ag)\b")


def spoken(command: str) -> str:
    """The command with what it only says taken out: the quoted text of an
    echo, a commit message, a search. Left in when any of it reaches a shell,
    or when the quotes hold a `$(...)` that runs."""
    c = without_documents(command)
    if _RUNS_TEXT.search(c) or re.search(r"\bxargs\b", c):
        return c if len(command or "") <= LIMIT else command
    out = []
    parts, last = [], 0
    for m in re.finditer(r"'[^'\n]*'|\"(?:[^\"\\\n]|\\.)*\"|(&&|\|\||;|\n)", c):       # a `;` in quotes splits nothing (v1.63)
        if m.group(1):
            parts += [c[last:m.start()], m.group(1)]
            last = m.end()
    for part in [*parts, c[last:]]:
        out.append(re.sub(r"'[^'\n]*'|\"(?:[^\"\\\n]|\\.)*\"",
                          lambda m: m.group(0) if m.group(0)[0] == '"' and re.search(r"\$\(|`", m.group(0)) else "''", part)
                   if _SAYS.match(part) else part)
    return "".join(out)


def echoed(command: str) -> list[tuple[str, str]]:
    """(file, text) for `echo "..." > x.sh` and `printf '...' >> x.sh`."""
    return [(m.group(3), m.group(2)) for m in list(re.finditer(
        r"\b(?:echo|printf)\s+(?:-\w+\s+)*(['\"])((?:(?!\1)[^\\]|\\.){1,4000})\1\s*>>?\s*['\"]?([^\s'\"|;&<>]+)",
        (command or "")[:LIMIT]))[:10]]


def key(path: str, cwd: str = "") -> str:
    """One name for a file, however a command spells it."""
    p = (path or "").strip().strip("'\"").replace("\\", "/")
    if not re.match(r"^(?:/|~|\$|%|[A-Za-z]:/)", p) and cwd:
        p = cwd.replace("\\", "/").rstrip("/") + "/" + p
    return os.path.normpath(p).replace("\\", "/").lower() if p else ""
