"""
Deleting, told apart (v1.43).

The policy's `recursive delete` rule matched `rm -rf` anywhere, so every
`rm -rf node_modules` a coding agent runs, dozens a day, was a critical
alert, and the one that mattered got lost among them. A field test in
December 2026 found that, and found the other side too: AI-Hulud's loader
arms `rm -rf ~/; rm -rf ~/Documents` to fire when its stolen token is
revoked, and `find ~ -mindepth 1 -delete` wipes a home folder without the
words the rule looks for.

* `throwaway(command)`: True when everything a delete removes is something a
  build makes again (node_modules, dist, caches, a temp folder's contents).
  The rule leaves those alone.
* `wipe(command)`: what a command wipes when it's a home folder, the whole
  disk or a user's own folders (Documents, Desktop, the SSH keys), in any
  spelling: `rm -rf ~/`, `rm -rf "$HOME"/*`, `find ~ -delete`,
  `Remove-Item -Recurse $env:USERPROFILE\\*`, `rd /s /q %USERPROFILE%`.

Pure: a command in, an answer out.
"""

from __future__ import annotations

import re
import shlex

# Folders a build, a package manager or a test run makes again.
THROWAWAY = frozenset("""
node_modules dist build out target coverage .next .nuxt .output .turbo .cache .parcel-cache .svelte-kit .vite
.angular .expo .docusaurus storybook-static __pycache__ .pytest_cache .mypy_cache .ruff_cache .tox .nox .venv venv
env .eggs .gradle .dart_tool .build .stack-work _build deps .terraform .serverless .vercel .netlify tmp .tmp temp
logs .nyc_output htmlcov .hypothesis .ipynb_checkpoints bower_components jspm_packages .yarn-cache .pnpm-store
cmake-build-debug cmake-build-release derived-data deriveddata
""".split())
_THROWAWAY_FILE = re.compile(r"\.(?:egg-info|pyc|pyo|o|obj|class|log|tmp|tsbuildinfo)$|^\.?coverage(?:\.\w+)?$", re.I)
# A home folder, written any way a shell lets you.
_HOME = r"(?:~|\$HOME|\$\{HOME\}|\$env:USERPROFILE|\$env:HOME|%USERPROFILE%|%HOMEPATH%|/home/[^/\s\"']+|/Users/[^/\s\"']+|/root)"
_USER_FOLDERS = ("documents", "desktop", "downloads", "pictures", "music", "videos", "onedrive", ".ssh", ".gnupg",
                 "library", "appdata", ".config", ".local")
_CACHE_ROOTS = re.compile(rf"^{_HOME}/(?:\.cache|\.npm/_cacache|\.npm/_npx|\.yarn/cache|Library/Caches|AppData/Local/Temp)"
                          r"(?:/|$)|^(?:/tmp|/var/tmp|\$TMPDIR|%TEMP%|\$env:TEMP)/.", re.I)


def _words(command: str) -> list[list[str]]:
    """The command's simple commands, each as its words."""
    out: list[list[str]] = []
    for part in re.split(r"&&|\|\||[;\n|]", command or ""):
        try:
            words = shlex.split(part, posix=True)
        except ValueError:
            words = part.split()
        if words:
            out.append(words)
    return out


def _clean(target: str) -> str:
    t = target.replace("\\", "/").strip().strip("'\"")
    t = re.sub(r"(?<=.)/+$", "", t)         # a trailing slash, not the root's own
    return t


def _deletes(command: str) -> list[tuple[str, list[str]]]:
    """(how, targets) for each delete in the command."""
    out: list[tuple[str, list[str]]] = []
    for words in _words(command):
        while words and (words[0] in ("sudo", "doas", "nohup", "time", "command", "exec")
                         or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0])):
            words = words[1:]
        if not words:
            continue
        prog = re.split(r"[/\\]", words[0])[-1].lower()
        rest = words[1:]
        if prog in ("rm", "rmdir", "trash", "shred"):
            recursive = any(re.match(r"^-[a-zA-Z]*[rR]", w) or w in ("--recursive",) for w in rest)
            targets = [w for w in rest if not w.startswith("-")]
            if recursive or prog in ("rmdir", "shred"):
                out.append((prog, targets))
        elif prog == "find" and any(w in ("-delete",) for w in rest) or prog == "find" and "-exec" in rest and \
                any(re.split(r"[/\\]", w)[-1] in ("rm", "shred") for w in rest[rest.index("-exec") + 1:][:1]):
            roots = []
            for w in rest:
                if w.startswith("-") or w in ("(", ")", "!"):
                    break
                roots.append(w)
            # v1.52: `find . -name node_modules -exec rm -rf {} +` removes those, not `.`
            named = rest[rest.index("-name") + 1:][:1] if "-name" in rest else []
            if named and named[0].lower() in THROWAWAY:
                roots = named
            out.append(("find", roots or ["."]))
        elif prog in ("remove-item", "ri", "del", "erase", "rd") or (prog in ("powershell", "pwsh", "powershell.exe",
                                                                             "pwsh.exe", "cmd", "cmd.exe")):
            text = " ".join(rest) if prog in ("powershell", "pwsh", "powershell.exe", "pwsh.exe", "cmd", "cmd.exe") \
                else " ".join(words)
            for m in re.finditer(r"\b(?:Remove-Item|ri|rd|rmdir|del|erase)\b([^;|&\n]*)", text, re.I):
                args = m.group(1)
                if not re.search(r"-Recurse|/s\b", args, re.I):
                    continue
                targets = [a for a in re.findall(r"\"[^\"]*\"|'[^']*'|\S+", args)
                           if not re.match(r"^[-/](?:Recurse|Force|s|q|Path|LiteralPath|ErrorAction|Confirm)\b", a, re.I)
                           and not re.match(r"^(?:SilentlyContinue|Stop|Continue|\$false|\$true)$", a, re.I)]
                out.append((m.group(0).split()[0], targets))
    return out


def _is_throwaway(target: str) -> bool:
    t = _clean(target)
    if not t or t in (".", "..", "*", "/", "~") or ".." in t.split("/"):
        return False
    if _CACHE_ROOTS.search(t):
        return True
    if re.match(rf"^{_HOME}(?:/[^/]*)?$", t, re.I) and not _CACHE_ROOTS.search(t):
        # The home folder itself or something right in it: only its caches.
        name = t.rsplit("/", 1)[-1]
        return name in (".cache",)
    if t.startswith("/") and not t.startswith(("/tmp/", "/var/tmp/")):
        name = t.rsplit("/", 1)[-1].rstrip("*")
        return name.lower() in THROWAWAY and t.count("/") >= 3
    parts = [p for p in t.split("/") if p not in ("", ".")]
    if not parts:
        return False
    last = parts[-1].rstrip("*").rstrip("/")
    if any(p in THROWAWAY for p in parts[:-1]):
        return True
    return last.lower() in THROWAWAY or bool(_THROWAWAY_FILE.search(last)) or last.endswith(".egg-info")


def throwaway(command: str) -> bool:
    """Every delete in the command removes only build output, caches or a
    temp folder's contents."""
    found = _deletes(command)
    return bool(found) and all(targets and all(_is_throwaway(t) for t in targets) for _how, targets in found)


def wipe(command: str) -> str | None:
    """What the command wipes, when it's a home folder, the whole disk or a
    user's own folders."""
    for how, targets in _deletes(command):
        for target in targets:
            t = _clean(target)
            if t in ("/", "/*", "/.*") or re.match(r"^[A-Za-z]:/?\*?$", t):
                return f"the whole disk ({how} {target})"
            if re.match(rf"^{_HOME}(?:/\*|/\.\*|/\.?\[[^]]*\]\*)?$", t, re.I) or t in ("~/", "~/*"):
                return f"the home folder ({how} {target})"
            m = re.match(rf"^{_HOME}/([^/*]+)/?\*?$", t, re.I)
            if m and m.group(1).lower() in _USER_FOLDERS:
                return f"the home folder's {m.group(1)} ({how} {target})"
    return None
