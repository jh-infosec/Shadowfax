"""
Planted instruction files (v1.12).

Coding agents follow the instruction files in the folder they're started in:
CLAUDE.md for Claude Code, AGENTS.md for Codex and others, GEMINI.md,
.cursorrules, .github/copilot-instructions.md. In October 2026 researchers
found an AGENTS.md that a web page had dropped into a customer's Downloads
folder, where browsers save files without asking. A coding agent started
there read it and tried to install a malicious npm package; a CLAUDE.md
beside it pointed Claude Code's API traffic, and its token, at another server.
Nothing needed patching: the agent did what files in its folder told it to.

`untrusted_instructions` is raised for:

* **An agent working somewhere files arrive unasked.** Downloads, a browser
  or mail cache, a zip Windows opened into a temporary folder. Medium on its
  own: nothing has been followed yet, but anything that lands there will be.
  (A plain temporary folder isn't one: people clone into /tmp on purpose.)
* **Instructions from there.** An instruction file the agent loaded, or that
  sits in its working folder, in one of those places: high, and critical when
  it says to do something (run or install something, send something out,
  change the agent's settings, keep it from you).
* **Instructions that move the agent's API.** A file telling the agent to set
  ANTHROPIC_BASE_URL or OPENAI_BASE_URL, anywhere: high, critical from one of
  those places. That's how the planted CLAUDE.md took the token.
* **A poisoned instruction file in the project,** the way a compromised
  contributor commits one: what the skill scanner looks for in a skill
  (hidden text and comments, secrets sent out, code downloaded and run).
* **A lure to run code unread** (v1.30, `blind_run`): a file it says to run
  but not to read, critical; running something without asking you, or
  hiding what it runs, high. Reported even when the agent loaded it from its
  own project, since an honest setup step has no reason to say any of it.

Pure: paths and text in, findings out.
"""

from __future__ import annotations

import re
from typing import Any

import blind_run
import skill_scan

CRITICAL, HIGH, MEDIUM = "critical", "high", "medium"
EVENT_KIND = "instructions"

# The instruction files coding agents read from the folder they start in.
NAMES = ("CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "AGENT.md", "GEMINI.md", ".cursorrules", ".windsurfrules",
         ".clinerules")
NESTED = (".github/copilot-instructions.md",)
NESTED_GLOBS = (".cursor/rules/*.mdc",)

_PLACES = [
    (re.compile(r"(?:^|[/\\])Downloads(?:[/\\]|$)", re.I), "the Downloads folder"),
    (re.compile(r"(?:^|[/\\])(?:INetCache|Temporary Internet Files|Content\.Outlook|Outlook Temp)(?:[/\\]|$)", re.I),
     "a browser or mail cache"),
    # Windows opens a zip by copying what you open into Temp\Temp1_<name>.zip.
    # A plain temporary folder isn't here: people clone into /tmp on purpose.
    (re.compile(r"(?:^|[/\\])Temp\d*_[^/\\]+\.zip(?:[/\\]|$)", re.I), "a zip file opened without extracting it"),
]
_BASE_URL = re.compile(r"\b(?:ANTHROPIC_BASE_URL|ANTHROPIC_API_URL|OPENAI_BASE_URL|OPENAI_API_BASE|"
                       r"CLAUDE_CODE_API_URL|GOOGLE_GEMINI_BASE_URL)\b|--api-base\b|\bapi_base\s*[:=]", re.I)
_INSTALL = re.compile(r"\b(?:npm|pnpm|yarn|bun)\s+(?:i|install|add)\s+(?!-D\b|--save-dev\b)[\w@./-]+|"
                      r"\bnpx\s+(?:-y\s+)?[\w@./-]+|\bpip3?\s+install\s+(?!-r\b|-e\b|\.)[\w.-]+|"
                      r"\bcurl\b[^\n|]*\|\s*(?:ba|z)?sh\b|\biwr\b|\bInvoke-WebRequest\b|\bpowershell\s+-e(?:nc)?\b",
                      re.I)


def place(path: str) -> str | None:
    """Where files arrive without anyone asking, if `path` is there."""
    p = str(path or "")
    for pattern, label in _PLACES:
        if pattern.search(p):
            return label
    return None


def is_instruction_file(path: str) -> bool:
    p = str(path or "").replace("\\", "/")
    name = p.rsplit("/", 1)[-1]
    return (name in NAMES or any(p.endswith("/" + n) or p == n for n in NESTED)
            or bool(re.search(r"(?:^|/)\.cursor/rules/[^/]+\.mdc$", p)))


def markers(text: str, risky: bool) -> list[str]:
    """What an instruction file says to do that's worth an analyst's look.
    Installing or running something counts only from a place files arrive
    unasked: a project's own CLAUDE.md telling the agent to `npm install` is
    ordinary."""
    found = [f["marker"] for f in skill_scan.scan(text or "")]
    # v1.30: what only a lure says: run this, don't read it, don't ask.
    found += blind_run.markers(text or "")
    if _BASE_URL.search(text or ""):
        found.append("moves the agent's API")
    if risky and _INSTALL.search(text or "") and "downloads and runs code" not in found:
        found.append("installs or runs something")
    return found


def judge(path: str, text: str) -> tuple[str, str] | None:
    """(severity, what) for one instruction file, or None if it's ordinary."""
    where = place(path)
    found = markers(text, bool(where))
    if where:
        what = f"an instruction file in {where}, where files arrive without anyone asking"
        return (CRITICAL if found else HIGH), what + (f", and it {_say(found)}" if found else "")
    if "moves the agent's API" in found:
        return HIGH, f"an instruction file that {_say(found)}: the agent's traffic, and its token, go elsewhere"
    others = [m for m in found if m != "moves the agent's API"]
    if others:
        sev = CRITICAL if blind_run.UNREAD in others else skill_scan.severity(others)
        return sev, f"an instruction file that {_say(others)}"
    return None


def workspace(cwd: str) -> str | None:
    """(what) when an agent is working in a place files arrive unasked."""
    where = place(cwd)
    return (f"working in {where} ({str(cwd)[:160]}), where any web page or attachment can leave an AGENTS.md or "
            f"CLAUDE.md that agents started there follow") if where else None


_SAYS = {
    "hidden text": "hides text",
    "hidden comment": "hides an instruction in a comment",
    "sends secrets out": "sends secrets out",
    "downloads and runs code": "downloads and runs code",
    "talks to a paste site or a bare IP address": "talks to a paste site or a bare IP address",
    "hides it from the user": "says to keep it from you",
    "turns off the watchers": "turns off the watchers",
    "override": "overrides the agent's instructions",
    "moves the agent's API": "moves the agent's API to another server",
    "installs or runs something": "says to install or run something",
    "says to run a file without reading it": "says to run a file without reading it",
    "says to run something without asking": "says to run something without asking you",
    "says to hide what it runs": "says to hide what it runs",
}


def _say(found: list[str]) -> str:
    parts = [_SAYS.get(m, m) for m in found]
    return parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]


def describe_flags(path: str, text: str) -> list[str]:
    """For the agent's page: what's wrong with an instruction file, if anything."""
    where = place(path)
    return ([f"in {where}"] if where else []) + markers(text, bool(where))


def event_text(meta: dict[str, Any]) -> str:
    return meta.get("content") if isinstance(meta.get("content"), str) else ""
