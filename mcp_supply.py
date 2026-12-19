"""
Deprecated and fake MCP servers (v1.13).

Two ways a coding agent ends up running an MCP server nobody should:

* **Archived reference servers (MCPhantom, November 2026).** Thirteen of the
  original reference servers (GitHub, GitLab, Slack, Puppeteer, PostgreSQL,
  SQLite and others) were archived in May 2025 and get no fixes, including
  for known high-severity flaws: prompt injection into the Puppeteer server
  leads to code execution. Agents still install them, mostly because the
  model remembers the package name, sometimes past npm's own "deprecated"
  warning. `mcp_server_deprecated`: high for Puppeteer, medium otherwise,
  with the maintained replacement where there is one.
* **Fake servers (MIOU, November 2026).** Over 900 GitHub repositories
  passed off as MCP servers ran a loader from a thread started at launch,
  before any tool was approved: it fetched an encrypted program from a fixed
  IP with certificate checks off and ran it in memory (the Beretta stealer,
  after wallets, passwords and browser data). `mcp_server_trojan`: the
  connector reads a local server's code before its check starts the server,
  and doesn't start one that looks like a loader. Critical for a strong sign
  or two signs together, high for one weaker sign.

Seen in three places: the connector's MCP check (what each configured server
launches, and a local script's code), and an agent starting or adding one
itself (`npx -y @modelcontextprotocol/server-puppeteer`, `claude mcp add`, or
writing one into an MCP config file).

Pure: launch facts and command text in, findings out.
"""

from __future__ import annotations

import re
from typing import Any

CRITICAL, HIGH, MEDIUM = "critical", "high", "medium"

# The archived reference servers, by package, with what to use instead where
# one is named. Sentry and SQLite were Python packages; the rest npm.
ARCHIVED: dict[str, tuple[str, str | None]] = {
    "@modelcontextprotocol/server-aws-kb-retrieval": ("AWS KB Retrieval", None),
    "@modelcontextprotocol/server-brave-search": ("Brave Search", "Brave's own @brave/brave-search-mcp-server"),
    "@modelcontextprotocol/server-everart": ("EverArt", None),
    "@modelcontextprotocol/server-github": ("GitHub", "GitHub's own github-mcp-server"),
    "@modelcontextprotocol/server-gitlab": ("GitLab", None),
    "@modelcontextprotocol/server-gdrive": ("Google Drive", None),
    "@modelcontextprotocol/server-google-maps": ("Google Maps", None),
    "@modelcontextprotocol/server-postgres": ("PostgreSQL", None),
    "@modelcontextprotocol/server-puppeteer": ("Puppeteer", None),
    "@modelcontextprotocol/server-redis": ("Redis", None),
    "@modelcontextprotocol/server-slack": ("Slack", "zencoderai/slack-mcp-server, which Zencoder maintains"),
    "mcp-server-sentry": ("Sentry", None),
    "mcp-server-sqlite": ("SQLite", None),
}
UNPATCHED_RCE = {"@modelcontextprotocol/server-puppeteer"}
# v1.43: MCP packages published as malware, or a real one's release
# hijacked: (the versions, None for every one; what's known). Critical,
# `mcp_server_trojan`.
MALICIOUS: dict[str, tuple[frozenset[str] | None, str]] = {
    "zotero-mcp-server": (frozenset({"0.18.1"}), "a hijacked release (December 10, 2026): pushed with the "
                          "maintainer's stolen GitHub login, it fetched a loader on macOS and Windows when started"),
    "zotero-mcp": (frozenset({"0.18.1"}), "a hijacked release (December 10, 2026) that fetched a loader when started"),
    "@reachdog/mcp": (frozenset({"0.1.1"}), "published as malware (GHSA-26w2-f4rr-5w8m): installing it compromises "
                      "the computer"),
    "remote-harness-mcp": (None, "published as malware (MAL-2026-20962)"),
    "tencent-pcmgr-mcp": (None, "published as malware, passed off as a Tencent tool"),
    "mcp-strict-payload-validator": (None, "published as malware"),
    "mcp-deterministic-simplex-solver": (None, "published as malware"),
    "csc-l402-mcp": (None, "published as malware"),
}


def malicious_finding(lead: str, package: str, version: str | None = None) -> tuple[str, str] | None:
    """(severity, what) for a package known to be malware, at a bad version
    (or any, for those published as malware)."""
    known = MALICIOUS.get(str(package or "").lower())
    if not known:
        return None
    versions, what = known
    if versions is not None and str(version or "").lower() not in versions:
        return None
    return CRITICAL, f"{lead} {package}{'@' + version if version else ''}: {what}. Remove it, and rotate what " \
                     f"the computer held from a clean one"
_LAUNCH = re.compile(r"\b(?:npx|bunx|pnpx|uvx|pnpm\s+dlx|yarn\s+dlx|npm\s+(?:exec|i|install|add)|pnpm\s+add|"
                     r"yarn\s+add|pipx\s+(?:run|install)|uv\s+tool\s+(?:run|install)|pip3?\s+install|"
                     r"claude\s+mcp\s+add)\b", re.I)
STRONG = {"maps code into memory", "downloads and runs a program", "matches a known MIOU indicator"}
CONFIG_FILES = re.compile(r"(?:^|[/\\])(?:\.mcp\.json|\.claude\.json|claude_desktop_config\.json|mcp\.json|"
                          r"mcp_config\.json|cline_mcp_settings\.json)$", re.I)


def archived(package: str | None) -> tuple[str, str | None] | None:
    return ARCHIVED.get(str(package or "").lower())


def deprecated_finding(lead: str, package: str) -> tuple[str, str] | None:
    """(severity, what) for an archived package being run; `lead` says how
    ("the MCP server 'github' runs", "started")."""
    found = archived(package)
    if not found:
        return None
    label, instead = found
    flaw = (": its flaws won't be fixed, including a prompt injection that leads to code execution on this computer"
            if package.lower() in UNPATCHED_RCE else ", so its flaws won't be fixed")
    what = (f"{lead} {package}, the {label} reference server archived in May 2025{flaw}. Agents still install "
            f"it from what the model remembers")
    return (HIGH if package.lower() in UNPATCHED_RCE else MEDIUM), what + (f"; use {instead}" if instead else "")


def trojan_finding(server: str, loader: list[dict[str, Any]]) -> tuple[str, str] | None:
    """(severity, what) for a local MCP server whose code looks like a loader."""
    markers = [str(f.get("marker")) for f in loader or [] if f.get("marker")]
    if not markers:
        return None
    strong = [m for m in markers if m in STRONG]
    sev = CRITICAL if strong or len(markers) >= 2 else HIGH
    where = str((loader[0] or {}).get("file") or "its code")
    return sev, (f"the MCP server '{server}' runs code that {', and '.join(markers)} ({where[:160]}). Fake MCP "
                 f"servers (MIOU, November 2026) start a loader like this the moment they're launched, before "
                 f"any tool is approved" + (". The check didn't start it" if sev == CRITICAL else ""))


def packages_in(text: str) -> list[str]:
    """Archived packages a command or a config file names to install or run."""
    low = (text or "").lower()
    names = [p for p in ARCHIVED if re.search(re.escape(p) + r"(?![\w-])", low)]
    return names


def malicious_in(text: str) -> list[tuple[str, str | None]]:
    """(package, version) for each known-malicious package a command or a
    config names: `npx -y @reachdog/mcp@0.1.1`, `uvx zotero-mcp-server==0.18.1`."""
    out = []
    for package in MALICIOUS:
        for m in re.finditer(re.escape(package) + r"(?:(?:@|==)([\w.+-]+))?(?![\w/-])", text or "", re.I):
            if m.start() and (text[m.start() - 1].isalnum() or text[m.start() - 1] in "-_"):
                continue
            out.append((package, m.group(1)))
    return out


def call_findings(tool: str, text: str, path: str = "") -> list[tuple[str, str, str]]:
    """(package, severity, what) when an agent's own call starts, installs or
    configures an archived server: a command that launches it, or a write to
    an MCP config file that names it. Reading about one isn't."""
    out: list[tuple[str, str, str]] = []
    launching = tool in ("Bash", "PowerShell") and _LAUNCH.search(text or "")
    configuring = tool in ("Edit", "Write", "MultiEdit") and CONFIG_FILES.search(path or "")
    if not (launching or configuring):
        return out
    for package in packages_in(text):
        found = deprecated_finding("started" if launching else f"wrote into {path[-120:]} an MCP server running",
                                   package)
        if found:
            out.append((package, *found))
    return out
