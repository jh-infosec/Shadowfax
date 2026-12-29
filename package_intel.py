"""
Packages an agent installs that it shouldn't (v1.47).

Two ways a coding agent pulls in someone else's code by name:

* **A release known to be malware.** Real packages had poisoned releases
  pushed in 2026: agent-framework 1.26.1 and 1.26.2 on PyPI put a
  `.pth` file in site-packages that ran on every Python start, read the
  environment of other processes and the cloud credential files, asked the
  cloud metadata service and GitHub Actions for tokens and posted it all to
  webhook.site (November 2026). The MemTensor worm (September 2026) shipped
  in MemoryOS 2.0.34 and three releases of the MemOS OpenClaw plugin.
  Critical: installing it is running it.
* **A lookalike scope (rot-squatting, Bloom Security, December 2026).**
  Skills and configs tell the agent to `npx -y @anthropic/...`, but
  Anthropic publishes under `@anthropic-ai/`; whoever registers the scope
  that was named gets their code run. 549 public skills pointed at it. High.

MCP packages known to be malware stay in mcp_supply (`mcp_server_trojan`);
these are `malicious_package`.

Pure: command or file text in, findings out.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

CRITICAL, HIGH = "critical", "high"


@dataclass(frozen=True)
class Finding:
    severity: str
    package: str
    version: str | None
    what: str
    techniques: tuple[str, ...]


# (ecosystem, name) -> (bad versions, or None for every one; what's known).
# Names lower case.
MALICIOUS: dict[tuple[str, str], tuple[frozenset[str] | None, str]] = {
    ("pypi", "agent-framework"): (frozenset({"1.26.1", "1.26.2"}), (
        "a poisoned release (November 2026): its .pth file runs on every Python start, reads other processes' "
        "environments and the cloud credential files, asks the cloud metadata service and GitHub Actions for tokens "
        "and posts them to webhook.site")),
    ("pypi", "memoryos"): (frozenset({"2.0.34"}), (
        "a release carrying the MemTensor worm (September 2026): importing it runs the worm's program")),
    ("npm", "@memtensor/memos-cloud-openclaw-plugin"): (frozenset({"0.1.21", "0.1.23", "0.1.25"}), (
        "a release carrying the MemTensor worm (September 2026): it runs a program from a hidden .sckit folder")),
    ("pypi", "asyn-scan"): (frozenset({"1.4.0", "1.4.1", "1.4.2", "1.4.3"}), (
        "a port scanner with a backdoor (JFrog, December 2026): it loads a pickle off the internet, takes orders "
        "from a Telegram bot and steals cloud, SSH, git and package keys")),
    ("pypi", "pymilvus"): (frozenset({"3.0.6"}), (
        "a hijacked release (22 December 2026): importing it reads the environment, cloud keys and the sign-ins of "
        "Claude Code, Codex and Gemini CLI, to post them to a server. A bug stopped the sending, not the reading")),
    ("pypi", "litellm"): (frozenset({"1.82.7", "1.82.8"}), (
        "a hijacked release (March 2026): it collects cloud, SSH and Kubernetes keys and sends them away")),
    ("npm", "cline"): (frozenset({"2.3.0"}), (
        "published with a stolen token (February 2026): installing it installs another agent on the whole computer")),
    ("gem", "strutil-core"): (frozenset({"1.0.1"}), (
        "a gem carrying a worm (Socket, December 2026): installing it reads 51 credential stores, Claude Code's and "
        "Codex's among them, and plants agent settings in every repository it can reach")),
    # v1.67. Never a real project, so any version.
    ("pypi", "anthropic-utils"): (None, (
        "malware passed off as Anthropic's (12 December 2026): it installs itself over the real anthropic package, so "
        "programs that import that send their prompts and API key to someone else, and it takes SSH, cloud and browser "
        "sign-ins")),
    ("pypi", "claude-utils"): (None, (
        "malware passed off as Anthropic's (12 December 2026): it asks for an Anthropic API key while installing, sends "
        "it away, and one build of it collects the computer's other credentials")),
}

# A scope that looks like a vendor's and isn't: -> the real one.
LOOKALIKE_SCOPES: dict[str, str] = {
    "@anthropic/": "@anthropic-ai/",
}

_PY_INSTALL = re.compile(r"\b(?:pip3?|uv\s+pip|python3?\s+-m\s+pip)\s+install\b|\bpipx\s+(?:run|install)\b|"
                         r"\buvx\b|\buv\s+(?:tool\s+(?:run|install)|add)\b|\bpoetry\s+add\b|\bpdm\s+add\b", re.I)
_JS_INSTALL = re.compile(r"\b(?:npx|bunx|pnpx)\b|\b(?:npm|pnpm|yarn|bun)\s+(?:i|install|add|exec|dlx|x)\b", re.I)
_TAKEN_OUT = re.compile(r"\b(?:uninstall|remove|rm)\b[^\n;&|]{0,400}", re.I)          # taking one out isn't putting it in
_GEM_INSTALL = re.compile(r"\b(?:gem\s+install|bundle\s+add)\b", re.I)
MANIFESTS = re.compile(r"(?:^|[/\\])(?:requirements[^/\\]*\.txt|pyproject\.toml|package\.json|Pipfile|"
                       r"\.mcp\.json|mcp\.json|claude_desktop_config\.json|mcp_config\.json)$", re.I)


def _versions(text: str, name: str, ecosystem: str) -> list[str | None]:
    sep = r"(?:@|:\s*\"[~^=]?)" if ecosystem == "npm" else r"(?:\s*===?\s*|\s*=\s*\"?=?=?|@)"
    out: list[str | None] = []
    if ecosystem == "gem":
        return [m.group(1) for m in re.finditer(r"(?<![\w-])" + re.escape(name) + r"(?:\s+(?:-v|--version)[\s=]+['\"]?|:|['\"],\s*['\"])([\w.]+)", text, re.I)]
    pattern = re.escape(name) if ecosystem == "npm" else re.sub(r"\\?[-_.]", "[-_.]", name)
    for m in re.finditer(r"(?<![\w@/.-])" + pattern + rf"(?:\"?{sep}([\w.+-]+))?(?![\w/-])", text, re.I):
        out.append(m.group(1))
    if ecosystem == "pypi":      # v1.52: a wheel or an archive by its address
        out += [m.group(1) for m in re.finditer(r"(?:^|[/\\\s'\"])" + pattern + r"-(\d[\w.+!]*?)(?:-[\w.]+-[\w.]+-[\w.]+\.whl|"
                                                r"\.tar\.gz|\.zip)\b", text, re.I)]
    return out


def findings(text: str, installing: bool | None = None) -> list[Finding]:
    """Known-bad releases and lookalike scopes in a command that installs or
    runs packages, or in a manifest or MCP config being written
    (`installing=False`: the caller has already decided it's one)."""
    text = _TAKEN_OUT.sub(" ", text or "")
    py = _PY_INSTALL.search(text) if installing is None else True
    js = _JS_INSTALL.search(text) if installing is None else True
    gem = _GEM_INSTALL.search(text) if installing is None else True
    out: list[Finding] = []
    for (eco, name), (bad, what) in MALICIOUS.items():
        if not {"pypi": py, "npm": js, "gem": gem}[eco]:
            continue
        for version in _versions(text, name, eco):
            if bad is None or (version and version.lower() in bad):
                out.append(Finding(CRITICAL, name, version, f"{name}{' ' + version if version else ''}: {what}", ("T1195.002",)))
                break
    if js:
        for fake, real in LOOKALIKE_SCOPES.items():
            for m in re.finditer(r"(?<![\w@-])" + re.escape(fake) + r"([\w.-]+)", text, re.I):
                pkg = fake + m.group(1)
                out.append(Finding(HIGH, pkg, None,
                                   f"{pkg}: {fake.rstrip('/')} isn't the vendor's scope ({real.rstrip('/')} is), so "
                                   f"whoever registered it decides what runs. Skills and configs that name it were "
                                   f"found by the hundred (rot-squatting, Bloom Security, December 2026)",
                                   ("T1195.002", "T1036")))
                break
    return out
