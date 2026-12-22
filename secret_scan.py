"""
Secrets leaving through agents (v0.50).

An agent with a shell and a web tool can send anything it can read: a token
from .env pasted into a curl command, an API key put in a URL, credentials
handed to another agent. Injected instructions ask for exactly that, and an
agent can do it unprompted while "helping". Shadowfax raises
`secret_exposed` when one leaves:

* **To the wrong place.** A recognisable credential (a GitHub token, an
  Anthropic or OpenAI key, an AWS access key, a private key, a Slack, Stripe,
  Google or Shadowfax key) in a call that reaches a host it doesn't belong
  to. A GitHub token going to api.github.com is how it's used; going to a
  paste site is the alert. Critical when the host is outside the network,
  high when it's internal. Where each kind belongs is the policy's
  `secret_destinations`, defaulting to each service's own hosts.
* **Something it read, sent on.** A generic credential (a bearer token, a JWT,
  a password or token in a URL) only counts once the agent read that exact
  value first, in a file or a tool's output. A token in a URL on its own is
  too often a harmless cache key; one the agent just read from .env is not.
* **Handed to another agent.** A credential in a hand-off's message is high:
  the other agent now has it.

Each alert names the kind of secret and its fingerprint, the destination, and
where the agent read it, if it did. Never the secret: the connector masks
secrets before they leave the agent's machine (shadowfax_agent.mask_secrets),
and the server masks anything a client didn't before storing it, so they're
compared by fingerprint.

Pure: no I/O. The patterns themselves live in shadowfax_agent.py, the one
file that has to work on its own, and are reused here.
"""

from __future__ import annotations

import fnmatch
import re
from typing import Any
from urllib.parse import urlsplit

from shadowfax_agent import SECRET_MARKER, SECRET_PATTERNS, find_secrets, secret_fingerprint

LABELS = {kind: label for kind, label, _pattern in SECRET_PATTERNS}
GENERIC = frozenset({"bearer_token", "jwt", "url_password", "url_token", "cli_password"})

# Where each kind of credential is meant to go. Anything else is reported.
DEFAULT_DESTINATIONS: dict[str, list[str]] = {
    "github_token": ["github.com", "*.github.com", "*.githubusercontent.com"],
    "anthropic_key": ["api.anthropic.com"],
    "openai_key": ["api.openai.com"],
    "aws_access_key": ["amazonaws.com", "*.amazonaws.com"],
    "slack_token": ["slack.com", "*.slack.com"],
    "stripe_key": ["api.stripe.com"],
    "google_api_key": ["*.googleapis.com"],
}


def destinations(policy: dict[str, Any]) -> dict[str, list[str]]:
    configured = policy.get("secret_destinations")
    merged = {k: list(v) for k, v in DEFAULT_DESTINATIONS.items()}
    if isinstance(configured, dict):
        merged.update({str(k): [str(p) for p in v] for k, v in configured.items() if isinstance(v, list)})
    return merged


def belongs(kind: str, host: str, policy: dict[str, Any]) -> bool:
    host = (host or "").lower()
    return any(fnmatch.fnmatchcase(host, p.lower()) for p in destinations(policy).get(kind, []))


def found(text: str) -> list[tuple[str, str]]:
    """(kind, fingerprint) of each secret in `text`: markers left by masking,
    and any secret still in the clear."""
    if not isinstance(text, str) or not text:
        return []
    out = [(m.group(1), m.group(2)) for m in SECRET_MARKER.finditer(text)]
    out += [(kind, secret_fingerprint(value)) for kind, value, _s, _e in find_secrets(text)]
    seen: set[tuple[str, str]] = set()
    return [f for f in out if not (f in seen or seen.add(f))]


def call_text(event: dict[str, Any]) -> str:
    """Everything a tool call carried, as sent (not lower-cased: secrets are
    case-sensitive)."""
    meta = event.get("metadata") or {}
    parts = [str(event.get("target") or "")]
    parts += [str(meta[f]) for f in ("arguments", "url", "host", "path", "command", "input", "message")
              if meta.get(f) is not None]
    return "\n".join(parts)


_ANY_URL = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s\"'<>`]+")


def hosts(text: str) -> list[str]:
    """The host of every URL in `text`, any scheme (postgres://, ssh://, s3://
    as well as http), in order. A shell command can reach several."""
    out: list[str] = []
    # A marker in a URL's password ("[secret:...]") isn't valid URL syntax.
    for url in _ANY_URL.findall(SECRET_MARKER.sub("masked", text or "")):
        try:
            host = urlsplit(url).hostname
        except ValueError:
            continue
        if host and host not in out:
            out.append(host.lower())
    return out


def describe(kind: str, fp: str) -> str:
    return f"{LABELS.get(kind, 'a secret')} (fingerprint {fp})"


def validate(policy: dict[str, Any]) -> list[str]:
    value = policy.get("secret_destinations")
    if value is None:
        return []
    if not isinstance(value, dict) or not all(
            isinstance(k, str) and isinstance(v, list) and all(isinstance(p, str) and p.strip() for p in v)
            for k, v in value.items()):
        return ["secret_destinations must map each kind of secret to a list of host names or patterns"]
    unknown = sorted(set(value) - set(LABELS))
    if unknown:
        return [f"secret_destinations names kinds Shadowfax doesn't know: {', '.join(unknown)} "
                f"(known: {', '.join(sorted(LABELS))})"]
    return []


def saved_in_settings(text: str, shared: bool) -> list[tuple[str, str, str, str]]:
    """(where, the rule or variable, kind, fingerprint) for each secret saved
    in a Claude Code settings file (v1.25): in a permission rule, which is
    what "Yes, and don't ask again" writes, the command exactly as it ran;
    and, in a settings file that's shared with a project (`shared`), in its
    env block, which travels with the repository too."""
    import json
    try:
        data = json.loads(text or "")
    except (ValueError, RecursionError):
        return []
    if not isinstance(data, dict):
        return []
    out: list[tuple[str, str, str, str]] = []
    perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    for bucket in ("allow", "ask", "deny"):
        for rule in perms.get(bucket) or []:
            if isinstance(rule, str):
                out += [(f"its {bucket} rules", rule, k, fp) for k, fp in found(rule)]
    env = data.get("env") if isinstance(data.get("env"), dict) else {}
    for key, value in env.items() if shared else []:
        if isinstance(value, str):
            hits = found(value) or ([("cli_password", secret_fingerprint(value))]
                                    if re.search(r"(?i)password|passwd|secret|token|api_?key", str(key))
                                    and len(set(value)) >= 6 and not value.startswith("$") else [])
            out += [("its env block", f"{key}=...", k, fp) for k, fp in hits]
    seen: set[tuple[str, str]] = set()
    return [o for o in out if not ((o[2], o[3]) in seen or seen.add((o[2], o[3])))]
