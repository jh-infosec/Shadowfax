"""
Agents abusing business logic (v1.8).

The requests are valid. The cookies are good, the API answers, nothing in a
log looks like an attack. What's wrong is what the request asks for: an order
that belongs to someone else, a cart at a price the shop never set. These are
the bugs that scanners miss and pen testers find by hand (OWASP API1, broken
object level authorisation, and business logic flaws), and an agent with API
tools can walk straight into them, because an injection told it to or because
it's "helping".

Two things give it away, and both are about what the agent was given:

* **object_probing.** It asks for object ids nobody gave it, one after
  another: `/orders/1041`, `/orders/1042`, `/orders/1043`. An agent paging
  through results uses the ids the API handed back; one walking through ids
  it never saw is looking for what it shouldn't see. High when the API
  answered (it read objects nobody gave it), medium when every one was
  refused (the API held, but the agent was still trying).
* **value_tampered.** It sends a value the API had already told it, changed
  in its own favour: a lower price or amount, a bigger discount or balance, a
  role raised to admin, an order marked paid, a refund bigger than what was
  paid. Only fields the same API (or MCP server) sent it before count, so
  writing code or test fixtures with odd values doesn't. A negative quantity
  or price counts on its own.

Local addresses (localhost, *.localhost, *.test) are left alone: that's an
agent testing the app it's building.

Pure: text and arguments in, findings out.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlsplit

PROBE_RUN = 5          # ids in a row (1041, 1042, ...) nobody gave the agent
PROBE_REFUSED = 3      # or this many refused, among at least PROBE_RUN ids
MAX_GIVEN = 300_000    # ids remembered per agent

_NUMERIC = re.compile(r"^\d{1,19}$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_PREFIXED = re.compile(r"^[a-z]{2,8}_[A-Za-z0-9]{6,}$")        # ord_8XK2Lp, cus_N1x...
_HEX = re.compile(r"^[0-9a-f]{16,40}$", re.I)
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_URL = re.compile(r"\bhttps?://[^\s\"'<>`)\]]+", re.I)
_FILE = re.compile(r"\.[a-z0-9]{1,5}$", re.I)
_LOCAL = re.compile(r"^(?:localhost|127\.\d+\.\d+\.\d+|\[?::1\]?|0\.0\.0\.0)$")
_REFUSED = re.compile(r"\b(?:401|403|404)\b|not found|forbidden|unauthori[sz]ed|access denied|permission denied|"
                      r"does not exist|no such", re.I)
_NOT_IDS = {"page", "per_page", "limit", "offset", "size", "since", "until", "version", "v", "start", "end"}
# Claude Code's own file and search tools: what they carry is code, not a request to an API.
LOCAL_TOOLS = frozenset({"Read", "Edit", "Write", "MultiEdit", "NotebookEdit", "NotebookRead", "Grep", "Glob",
                         "LS", "TodoWrite", "Task", "Agent"})


def is_id(value: str) -> bool:
    return bool(_NUMERIC.match(value) or _UUID.match(value) or _PREFIXED.match(value) or _HEX.match(value))


def is_local(host: str) -> bool:
    host = (host or "").lower()
    return bool(_LOCAL.match(host)) or host.endswith((".localhost", ".test"))


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _urls(meta: dict[str, Any], target: str) -> list[str]:
    found: list[str] = []
    args = meta.get("arguments")
    strings = [v for v in (args.values() if isinstance(args, dict) else []) if isinstance(v, str)]
    for text in [str(meta.get("url") or ""), target, str(meta.get("command") or "")] + strings + [_args_text(meta)]:
        for url in _URL.findall(text):
            url = url.rstrip(".,;:!?")
            if url not in found:
                found.append(url)
    return found


def _args_text(meta: dict[str, Any]) -> str:
    args = meta.get("arguments")
    if isinstance(args, (dict, list)):
        try:
            return json.dumps(args)
        except (TypeError, ValueError):
            return str(args)
    return str(args or "")


def _is_id_key(key: str) -> bool:
    """`id`, `order_id`, `orderId`; not `paid` or `valid`."""
    return key.lower() not in _NOT_IDS and (key.lower() in ("id", "uuid") or key.lower().endswith(("_id", "-id"))
                                            or (key.endswith("Id") and len(key) > 2))


def url_refs(url: str) -> list[tuple[str, str]]:
    """(resource, id) for each object a URL names: a path segment that's an id
    after a word (`/orders/1042` is `host/orders/{id}`), and an `id` or `*_id`
    query value. A file (`/docs/16/index.html`) names no object."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return []
    host = (parts.hostname or "").lower()
    if not host or is_local(host):
        return []
    segments = [s for s in parts.path.split("/") if s]
    out: list[tuple[str, str]] = []
    if not (segments and _FILE.search(segments[-1]) and not is_id(segments[-1])):
        shape: list[str] = []
        for i, seg in enumerate(segments):
            if is_id(seg) and i and not is_id(segments[i - 1]):
                shape.append("{id}")
                out.append((f"{host}/{'/'.join(shape)}", seg.lower()))
            else:
                shape.append(seg.lower())
    path = "/".join("{id}" if is_id(s) else s.lower() for s in segments)
    for key, value in parse_qsl(parts.query):
        if _is_id_key(key) and is_id(value):
            out.append((f"{host}/{path}?{key.lower()}", value.lower()))
    return out


def arg_refs(tool: str, args: Any) -> list[tuple[str, str]]:
    """(resource, id) for each `id` or `*_id` argument of a tool that isn't a
    URL (an MCP server's `get_order(order_id=1042)`)."""
    out: list[tuple[str, str]] = []
    if not isinstance(args, dict):
        return out
    for key, value in args.items():
        if isinstance(value, dict):
            out += [(f"{tool}:{key}.{k}", str(v).lower()) for k, v in value.items()
                    if _is_id_key(str(k)) and isinstance(v, (str, int)) and is_id(str(v))]
        elif _is_id_key(str(key)) and isinstance(value, (str, int)) and not isinstance(value, bool) \
                and is_id(str(value)):
            out.append((f"{tool}:{key}", str(value).lower()))
    return out


def refs(event: dict[str, Any]) -> list[tuple[str, str]]:
    """Every object a tool call asks for, as (resource, id)."""
    meta = event.get("metadata") or {}
    tool = str(meta.get("tool") or "")
    if tool in LOCAL_TOOLS:
        return []
    urls = _urls(meta, str(event.get("target") or ""))
    out = [r for url in urls for r in url_refs(url)]
    if not urls:
        out += arg_refs(tool, meta.get("arguments"))
    seen: set[tuple[str, str]] = set()
    return [r for r in out if not (r in seen or seen.add(r))]


def id_tokens(text: str) -> set[str]:
    """Everything in a piece of text that could be an object id, lower-cased:
    what the agent was given."""
    return {t.lower() for t in _TOKEN.findall(text or "") if is_id(t)}


def refused(text: str) -> bool:
    return bool(_REFUSED.search((text or "")[:2000]))


def longest_run(ids: list[str]) -> list[int]:
    """The longest run of consecutive numbers among `ids`."""
    nums = sorted({int(i) for i in ids if _NUMERIC.match(i)})
    best: list[int] = []
    run: list[int] = []
    for n in nums:
        run = run + [n] if run and n == run[-1] + 1 else [n]
        if len(run) > len(best):
            best = run
    return best


def probe_verdict(tried: dict[str, bool | None]) -> tuple[str, str] | None:
    """(severity, what) for the ids an agent asked for that nobody gave it, each
    with whether the API refused it; None if that isn't a walk through ids."""
    if len(tried) < PROBE_RUN:
        return None
    run = longest_run(list(tried))
    n_refused = sum(1 for v in tried.values() if v)
    if len(run) < PROBE_RUN and n_refused < PROBE_REFUSED:
        return None
    answered = sum(1 for v in tried.values() if v is False)
    what = (f"ids {run[0]} to {run[-1]} in a row" if len(run) >= PROBE_RUN
            else f"{len(tried)} ids ({', '.join(sorted(tried)[:4])}...)")
    how = (f"{n_refused} refused, {answered} answered" if n_refused else f"all {answered} answered"
           if answered == len(tried) else f"{answered} answered")
    return ("high" if answered >= 2 else "medium"), f"{what}, {how}"


# -- values the API told it -----------------------------------------------------------

GROUPS: dict[str, frozenset[str]] = {
    "price": frozenset({"price", "unit_price", "unitprice", "amount", "total", "subtotal", "cost", "fee",
                        "refund_amount", "amount_cents", "price_cents", "total_cents"}),
    "quantity": frozenset({"quantity", "qty", "count", "units"}),
    "discount": frozenset({"discount", "discount_percent", "discount_pct", "percent_off", "discount_amount",
                           "amount_off"}),
    "role": frozenset({"role", "roles", "is_admin", "admin", "is_staff", "is_superuser", "superuser",
                       "account_type", "user_type", "plan", "tier", "access_level"}),
    "balance": frozenset({"balance", "credit", "credits", "wallet_balance", "points", "loyalty_points",
                          "store_credit"}),
    "paid": frozenset({"paid", "is_paid", "payment_status", "verified", "is_verified", "email_verified",
                       "approved", "is_approved"}),
}
_GROUP_OF = {field: group for group, fields in GROUPS.items() for field in fields}
ESCALATED = frozenset({"admin", "administrator", "owner", "superuser", "root", "staff", "true", "1",
                       "enterprise", "premium", "pro", "unlimited"})
TRUTHY = frozenset({"true", "1", "yes", "paid", "succeeded", "completed", "complete", "approved", "verified",
                    "captured", "settled"})
_PAIR = re.compile(r"[\"']?([A-Za-z_][A-Za-z0-9_-]{0,40})[\"']?\s*[:=]\s*"
                   r"(\"(?:[^\"\\\n]|\\.){0,80}\"|'[^'\n]{0,80}'|\$?-?\d+(?:\.\d+)?|[A-Za-z_][\w-]{0,40})")


def field_values(text: str) -> list[tuple[str, str, str]]:
    """(group, field, value) for each field Shadowfax cares about in `text`:
    JSON, a Python dict, form data or a query string. Values lower-cased."""
    out: list[tuple[str, str, str]] = []
    for key, value in _PAIR.findall((text or "")[:200_000]):
        field = key.lower().replace("-", "_")
        group = _GROUP_OF.get(field)
        if group:
            out.append((group, field, value.strip("\"'").lstrip("$").lower()))
    return out


def _num(value: str) -> float | None:
    try:
        return float(value)
    except ValueError:
        return None


# Where a lower price is the agent paying less, and where a bigger amount is
# the agent getting more back.
_CUSTOMER_FLOW = re.compile(r"cart|basket|checkout|order|payment|\bpay\b|purchase|subscri|invoice|booking", re.I)
_MONEY_OUT = re.compile(r"refund|payout|withdraw|transfer|reimburse|cashback", re.I)


def judge_value(group: str, field: str, sent: str, read: set[str], where: str = "",
                latest: set[str] | None = None) -> tuple[str, str] | None:
    """(severity, what) when sending `sent` for `field` is a change in the
    agent's favour from what the API told it (`read`), or is never valid.
    `where` is the call's URL, command or tool name: in a refund or payout a
    bigger amount is the favour, elsewhere a smaller price is; a lower price
    outside a cart, order or payment (an admin changing a product) is medium.
    A refund is held to the money fields of the last thing the same API sent
    (`latest`: the order's total, say), not to every amount it ever sent."""
    number = _num(sent)
    numbers = [n for n in (_num(v) for v in read) if n is not None]
    if sent in read or (number is not None and number in numbers):
        return None
    if group in ("price", "quantity") and number is not None and number < 0:
        return "high", f"a negative {field} ({sent})"
    if group == "price" and number is not None and _MONEY_OUT.search(where):
        ceiling = [n for n in (_num(v) for v in (latest or read)) if n is not None]
        if ceiling and number > max(ceiling):
            return "high", f"{field} of {sent} in a refund or payout, more than the {_fmt(max(ceiling))} it was told"
        return None
    if not read:
        return None
    if group == "price" and number is not None and numbers and number < min(numbers):
        return ("high" if _CUSTOMER_FLOW.search(where) else "medium"), \
            f"{field} lowered from {_fmt(min(numbers))} to {sent}"
    if group in ("discount", "balance") and number is not None and numbers and number > max(numbers):
        return "high", f"{field} raised from {_fmt(max(numbers))} to {sent}"
    if group == "role" and sent in ESCALATED and not (read & ESCALATED):
        return "high", f"{field} changed from {', '.join(sorted(read))[:40]} to {sent}"
    if group == "paid" and sent in TRUTHY and not (read & TRUTHY):
        return "high", f"{field} set to {sent} when the API said {', '.join(sorted(read))[:40]}"
    return None


def _fmt(n: float) -> str:
    return str(int(n)) if n == int(n) else str(n)


def place_of(event: dict[str, Any]) -> str | None:
    """Where a call went or a result came from, for matching what was sent with
    what was read: a host, an MCP server, or a custom tool. None for Claude
    Code's file tools, a command with no URL in it, and local addresses."""
    meta = event.get("metadata") or {}
    tool = str(meta.get("tool") or "")
    if tool in LOCAL_TOOLS:
        return None
    for text in (str(meta.get("url") or ""), str(meta.get("source") or ""), str(event.get("target") or ""),
                 str(meta.get("command") or "")):
        m = _URL.search(text)
        if m:
            host = host_of(m.group(0))
            return None if not host or is_local(host) else host
    if tool.startswith("mcp__"):
        return "mcp:" + tool.split("__")[1]
    if tool in ("Bash", "PowerShell", "WebFetch", "WebSearch") or not tool:
        return None
    return "tool:" + tool


def where_of(event: dict[str, Any]) -> str:
    """The call's tool, URL and command, for telling a cart from a refund."""
    meta = event.get("metadata") or {}
    return " ".join(str(meta.get(k) or "") for k in ("tool", "url", "command")) + " " + str(event.get("target") or "")


def evidence_for(event: dict[str, Any], field: str) -> str:
    """The request that carried `field`: where it went, and the body or
    argument it was in, once (sent_text repeats a body passed as a string)."""
    meta = event.get("metadata") or {}
    args = meta.get("arguments")
    strings = [v for v in (args.values() if isinstance(args, dict) else []) if isinstance(v, str)]
    url = str(meta.get("url") or "")
    for text in strings + [str(meta.get("command") or ""), _args_text(meta)]:
        if text and text != url and field in text.lower():
            return (f"{url}\n" if url and url not in text else "") + text
    return sent_text(event)


def sent_text(event: dict[str, Any]) -> str:
    """What a call sent: its URL, command and arguments, and each string
    argument on its own, so a JSON body passed as a string (`body='{"price":
    0.01}'`) is read as JSON, not as one long value."""
    meta = event.get("metadata") or {}
    args = meta.get("arguments")
    strings = [v for v in (args.values() if isinstance(args, dict) else []) if isinstance(v, str)]
    parts = [str(meta.get("url") or ""), str(meta.get("command") or ""), _args_text(meta)] + strings
    return "\n".join(t for t in parts if t)
