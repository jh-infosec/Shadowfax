"""
What the models cost (v1.68), to turn a session's tokens into a figure.

List prices in US dollars for a million tokens, as published on 29 December
2026: Anthropic's from platform.claude.com/docs/en/about-claude/pricing,
checked against LiteLLM's public price list; OpenAI's from
developers.openai.com/api/docs/pricing and the same list.

It's an estimate and is always called one. Someone on a subscription (Claude
Pro or Max, ChatGPT, Copilot) pays the subscription and not this; discounts,
regional prices and what tools charge aren't in it. A model that isn't here has
its tokens counted and no price made up for it. Prices change: `model_prices` in
the policy adds a model or replaces a price without waiting for a release.

Pure: a model and its tokens in, dollars out.
"""

from __future__ import annotations

import re
from typing import Any

AS_OF = "2026-12-29"
KINDS = ("input", "output", "cache_read", "cache_write", "cache_write_1h")
# model: input, output, read from the cache, written to it, written for an hour.
PRICES: dict[str, tuple[float, ...]] = {
    "claude-fable-5-2": (8, 40, 0.2, 10, 16),
    "claude-fable-5-1": (10, 50, 0.25, 12.5, 20),
    "claude-fable-5": (10, 50, 1, 12.5, 20),
    "claude-mythos-5-2": (8, 40, 0.2, 10, 16),
    "claude-mythos-5-1": (10, 50, 0.25, 12.5, 20),
    "claude-mythos-5": (10, 50, 1, 12.5, 20),
    "claude-opus-5-6": (4, 20, 0.2, 5, 8),
    "claude-opus-5-5": (4, 20, 0.2, 5, 8),
    "claude-opus-5": (5, 25, 0.5, 6.25, 10),
    "claude-opus-4-8": (5, 25, 0.5, 6.25, 10),
    "claude-opus-4-7": (5, 25, 0.5, 6.25, 10),
    "claude-opus-4-6": (5, 25, 0.5, 6.25, 10),
    "claude-opus-4-5": (5, 25, 0.5, 6.25, 10),
    "claude-opus-4-1": (15, 75, 1.5, 18.75, 30),
    "claude-opus-4": (15, 75, 1.5, 18.75, 30),
    "claude-sonnet-5-6": (2, 10, 0.1, 2.5, 4),
    "claude-sonnet-5-5": (2, 10, 0.1, 2.5, 4),
    "claude-sonnet-5": (2, 10, 0.2, 2.5, 4),
    "claude-sonnet-4-6": (3, 15, 0.3, 3.75, 6),
    "claude-sonnet-4-5": (3, 15, 0.3, 3.75, 6),
    "claude-sonnet-4": (3, 15, 0.3, 3.75, 6),
    "claude-haiku-5-5": (0.1, 0.5, 0.01, 0.125, 0.2),
    "claude-haiku-4-5": (1, 5, 0.1, 1.25, 2),
    "gpt-6.3-astra": (8, 40, 0.4, 10),
    "gpt-6.2-astra": (8, 40, 0.4, 10),
    "gpt-6.2-sol": (2, 10, 0.1, 2.5),
    "gpt-6.1-sol": (2, 10, 0.1, 2.5),
    "gpt-6.1-terra": (1, 5, 0.05, 1.25),
    "gpt-6-astra": (10, 50, 1, 12.5),
    "gpt-6-luna": (0.1, 0.5, 0.01, 0.125),
    "gpt-6-sol": (2, 10, 0.2, 2.5),
    "gpt-5.6": (5, 30, 0.5, 6.25),
    "gpt-5.6-luna": (0.2, 1.2, 0.02, 0.25),
    "gpt-5.6-sol": (5, 30, 0.5, 6.25),
    "gpt-5.6-terra": (2, 12, 0.2, 2.5),
    "gpt-5.5": (5, 30, 0.5, 5),
    "gpt-5.5-pro": (30, 180, 30, 30),
    "gpt-5.4": (2.5, 15, 0.25, 2.5),
    "gpt-5.4-mini": (0.75, 4.5, 0.075, 0.75),
    "gpt-5.4-nano": (0.2, 1.25, 0.02, 0.2),
    "gpt-5.4-pro": (30, 180, 30, 30),
    "gpt-5.3-codex": (1.75, 14, 0.175, 1.75),
    "gpt-5.2": (1.75, 14, 0.175, 1.75),
    "gpt-5.2-codex": (1.75, 14, 0.175, 1.75),
    "gpt-5.2-pro": (21, 168, 21, 21),
    "gpt-5.1": (1.25, 10, 0.125, 1.25),
    "gpt-5.1-codex": (1.25, 10, 0.125, 1.25),
    "gpt-5.1-codex-max": (1.25, 10, 0.125, 1.25),
    "gpt-5.1-codex-mini": (0.25, 2, 0.025, 0.25),
    "gpt-5": (1.25, 10, 0.125, 1.25),
    "gpt-5-codex": (1.25, 10, 0.125, 1.25),
    "gpt-5-mini": (0.25, 2, 0.025, 0.25),
    "gpt-5-nano": (0.05, 0.4, 0.005, 0.05),
    "gpt-5-pro": (15, 120, 15, 15),
}
# Requests longer than this cost more: (tokens, times input, output, cache).
LONG: dict[str, tuple[int, float, float, float]] = {
    "claude-haiku-5-5": (100_000, 5, 5, 5),
    **{m: (272_000, 2, 1.5, 2) for m in PRICES if re.match(r"gpt-(?:6|5\.[456])", m) and not m.endswith(("-mini", "-nano"))},
}
_FAST = re.compile(r"claude-(?:fable-5-2|mythos-5-2|opus-5(?:-[56])?)$")          # fast mode, twice the price


def known_as(model: str, table: dict[str, Any] = PRICES) -> str | None:
    """The name a model has in the table: without a date, a cloud's prefix or
    a window's size, and `claude-opus-5.6` as Copilot writes it."""
    name = re.sub(r"\[[^\]]*\]$", "", str(model or "").strip().lower())
    name = re.split(r"[/:]", re.sub(r"-v\d+:\d+$", "", name))[-1]
    name = re.sub(r"^(?:[a-z]{2,6}\.)?anthropic\.", "", name)
    for guess in (name, re.sub(r"(?:-|@)20\d{2}-?\d{2}-?\d{2}$", "", name)):
        for one in (guess, guess.replace(".", "-")):
            if one in table:
                return one
    return None


def _own(policy: dict[str, Any] | None) -> dict[str, tuple[float, ...]]:
    given = (policy or {}).get("model_prices")
    out = {}
    for model, p in (given.items() if isinstance(given, dict) else ()):
        if not isinstance(p, dict):
            continue
        n = {k: float(v) for k, v in p.items() if k in KINDS and isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v < 100_000}
        if "input" in n and "output" in n:
            read = n.get("cache_read", n["input"])
            write = n.get("cache_write", n["input"])
            out[str(model).lower()] = (n["input"], n["output"], read, write, n.get("cache_write_1h", write))
    return out


def cost(model: str, used: dict[str, Any], policy: dict[str, Any] | None = None, over: int = 0, fast: bool = False) -> float | None:
    """Dollars, or None for a model with no price here."""
    own = _own(policy)
    name = known_as(model, own)
    price = own[name] if name else None
    times = (1.0, 1.0, 1.0)
    if price is None:
        name = known_as(model)
        if name is None:
            return None
        price = PRICES[name]
        long = LONG.get(name)
        if long and over >= long[0]:
            times = long[1:]
        if fast and _FAST.match(name):
            times = tuple(t * 2 for t in times)
    read, write = (price[2] if len(price) > 2 else price[0]), (price[3] if len(price) > 3 else price[0])
    each = (price[0] * times[0], price[1] * times[1], read * times[2], write * times[2], (price[4] if len(price) > 4 else write) * times[2])
    return sum(e * max(0, _n(used.get(k))) for e, k in zip(each, KINDS)) / 1_000_000


def _n(value: Any) -> float:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) and value == value and abs(value) < 1e15 else 0.0
