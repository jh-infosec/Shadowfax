#!/usr/bin/env python3
"""
Shadowfax command-line interface (v0.7).

Shadowfax watches AI agents, and AI agents are most at home in a terminal: they
reach for tools they can invoke and output they can parse. This CLI is that
surface. Everything the dashboard does, a harness or an agent can do from a
shell -- ingest a trace, query alerts, read an incident, ask for an explanation,
gate a run on whether anything fired.

Two rules shape it:

* **It goes through the HTTP API, never the database.** The CLI is just another
  client. Authentication, roles and every policy check apply exactly as they do
  to the dashboard -- a convenience tool must not become a way around the
  security model of a security tool.
* **It is scriptable.** Every command takes `--json` for machine consumption,
  writes errors to stderr, and returns a meaningful exit code. `shadowfax check`
  exits non-zero when alerts match, so a CI job or an agent harness can fail a
  run the moment its own behaviour trips a detector.

Configuration follows the same "a config file or a flag" convention: settings
live in ~/.shadowfax/config.json, and every one is overridable by environment
variable or flag.

Usage:

    python cli.py status
    python cli.py login -u admin
    cat trace.json | python cli.py ingest -
    python cli.py alerts --severity critical --json
    python cli.py incidents --json
    python cli.py explain incident <id>
    python cli.py second-opinion <alert id>            # the case that it's harmless
    python cli.py search "critical destructive actions by ai agents"
    python cli.py check --severity critical      # exit 1 if any match
    python cli.py permissions recon-agent-3 --tool nc   # exit 1 if outside
    python cli.py manifest build-agent-2 tools.json     # exit 1 if excess tools
    python cli.py passwd                                # change your own password
    python cli.py passwd --user alice --generate        # admin: reset someone's

Exit codes:
    0  success (and, for `check`, nothing matched)
    1  matches found (`check`), an action outside an agent's permissions
       (`permissions --tool/--target`), or the command failed
    2  usage error
    3  authentication / authorisation failure
    4  could not reach the API
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2
EXIT_AUTH = 3
EXIT_UNREACHABLE = 4

DEFAULT_URL = "http://127.0.0.1:8000"
CONFIG_PATH = Path(os.environ.get("SHADOWFAX_CONFIG",
                                  Path.home() / ".shadowfax" / "config.json"))


# --- configuration ---------------------------------------------------------

def load_config() -> dict[str, Any]:
    """Stored settings, or an empty dict. A missing or unreadable config is not
    an error -- flags and environment variables can supply everything."""
    try:
        with open(CONFIG_PATH, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_config(cfg: dict[str, Any]) -> None:
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    try:
        # The file holds a session token; keep it to the owner.
        os.chmod(CONFIG_PATH, 0o600)
    except OSError:
        pass


def resolve_settings(args: argparse.Namespace) -> dict[str, Any]:
    """Flag > environment > config file > default, for each setting."""
    cfg = load_config()
    url = (getattr(args, "url", None) or os.environ.get("SHADOWFAX_URL")
           or cfg.get("url") or DEFAULT_URL).rstrip("/")
    # Credentials saved in the config belong to the server they were issued by
    # (v0.21). Until then a token saved for one Shadowfax was sent to whatever
    # --url or SHADOWFAX_URL named -- including one that just redirected it
    # onwards. A saved credential now goes only to the URL it was saved with;
    # one given explicitly, by flag or environment, goes where it is told.
    same_server = (cfg.get("url") or "").rstrip("/") == url
    explicit_token = getattr(args, "token", None) or os.environ.get("SHADOWFAX_TOKEN")
    token = explicit_token or (cfg.get("token") if same_server else None)
    api_key = (getattr(args, "api_key", None) or os.environ.get("SHADOWFAX_API_KEY")
               or (cfg.get("api_key") if same_server else None))
    return {"url": url, "token": token, "api_key": api_key,
            # Only a token this CLI saved is one it may swap and save again.
            "token_saved": bool(token) and not explicit_token}


def maybe_refresh(client: "Client", settings: dict[str, Any], command: str) -> None:
    """Swap the saved session token for a new one when it is due (v0.33).

    Session tokens now live about half an hour and have to be swapped before
    then. The dashboard does it on a timer; the CLI does it here, before a
    command, when the time it was told at sign-in has passed. A token that has
    already run out can't be swapped -- that means signing in again, and the
    command itself will say so.
    """
    if command == "login" or not settings.get("token_saved"):
        return
    cfg = load_config()
    due = cfg.get("refresh_at")
    if not isinstance(due, (int, float)) or time.time() < due:
        return
    status, payload = client.transport.request("POST", "/auth/refresh", None, None,
                                               {"Authorization": f"Bearer {client.token}"})
    if status == 200 and isinstance(payload, dict) and payload.get("token"):
        cfg["token"] = payload["token"]
        cfg["refresh_at"] = time.time() + int(payload.get("refresh_after_seconds") or 600)
        save_config(cfg)
        client.token = payload["token"]


# --- transport -------------------------------------------------------------
#
# One seam for every request the CLI makes. The default speaks HTTP over the
# stdlib; the test suite injects a transport backed by the API's own test client
# so the CLI is exercised end to end without a live server.

class ApiError(Exception):
    def __init__(self, message: str, code: int = EXIT_FAIL):
        super().__init__(message)
        self.code = code


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects (v0.21). urllib follows them across hosts and carries
    the Authorization and X-API-Key headers along, so any server -- or anything
    in front of one -- could forward a credential somewhere else. Shadowfax's
    API never redirects, so a redirect is a reason to stop, not to follow."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code,
                                     f"refusing to follow a redirect to {newurl}",
                                     headers, fp)


_OPENER = urllib.request.build_opener(_NoRedirect)


class HttpTransport:
    """urllib-backed transport. No third-party HTTP dependency."""

    def __init__(self, base_url: str, timeout: int = 30):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def request(self, method: str, path: str, params: dict | None = None,
                body: Any = None, headers: dict | None = None) -> tuple[int, Any]:
        url = self.base_url + path
        if params:
            url += "?" + urllib.parse.urlencode(params, doseq=True)
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            url, data=data, method=method,
            headers={"content-type": "application/json", **(headers or {})},
        )
        try:
            with _OPENER.open(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", "replace")
            try:
                payload = json.loads(raw)
            except ValueError:
                payload = {"detail": raw}
            return exc.code, payload
        except (urllib.error.URLError, OSError) as exc:
            raise ApiError(f"cannot reach Shadowfax at {self.base_url}: {exc}",
                           EXIT_UNREACHABLE) from exc


class Client:
    """Thin request helper that applies credentials and turns HTTP failures into
    ApiError with a meaningful exit code."""

    def __init__(self, transport, token: str | None = None, api_key: str | None = None):
        self.transport = transport
        self.token = token
        self.api_key = api_key

    def _headers(self) -> dict[str, str]:
        h: dict[str, str] = {}
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        if self.api_key:
            h["X-API-Key"] = self.api_key
        return h

    def call(self, method: str, path: str, params: dict | None = None,
             body: Any = None) -> Any:
        status, payload = self.transport.request(method, path, params, body, self._headers())
        if status in (401, 403):
            detail = _detail(payload)
            raise ApiError(
                f"{detail} (run `shadowfax login`, or set SHADOWFAX_TOKEN / "
                f"SHADOWFAX_API_KEY)", EXIT_AUTH)
        if status >= 400:
            raise ApiError(f"{method} {path} failed ({status}): {_detail(payload)}")
        return payload


def _detail(payload: Any) -> str:
    if isinstance(payload, dict):
        d = payload.get("detail", payload)
        # A refused policy (v0.16) lists its problems; one per line reads far
        # better than a line of JSON when there are several.
        if isinstance(d, dict) and isinstance(d.get("problems"), list):
            return d.get("message", "refused") + ":\n" + "\n".join(
                f"  - {p}" for p in d["problems"])
        return d if isinstance(d, str) else json.dumps(d)
    return str(payload)


# --- output ----------------------------------------------------------------

def emit(out, value: Any, as_json: bool, human) -> None:
    """Print machine-readable JSON, or the human rendering. Agents pass --json;
    people get the table."""
    if as_json:
        print(json.dumps(value, indent=2), file=out)
    else:
        human(out, value)


def _col(s: Any, width: int) -> str:
    text = "" if s is None else str(s)
    if len(text) > width:
        return text[: width - 1] + "…"
    return text.ljust(width)


def _short_time(ts: str | None) -> str:
    return (ts or "").replace("T", " ")[:16]


def human_alerts(out, alerts: list[dict]) -> None:
    if not alerts:
        print("no alerts match.", file=out)
        return
    print(f"{_col('SEVERITY', 9)} {_col('CATEGORY', 22)} {_col('ACTOR', 16)} "
          f"{_col('TIME', 17)} DETAIL", file=out)
    for a in alerts:
        print(f"{_col(a.get('severity'), 9)} {_col(a.get('category'), 22)} "
              f"{_col(a.get('actor_id'), 16)} {_col(_short_time(a.get('timestamp')), 17)} "
              f"{a.get('message', '')}", file=out)
    print(f"\n{len(alerts)} alert{'s' if len(alerts) != 1 else ''}.", file=out)


def human_incidents(out, incidents: list[dict]) -> None:
    if not incidents:
        print("no incidents.", file=out)
        return
    print(f"{_col('ID', 18)} {_col('SEVERITY', 9)} {_col('ACTOR', 16)} "
          f"{_col('ALERTS', 7)} {_col('START', 17)} CHAIN", file=out)
    for i in incidents:
        chain = i.get("chain") or {}
        chain_text = ""
        if chain:
            chain_text = " → ".join(s["tactic"] for s in chain.get("stages", []))
            if chain.get("escalated"):
                chain_text = "[escalated] " + chain_text
        print(f"{_col(i.get('id'), 18)} {_col(i.get('severity'), 9)} "
              f"{_col(i.get('actor_id'), 16)} {_col(i.get('alert_count'), 7)} "
              f"{_col(_short_time(i.get('start')), 17)} {chain_text}", file=out)
    print(f"\n{len(incidents)} incident{'s' if len(incidents) != 1 else ''}.", file=out)


def human_actors(out, actors: list[dict]) -> None:
    if not actors:
        print("no actors.", file=out)
        return
    print(f"{_col('ACTOR', 20)} {_col('TYPE', 16)} {_col('EVENTS', 7)} {_col('RISK', 6)}",
          file=out)
    for a in actors:
        print(f"{_col(a.get('actor_id'), 20)} {_col(a.get('actor_type'), 16)} "
              f"{_col(a.get('event_count'), 7)} {_col(a.get('risk_score'), 6)}", file=out)


def human_stats(out, stats: dict) -> None:
    counts = stats.get("alert_counts", {})
    print(f"events {stats.get('event_count', 0)} · actors {stats.get('actor_count', 0)}",
          file=out)
    print("alerts: " + "  ".join(f"{k} {v}" for k, v in counts.items()), file=out)


# --- commands --------------------------------------------------------------

def _alert_filter_params(args: argparse.Namespace) -> dict:
    params: dict[str, Any] = {}
    if getattr(args, "severity", None):
        params["severity"] = args.severity
    if getattr(args, "actor_type", None):
        params["actor_type"] = args.actor_type
    if getattr(args, "category", None):
        params["category"] = args.category
    if getattr(args, "actor", None):
        params["actor_id"] = args.actor
    if getattr(args, "search", None):
        params["search"] = args.search
    if getattr(args, "since", None):
        params["since"] = args.since
    if getattr(args, "until", None):
        params["until"] = args.until
    if getattr(args, "limit", None):
        params["limit"] = args.limit
    return params


def cmd_status(client: Client, args, out) -> int:
    info = client.call("GET", "/stats")
    assistant = {}
    try:
        assistant = client.call("GET", "/assistant/status") or {}
    except ApiError:
        pass  # a viewer-level key may not reach it; the core status still stands
    payload = {"reachable": True, "stats": info, "assistant": assistant}
    def human(o, v):
        human_stats(o, v["stats"])
        a = v.get("assistant") or {}
        if a:
            print(f"assistant: {'model ' + str(a.get('model')) if a.get('configured') else 'deterministic (no model configured)'}",
                  file=o)
    emit(out, payload, args.json, human)
    return EXIT_OK


def cmd_login(client: Client, args, out) -> int:
    import getpass
    username = args.username or input("username: ")
    if args.password:
        print("warning: a password given with -p is visible in your shell history and "
              "the process list; prefer the prompt or SHADOWFAX_PASSWORD", file=sys.stderr)
    password = args.password or os.environ.get("SHADOWFAX_PASSWORD") or getpass.getpass("password: ")
    body = {"username": username, "password": password}
    # Two-factor (v0.25): the server answers a right password on a protected
    # account by asking for the code; ask for it here and sign in again.
    status, first = client.transport.request("POST", "/auth/login", None, body, {})
    detail = first.get("detail") if isinstance(first, dict) else None
    if status == 401 and isinstance(detail, dict) and detail.get("mfa_required"):
        code = _ask("authenticator code (or a recovery code): ").strip()
        body["recovery_code" if "-" in code else "totp_code"] = code
        payload = client.call("POST", "/auth/login", body=body)
    elif status == 200:
        payload = first
    else:
        # Not repeated: a second try would be a second recorded failure.
        raise ApiError(_detail(first), EXIT_AUTH if status in (401, 403, 429) else EXIT_FAIL)
    cfg = load_config()
    cfg["url"] = args.resolved_url
    cfg["token"] = payload["token"]
    cfg["refresh_at"] = time.time() + int(payload.get("refresh_after_seconds") or 600)
    save_config(cfg)
    emit(out, {"user": payload.get("user"), "expires_at": payload.get("expires_at"),
               "config": str(CONFIG_PATH)}, args.json,
         lambda o, v: print(f"signed in as {v['user']['username']} "
                            f"({v['user']['role']}); token saved to {v['config']}", file=o))
    return EXIT_OK


def cmd_ingest(client: Client, args, out) -> int:
    """Read JSON from a file or stdin: either Shadowfax events or a findings
    envelope. This is the integration point for a harness or agent emitting its
    own trace, and for any tool that speaks `findings-envelope.md`.

    The two are told apart by `envelope_version`, not by a flag, so the spec's
    own example works as written:

        maltriage sample.exe --envelope | shadowfax ingest -

    Asking the user to tell us which kind of JSON they just piped in would be
    asking them for something the document already says.
    """
    raw = sys.stdin.read() if args.source == "-" else Path(args.source).read_text(encoding="utf-8")
    try:
        payload = json.loads(raw)
    except ValueError as exc:
        raise ApiError(f"input is not valid JSON: {exc}", EXIT_USAGE)

    if isinstance(payload, dict) and "envelope_version" in payload:
        result = client.call("POST", "/findings", body=payload)
        emit(out, result, args.json, human_findings)
        return EXIT_OK

    events = [payload] if isinstance(payload, dict) else payload
    if not isinstance(events, list) or not events:
        raise ApiError("expected a non-empty JSON array of events, or a findings "
                       "envelope (an object with envelope_version)", EXIT_USAGE)
    result = client.call("POST", "/events", body=events)
    emit(out, result, args.json,
         lambda o, v: print(f"ingested {v.get('ingested', 0)} event(s); "
                            f"{len(v.get('alerts', []))} alert(s) for "
                            f"{', '.join(v.get('affected_actors', []))}", file=o))
    return EXIT_OK


def human_findings(out, result) -> None:
    env = result.get("envelope", {})
    line = (f"{env.get('tool', '?')} {env.get('version', '')} -> "
            f"{result.get('actor_id', '?')}: "
            f"{result.get('accepted', 0)} finding(s) ingested")
    if result.get("skipped"):
        # Worth saying out loud: a re-run that reports nothing new is the id
        # rule working, not the pipe silently failing.
        line += f", {result['skipped']} already known"
    print(line, file=out)
    by_severity = env.get("by_severity") or {}
    if by_severity:
        print("  " + "  ".join(f"{sev}: {n}" for sev, n in by_severity.items()), file=out)
    for alert in result.get("alerts", []):
        if alert.get("source_tool"):
            mark = "" if alert.get("validated") else "  [unvalidated]"
            print(f"  {alert['severity']:<8} {alert['category']}{mark}", file=out)


def cmd_alerts(client: Client, args, out) -> int:
    alerts = client.call("GET", "/alerts", params=_alert_filter_params(args))
    emit(out, alerts, args.json, human_alerts)
    return EXIT_OK


def cmd_check(client: Client, args, out) -> int:
    """Exit non-zero when alerts match. Lets a harness gate its own run:
    `shadowfax check --severity critical || fail_the_build`."""
    alerts = client.call("GET", "/alerts", params=_alert_filter_params(args))
    emit(out, {"matched": len(alerts), "alerts": alerts if args.json else []}, args.json,
         lambda o, v: print(
             f"{v['matched']} alert(s) matched." if v["matched"] else "no alerts matched.",
             file=o))
    return EXIT_FAIL if alerts else EXIT_OK


def cmd_incidents(client: Client, args, out) -> int:
    if args.incident_id:
        detail = client.call("GET", f"/incidents/{args.incident_id}")
        if args.report:
            print(detail.get("report", ""), file=out)
            return EXIT_OK
        emit(out, detail, args.json,
             lambda o, v: (human_incidents(o, [v]), print("\n" + v.get("summary", ""), file=o)))
        return EXIT_OK
    incidents = client.call("GET", "/incidents")
    emit(out, incidents, args.json, human_incidents)
    return EXIT_OK


def cmd_explain(client: Client, args, out) -> int:
    path = (f"/alerts/{args.target_id}/explain" if args.kind == "alert"
            else f"/incidents/{args.target_id}/explain")
    result = client.call("GET", path)
    emit(out, result, args.json,
         lambda o, v: print(f"[{v.get('source')}]\n{v.get('narrative', '')}", file=o))
    return EXIT_OK


def cmd_second_opinion(client: Client, args, out) -> int:
    """The case that one alert is harmless (v1.10). Read-only."""
    result = client.call("GET", f"/alerts/{args.alert_id}/second-opinion")
    emit(out, result, args.json,
         lambda o, v: print(f"[{v.get('source')}] case for harmless: {v.get('strength')}\n"
                            f"{v.get('narrative', '')}", file=o))
    return EXIT_OK


def cmd_notes(client: Client, args, out) -> int:
    """An alert's or incident's case notes (v0.35); with --add, write one.
    Notes are append-only, so there is no edit or delete here either."""
    path = f"/{'alerts' if args.kind == 'alert' else 'incidents'}/{args.target_id}/notes"
    if args.add is not None:
        note = client.call("POST", path, body={"body": args.add})
        emit(out, note, args.json,
             lambda o, v: print(f"note added by {v.get('author')} at {_short_time(v.get('at'))}", file=o))
        return EXIT_OK
    entries = client.call("GET", path)
    def human(o, v):
        if not v:
            print("no notes yet", file=o)
            return
        for n in v:
            on = f" on {n['on']}" if n.get("on") else ""
            head = f"{_short_time(n.get('at'))}  {n.get('author')}{on}"
            if n.get("kind") == "note":
                print(head, file=o)
                for line in (n.get("body") or "").splitlines():
                    print(f"    {line}", file=o)
            else:
                print(f"{head}: {', '.join(n.get('changes') or [])}", file=o)
    emit(out, entries, args.json, human)
    return EXIT_OK


def cmd_search(client: Client, args, out) -> int:
    result = client.call("POST", "/search", body={"query": args.query})
    def human(o, v):
        print(f"read “{v.get('query')}” as {v.get('interpretation')} "
              f"[{v.get('source')}]\n", file=o)
        human_alerts(o, v.get("alerts", []))
    emit(out, result, args.json, human)
    return EXIT_OK


def cmd_digest(client: Client, args, out) -> int:
    """The triage queue: what most needs an analyst right now. Ranked
    deterministically server-side; this just renders it."""
    params: dict[str, Any] = {"limit": args.limit} if args.limit else {}
    params["narrative"] = "false" if args.no_narrative else "true"
    result = client.call("GET", "/digest", params=params)
    def human(o, v):
        if v.get("narrative") and not args.plain:
            print(v["narrative"] + "\n", file=o)
        else:
            print(v.get("text", ""), file=o)
    emit(out, result, args.json, human)
    return EXIT_OK


def cmd_verify(client: Client, args, out) -> int:
    """Verify the event ledger's hash chain. Exits non-zero when the chain is
    broken, so a cron job or CI step can alarm on a tampered log."""
    report = client.call("GET", "/ledger/verify")
    emit(out, report, args.json, lambda o, v: print(v.get("summary", ""), file=o))
    return EXIT_OK if report.get("ok") else EXIT_FAIL


def cmd_export(client: Client, args, out) -> int:
    """Write Shadowfax's findings as envelopes, for another tool to read.

    The mirror of `ingest`. Prints JSON to stdout and nothing else, so it pipes:

        shadowfax export --actor apt-agent-9 | some-other-tool --envelope -

    Always JSON -- there is no human rendering, because the output is a wire
    format and a prettified version of it would be a different thing wearing
    the same name.
    """
    params = {"actor_id": args.actor} if args.actor else None
    doc = client.call("GET", "/findings", params=params)
    json.dump(doc, out, indent=2)
    print(file=out)
    return EXIT_OK


def cmd_lockouts(client: Client, args, out) -> int:
    """Show sign-in scopes currently locked or backing off, or release one.

    Exits non-zero while anything is locked, so a script can notice that the
    front door is under attack without anyone reading the output -- the same
    trick `check` uses.
    """
    if args.unlock:
        path = "/auth/lockouts/" + urllib.parse.quote(args.unlock, safe="")
        result = client.call("DELETE", path)
        emit(out, result, args.json, lambda o, v: print(
            f"cleared {v['cleared_failures']} recorded failures for {v['username']}",
            file=o))
        return EXIT_OK

    report = client.call("GET", "/auth/lockouts")
    emit(out, report, args.json, human_lockouts)
    return EXIT_FAIL if any(s["locked"] for s in report["scopes"]) else EXIT_OK


def cmd_subjects(client: Client, args, out) -> int:
    """What other tools have reported findings about (v0.26), or one subject's
    findings report, grouped by the tool that reported them."""
    if args.subject:
        path = "/subjects/" + urllib.parse.quote(args.subject, safe=":/")
        emit(out, client.call("GET", path), args.json, human_subject)
    else:
        emit(out, client.call("GET", "/subjects"), args.json, human_subjects)
    return EXIT_OK


def human_subjects(out, rows) -> None:
    if not rows:
        print("no findings have been ingested", file=out)
        return
    for r in rows:
        print(f"{_col(r['worst'], 9)}{_col(r['finding_count'], 4)}{_col(', '.join(r['tools']), 28)}"
              f"{r['actor_id']}", file=out)


def human_subject(out, r) -> None:
    s = r["subject"]
    print(f"{s['kind']} {s.get('label') or s['id']}  ({r['actor_id']})", file=out)
    levels = ", ".join(f"{n} {lvl}" for lvl, n in r["totals"].items() if n)
    print(f"{r['finding_count']} finding(s): {levels}; {r['open']} open"
          + (f"; {r['unvalidated']} unvalidated" if r["unvalidated"] else ""), file=out)
    for c in r["corroborated"]:
        print(f"  agreed: {c['key']} ({c['worst']}) -- {', '.join(c['tools'])}", file=out)
    for em in r["emitters"]:
        print(f"\nvia {em['tool']} {', '.join(em['versions'])}  last {_short_time(em['last_reported'])}",
              file=out)
        for f in em["findings"]:
            flags = "".join([" [unvalidated]" if f["validated"] is False else "",
                             " [acknowledged]" if f["acknowledged"] else "",
                             " [not raised]" if not f["raised"] else ""])
            print(f"  {_col((f['severity'] or '').upper(), 9)}{f['title']}{flags}", file=out)


def cmd_forwarding(client: Client, args, out) -> int:
    """Where alerts are forwarded and how delivery is going (v0.31, admin), or
    --test to send a test alert now. Non-zero if anything has failed."""
    if args.test:
        r = client.call("POST", "/forwarding/test")
        emit(out, r, args.json, lambda o, v: [print(
            f"{'ok  ' if x['ok'] else 'FAIL'} {x['where']}" + ("" if x["ok"] else f" -- {x['error']}"),
            file=o) for x in v["results"]])
        return EXIT_OK if all(x["ok"] for x in r["results"]) else EXIT_FAIL
    r = client.call("GET", "/forwarding")

    def human(o, v):
        if not v["enabled"]:
            print("forwarding is off (set SHADOWFAX_FORWARD_WEBHOOK_URL and/or "
                  "SHADOWFAX_FORWARD_SYSLOG)", file=o)
            return
        print(f"forwarding {v['min_severity']} and above", file=o)
        for d in v["destinations"]:
            counts = ", ".join(f"{d.get(k, 0)} {k}" for k in ("sent", "pending", "failed"))
            print(f"  {d['where']} ({d['format']}): {counts}", file=o)
            if d.get("last_error"):
                print(f"    last error: {d['last_error']['last_error']} at "
                      f"{_short_time(d['last_error']['updated_at'])}", file=o)
    emit(out, r, args.json, human)
    return EXIT_FAIL if any(d.get("failed") for d in r["destinations"]) else EXIT_OK


def human_lockouts(out, report) -> None:
    s = report["settings"]
    print(f"sign-in throttle: lock after {s['max_failures']} failures in "
          f"{s['window_minutes']} min, for {s['lockout_minutes']} min "
          f"(backoff from {s['backoff_after']})", file=out)
    scopes = report["scopes"]
    if not scopes:
        print("no failed sign-ins in the window.", file=out)
        return
    print(file=out)
    print(f"{_col('USERNAME', 24)} {_col('SOURCE', 22)} {_col('FAILS', 6)} "
          f"{_col('STATE', 9)} LAST FAILURE", file=out)
    for scope in scopes:
        state = ("LOCKED" if scope["locked"]
                 else "backoff" if scope["retry_after_seconds"] else "-")
        print(f"{_col(scope['username'], 24)} {_col(scope['source'], 22)} "
              f"{_col(scope['failures'], 6)} {_col(state, 9)} "
              f"{scope['last_failure'] or ''}", file=out)


def cmd_permissions(client: Client, args, out) -> int:
    """Show an actor's declared permission profile, or ask whether an action
    would fall outside it (v0.16).

    With --tool and/or --target it is a question with an exit code: 0 if the
    action is within the profile, 1 if Shadowfax would report it. That makes it
    usable as a pre-flight check from an agent harness:

        shadowfax permissions build-agent-2 --tool bash || refuse_the_call
    """
    if args.draft:
        path = "/agents/" + urllib.parse.quote(args.actor, safe="") + "/profile-draft"
        d = client.call("GET", path)
        emit(out, d, args.json, human_profile_draft)
        return EXIT_OK
    params = {"actor_type": args.actor_type}
    if args.tool is not None:
        params["tool"] = args.tool
    if args.target is not None:
        params["target"] = args.target
    path = "/actors/" + urllib.parse.quote(args.actor, safe="") + "/permissions"
    report = client.call("GET", path, params=params)
    emit(out, report, args.json, human_permissions)
    verdict = report.get("check")
    return EXIT_FAIL if verdict and not verdict["within_permissions"] else EXIT_OK


def human_profile_draft(out, d) -> None:
    """The draft as the JSON to paste under policy.agent_permissions.profiles,
    then what it is based on and what it would have flagged (v0.29)."""
    # The narrower key unless a profile already governs the agent under one of them.
    key = d["existing_profile"] if d["existing_profile"] in d["keys"] else d["keys"][0]
    print(f"# draft profile for {d['actor_id']} -- review, then add under "
          f"agent_permissions.profiles", file=out)
    print(json.dumps({key: d["profile"]}, indent=2), file=out)
    ev = d["evidence"]
    used = ", ".join(f"{u['tool']} x{u['calls']}" for u in ev["used"]) or "none"
    print(f"\nbased on {ev['tool_calls']} tool call(s): {used}", file=out)
    print(f"would have flagged {len(d['would_flag'])} past event(s)", file=out)
    for note in d["notes"]:
        print(f"  - {note}", file=out)


def human_permissions(out, report) -> None:
    if not report["enabled"]:
        print("permission profiles are switched off in the policy.", file=out)
    elif not report["profile"]:
        print(f"{report['actor_id']}: no permission profile declared.", file=out)
    else:
        how = "exact" if report["matched_by"] == "exact" else "by pattern"
        print(f"{report['actor_id']}: profile '{report['profile']}' (matched {how})",
              file=out)
        if report.get("description"):
            print(f"  {report['description']}", file=out)
        for key, values in (report.get("grants") or {}).items():
            shown = ("not restricted" if values is None
                     else "none granted" if not values else ", ".join(values))
            print(f"  {_col(key.replace('_', ' '), 16)} {shown}", file=out)
    verdict = report.get("check")
    if verdict:
        asked = " ".join(f"{k} '{verdict[k]}'" for k in ("tool", "target")
                         if verdict.get(k) is not None)
        print(file=out)
        if verdict["within_permissions"]:
            print(f"within permissions: {asked}", file=out)
        else:
            print(f"OUTSIDE PERMISSIONS ({verdict['severity']}, "
                  f"{verdict['category']}): {asked}", file=out)
            for reason in verdict["reasons"]:
                print(f"  - {reason}", file=out)


def cmd_manifest(client: Client, args, out) -> int:
    """Post an agent's capability manifest -- the tools it is configured with
    (v0.18). Exits 1 if any of them fall outside its permission profile, so a
    harness can refuse to start an over-provisioned agent:

        shadowfax manifest build-agent-2 tools.json || exit 1
    """
    raw = sys.stdin.read() if args.source == "-" else Path(args.source).read_text(encoding="utf-8")
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        raise ApiError(f"manifest is not valid JSON: {exc}", EXIT_USAGE)
    if isinstance(doc, list):
        # A bare tools array -- what most frameworks hand you -- is a manifest
        # with only "tools".
        doc = {"tools": doc}
    path = "/agents/" + urllib.parse.quote(args.agent, safe="") + "/manifest"
    result = client.call("POST", path, body=doc)
    emit(out, result, args.json, human_manifest)
    return EXIT_FAIL if result["excess"] else EXIT_OK


def human_manifest(out, r) -> None:
    state = "recorded" if r["changed"] else "unchanged since the last manifest"
    profile = f"profile '{r['profile']}'" if r["profile"] else "no permission profile"
    print(f"{r['agent_id']}: {r['tools']} tool(s), {state}; {profile}", file=out)
    for t in r["excess"]:
        why = "denied by its profile" if t["status"] == "denied" else "not granted"
        print(f"  EXCESS ({t['severity']}) {t['tool']} -- {why}", file=out)
    if not r["excess"] and r["profile"]:
        print("  every configured tool is within the profile", file=out)


def _ask(prompt: str) -> str:
    """Read a secret without echoing it. A function of its own so the tests can
    answer it; passwords are never taken as flags, where they would land in
    shell history and the process list."""
    import getpass
    return getpass.getpass(prompt)


def cmd_passwd(client: Client, args, out) -> int:
    """Change your own password, or (admin) reset someone else's (v0.19)."""
    if args.user:
        body = {"generate": True} if args.generate else {"new_password": _confirmed_new()}
        result = client.call("POST", "/users/" + urllib.parse.quote(args.user, safe="")
                             + "/password", body=body)
        def human(o, v):
            print(f"reset {v['username']}; {v['sessions_ended']} session(s) ended; "
                  f"they must choose a new password at next sign-in", file=o)
            if "password" in v:
                print(f"password: {v['password']}", file=o)
                print("(shown once -- pass it on over a channel you trust)", file=o)
        emit(out, result, args.json, human)
        return EXIT_OK
    if args.generate:
        raise ApiError("--generate is for resetting someone else's password (--user)", EXIT_USAGE)
    current = _ask("current password: ")
    result = client.call("POST", "/auth/password",
                         body={"current_password": current, "new_password": _confirmed_new()})
    emit(out, result, args.json, lambda o, v: print(
        f"password changed; {v['other_sessions_ended']} other session(s) signed out", file=o))
    return EXIT_OK


def _confirmed_new() -> str:
    new = _ask("new password: ")
    if _ask("new password, again: ") != new:
        raise ApiError("the two new passwords do not match", EXIT_USAGE)
    return new


def cmd_actors(client: Client, args, out) -> int:
    actors = client.call("GET", "/actors")
    emit(out, actors, args.json, human_actors)
    return EXIT_OK


def cmd_stats(client: Client, args, out) -> int:
    stats = client.call("GET", "/stats")
    emit(out, stats, args.json, human_stats)
    return EXIT_OK


def cmd_policy(client: Client, args, out) -> int:
    """The active policy is Shadowfax's config file; read it and write it back."""
    if args.action == "get":
        policy = client.call("GET", "/policy")
        print(json.dumps(policy, indent=2), file=out)
        return EXIT_OK
    raw = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")
    try:
        policy = json.loads(raw)
    except ValueError as exc:
        raise ApiError(f"policy is not valid JSON: {exc}", EXIT_USAGE)
    result = client.call("PUT", "/policy", body=policy)
    emit(out, result, args.json, lambda o, v: print(v.get("status", "policy updated"), file=o))
    return EXIT_OK


# --- argument parsing ------------------------------------------------------

def _common_flags() -> argparse.ArgumentParser:
    """Connection and output flags, shared by the top level and every
    subcommand, so both `shadowfax --json stats` and the far more natural
    `shadowfax stats --json` work. SUPPRESS keeps an absent flag on the
    subparser from clobbering one given before the subcommand."""
    c = argparse.ArgumentParser(add_help=False)
    c.add_argument("--url", default=argparse.SUPPRESS,
                   help=f"API base URL (default {DEFAULT_URL})")
    c.add_argument("--token", default=argparse.SUPPRESS,
                   help="bearer token (overrides the stored one)")
    c.add_argument("--api-key", dest="api_key", default=argparse.SUPPRESS,
                   help="service API key, for ingest")
    c.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                   help="machine-readable JSON output")
    return c


def build_parser() -> argparse.ArgumentParser:
    common = _common_flags()
    p = argparse.ArgumentParser(
        prog="shadowfax", parents=[common],
        description="Shadowfax CLI — query and feed the AI-agent security platform.")
    sub = p.add_subparsers(dest="command", required=True)
    _orig_add_parser = sub.add_parser

    def add_parser(name, **kw):
        kw.setdefault("parents", []).append(common)
        return _orig_add_parser(name, **kw)

    sub.add_parser = add_parser  # every subcommand inherits the common flags

    def add_filters(sp):
        sp.add_argument("--severity", action="append",
                        choices=["critical", "high", "medium", "low", "info"])
        sp.add_argument("--actor-type", dest="actor_type", action="append",
                        choices=["human", "ai_agent", "service_account"])
        sp.add_argument("--category", action="append")
        sp.add_argument("--actor")
        sp.add_argument("--search")
        sp.add_argument("--since", help="ISO timestamp lower bound")
        sp.add_argument("--until", help="ISO timestamp upper bound")
        sp.add_argument("--limit", type=int)

    sub.add_parser("status", help="API reachability, counts and assistant mode")

    sp = sub.add_parser("login", help="sign in and store a session token")
    sp.add_argument("-u", "--username")
    sp.add_argument("-p", "--password", help="prompted for if omitted")

    sp = sub.add_parser("ingest", help="ingest events from a JSON file or '-' for stdin")
    sp.add_argument("source")

    add_filters(sub.add_parser("alerts", help="list alerts"))
    add_filters(sub.add_parser("check", help="exit non-zero if any alert matches"))

    sp = sub.add_parser("incidents", help="list incidents, or show one")
    sp.add_argument("incident_id", nargs="?")
    sp.add_argument("--report", action="store_true", help="print the markdown report")

    sp = sub.add_parser("explain", help="explain an alert or an incident")
    sp.add_argument("kind", choices=["alert", "incident"])
    sp.add_argument("target_id")

    sp = sub.add_parser("second-opinion", help="the case that an alert is harmless, and what's against it")
    sp.add_argument("alert_id")

    sp = sub.add_parser("notes", help="an alert's or incident's case notes; --add to write one")
    sp.add_argument("kind", choices=["alert", "incident"])
    sp.add_argument("target_id")
    sp.add_argument("--add", metavar="TEXT", help="add a note (analyst); notes can't be edited later")

    sp = sub.add_parser("search", help="natural-language alert search")
    sp.add_argument("query")

    sp = sub.add_parser("digest", help="triage queue: what most needs an analyst")
    sp.add_argument("--limit", type=int, help="how many incidents to show")
    sp.add_argument("--no-narrative", dest="no_narrative", action="store_true",
                    help="skip the assistant's covering summary")
    sp.add_argument("--plain", action="store_true",
                    help="print the deterministic digest text, not the narrative")

    sub.add_parser("verify", help="verify the event ledger (non-zero if broken)")

    sp = sub.add_parser("export",
                        help="write findings as envelopes for another tool")
    sp.add_argument("--actor", metavar="ACTOR_ID",
                    help="one actor's envelope instead of all of them")

    sp = sub.add_parser("lockouts",
                        help="sign-in lockouts (non-zero while any scope is locked)")
    sp.add_argument("--unlock", metavar="USERNAME",
                    help="clear a username's recorded failures (admin)")
    sp = sub.add_parser("forwarding",
                        help="alert forwarding to a SIEM: status, or --test (admin)")
    sp.add_argument("--test", action="store_true", help="send a test alert to every destination now")
    sp = sub.add_parser("subjects",
                        help="what other tools reported findings about, or one subject's report")
    sp.add_argument("subject", nargs="?", help="e.g. host:10.0.0.9 or file:sha256:...")
    sp = sub.add_parser("permissions",
                        help="an actor's declared permissions; with --tool/--target, "
                             "non-zero if that action would be reported")
    sp.add_argument("actor", metavar="ACTOR_ID")
    sp.add_argument("--tool", help="a tool the actor might call")
    sp.add_argument("--target", help="a target the actor might touch")
    sp.add_argument("--draft", action="store_true",
                    help="draft a profile from what the agent has done (analyst; "
                         "prints it, saves nothing)")
    sp.add_argument("--actor-type", dest="actor_type", default="ai_agent",
                    choices=["human", "ai_agent", "service_account"],
                    help="judged as this kind of actor (default ai_agent)")
    sp = sub.add_parser("passwd", help="change your password, or reset a user's (admin)")
    sp.add_argument("--user", metavar="USERNAME",
                    help="reset this user's password instead of your own (admin)")
    sp.add_argument("--generate", action="store_true",
                    help="with --user: have Shadowfax choose the password and print it once")

    sp = sub.add_parser("manifest",
                        help="post an agent's tool list (non-zero if any exceed its profile)")
    sp.add_argument("agent", metavar="AGENT_ID")
    sp.add_argument("source", help="manifest JSON file, or '-' for stdin")
    sub.add_parser("actors", help="list actors with risk scores")
    sub.add_parser("stats", help="alert and event counts")

    sp = sub.add_parser("policy", help="read or replace the active policy")
    sp.add_argument("action", choices=["get", "set"])
    sp.add_argument("file", nargs="?", default="-",
                    help="policy JSON file for 'set' ('-' for stdin)")

    return p


COMMANDS = {
    "status": cmd_status, "login": cmd_login, "ingest": cmd_ingest,
    "alerts": cmd_alerts, "check": cmd_check, "incidents": cmd_incidents,
    "explain": cmd_explain, "second-opinion": cmd_second_opinion, "notes": cmd_notes, "search": cmd_search, "actors": cmd_actors,
    "digest": cmd_digest, "verify": cmd_verify, "lockouts": cmd_lockouts, "subjects": cmd_subjects,
    "forwarding": cmd_forwarding,
    "export": cmd_export, "permissions": cmd_permissions,
    "manifest": cmd_manifest, "passwd": cmd_passwd,
    "stats": cmd_stats, "policy": cmd_policy,
}


def run(argv: list[str] | None = None, transport=None, out=None, err=None) -> int:
    """Entry point. `transport` is injectable so the CLI can be driven against a
    test client; `out`/`err` likewise, which keeps it testable end to end."""
    out = out or sys.stdout
    err = err or sys.stderr
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse already printed the message
        return int(exc.code or EXIT_USAGE)

    # Flags use SUPPRESS so they can appear on either side of the subcommand;
    # fill in the defaults for anything that was never given.
    args.json = getattr(args, "json", False)

    settings = resolve_settings(args)
    args.resolved_url = settings["url"]
    transport = transport or HttpTransport(settings["url"])
    client = Client(transport, settings["token"], settings["api_key"])

    try:
        maybe_refresh(client, settings, args.command)
        return COMMANDS[args.command](client, args, out)
    except ApiError as exc:
        print(f"error: {exc}", file=err)
        return exc.code
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=err)
        return EXIT_FAIL


if __name__ == "__main__":
    # Output sent to a pipe on Windows uses the old Windows character set, which
    # has no "━" or "→": show "?" for those instead of stopping (v0.51.3).
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    sys.exit(run())
