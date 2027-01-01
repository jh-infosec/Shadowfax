"""
Shadowfax API

REST backend for the Shadowfax security platform.

The API accepts events, evaluates them against the active policy and
returns alerts for the dashboard or other clients.

Run locally:

    uvicorn app:app --reload --port 8000

Interactive API documentation:

    /docs

Shadowfax is an observability platform. It analyses activity and produces
alerts, but never blocks or modifies events.
"""

from __future__ import annotations
import asyncio
import time
import json
import unicodedata
import math
import os
import re
import secrets
import signal
import sqlite3
import threading
from pathlib import Path
from collections import Counter, OrderedDict
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

import assistant
import ask_first
import attack
import auth
import bus
import cases
import correlate
import db
import detectors
import digest as digest_mod
import envelope
import forward
import handoff
import intel
import public_demo
import suppress
import ledger
import limits
import manifest
import agent_map
import memory
import secret_scan
from shadowfax_agent import mask_secrets, mask_secrets_in
import permissions
import profile_draft
import ratelimit
import prices
import replay
import report
import shadowfax_agent
import subjects
import throttle
import totp
import try_it
import tickets
import skill_scan
import second_opinion
import timeutil
import watchers
from seed_data import SAMPLE_EVENTS, DEFAULT_POLICY

APP_NAME = "Shadowfax API"
VERSION = "1.69.0"


def _env_positive_int(name: str, default: int) -> int:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    value = int(raw)
    if value <= 0:
        raise ValueError(f"{name} must be a positive whole number, got {raw!r}")
    return value


# Sessions (v0.33). A sign-in lasts at most SESSION_TTL_HOURS. Within that,
# each token lives SESSION_IDLE_MINUTES and has to be swapped for a new one
# (POST /auth/refresh) before then; the dashboard and the CLI do it on their
# own. A copied token is therefore only good for minutes, and presenting a
# token that was already swapped is caught as reuse.
SESSION_TTL_HOURS = _env_positive_int("SHADOWFAX_SESSION_HOURS", 12)
SESSION_IDLE_MINUTES = _env_positive_int("SHADOWFAX_SESSION_IDLE_MINUTES", 30)

# Sign-in throttling (v0.10). Read once at import, from the environment rather
# than the detection policy: this is enforcement of Shadowfax's own front door,
# and the policy governs detection. See throttle.py for the reasoning.
LOGIN_THROTTLE = throttle.Settings.from_env()

# Request size limits (v0.17.1): the whole body, the batch, and each field. Read
# from the environment like the throttle; see limits.py.
LIMITS = limits.Limits.from_env()

# Single-use tickets for the live stream (v0.17.1), so a session token never
# has to appear in a URL. See tickets.py.
STREAM_TICKETS = tickets.TicketBook()
# How often an idle stream sends a keepalive -- and re-checks that the session
# which opened it is still signed in.
STREAM_KEEPALIVE_SECONDS = 15.0

# Per-credential ingest budget (v0.20), and the actor its refusals are recorded
# under. See ratelimit.py.
INGEST_LIMITER = ratelimit.RateLimiter.from_env(LIMITS.max_events_per_request)
INGEST_ACTOR_ID = "shadowfax-ingest"
INGEST_THROTTLED = "ingest_throttled"

# Event types that may only arrive through the endpoint that validates them
# (v0.18), mapped to that endpoint for the refusal message.
RESERVED_EVENT_TYPES = {
    envelope.EVENT_TYPE: "POST /findings",
    manifest.EVENT_TYPE: "POST /agents/{agent_id}/manifest",
    # v0.20: written only by Shadowfax itself, so an ingest_flood alert always
    # means its own limiter refused someone.
    INGEST_THROTTLED: "nothing -- Shadowfax records these itself",
    "alerts_retired": "nothing -- Shadowfax records these itself",
    # v1.64: a call that was made to wait for a yes.
    ask_first.EVENT_TYPE: "POST /check",
    # v1.65: a report somebody saved, with its number and figures.
    report.EVENT_TYPE: "POST /report",
    # v1.67: somebody put back what an agent deleted.
    "files_put_back": "POST /undo/{entry_id}",
    "forward_failed": "nothing -- Shadowfax records these itself",
    # v0.35: case notes and triage changes, written by the notes endpoints.
    cases.NOTE: "POST /alerts/{alert_id}/notes or POST /incidents/{incident_id}/notes",
    cases.UPDATE: "nothing -- Shadowfax records these itself",
    # v0.39: changes to threat intelligence feeds.
    "intel_feed_change": "nothing -- Shadowfax records these itself",
    # v0.41: written by archive.py when old events are moved into a file.
    "events_archived": "nothing -- archive.py records these itself",
    # v0.42: suppression rules created and ended, written by /suppressions.
    suppress.CHANGE_EVENT: "nothing -- Shadowfax records these itself",
    # v0.46: the receiving half of a hand-off, written by Shadowfax when an
    # agent reports handing work over (agent_handoff).
    handoff.RECEIVED: "an agent_handoff from the agent handing the work over",
    # v1.55: who changed the policy, and what it stopped looking for.
    "policy_changed": "nothing -- Shadowfax records these itself",
    # v1.4: written by Shadowfax when an agent that turned its hooks off has
    # sent nothing since.
    "reporting_stopped": "nothing -- Shadowfax records these itself",
}

# Recorded sign-in attempts are operational state for the throttle, not
# evidence, so they are pruned. The ledger keeps what matters.
LOGIN_ATTEMPT_RETENTION_HOURS = 24

# Self-monitoring (v0.10). Shadowfax has always been able to detect brute-force
# authentication; from this version its own front door is one of the things it
# watches. Failed sign-ins against the platform are ingested as ordinary events
# under this actor, so the existing brute_force_auth detector fires on attacks
# against Shadowfax itself with no special-casing anywhere in the engine.
#
# One actor, not one per attempted username: the username on a failed sign-in is
# attacker-controlled, so keying actors on it would let anyone mint actors at
# will -- or worse, post events into a real actor's timeline by "signing in" as
# them, poisoning the evidence for an unrelated investigation. The attempted
# name travels in metadata, where it is plainly untrusted data.
# An actor with no alerts at all. `info` is in the ladder from v0.11 and weighs
# nothing in the score -- see db.actor_risk_scores.
EMPTY_RISK = {"score": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

SELF_ACTOR_ID = "shadowfax-auth"
SELF_ACTOR_TYPE = "service_account"
SELF_TARGET = "shadowfax_login"

# The platform's own actors (v0.21). Only Shadowfax writes their timelines: an
# ingest client posting a "password_reset ... reset_by: admin" event under
# shadowfax-auth produced an entry indistinguishable from a real one.
RESERVED_ACTORS = frozenset({SELF_ACTOR_ID, INGEST_ACTOR_ID, forward.FORWARD_ACTOR_ID,
                             cases.CASE_ACTOR_ID, detectors.INTEL_ACTOR_ID})


def _same_to_the_eye(name: str) -> str:
    """A name with what a reader can't see, or can't tell apart, taken out."""
    plain = unicodedata.normalize("NFKC", str(name or "")).casefold()
    return "".join(c for c in plain if unicodedata.category(c) not in ("Cf", "Cc", "Zs", "Zl", "Zp"))


_OWN_NAMES = frozenset(RESERVED_ACTORS | {"shadowfax"})


def _refuse_reserved_actor(actor_id: str) -> None:
    # v1.55: nor a name that only looks like one: `Shadowfax-Auth`, a space
    # after it, a letter from another alphabet's full-width set.
    if actor_id in RESERVED_ACTORS or _same_to_the_eye(actor_id) in _OWN_NAMES:
        raise HTTPException(400, f"'{actor_id}' is one of Shadowfax's own actors; only "
                                 f"Shadowfax writes its timeline")


def _alerts_for(identity: dict[str, Any], alerts: list[dict[str, Any]]) -> Any:
    """What an ingest response may say about alerts (v0.21). A service key is
    for ingest only and gets 403 on GET /alerts -- but every ingest response
    used to return all alerts for each actor it touched, messages included.
    A key now learns how many, not what."""
    if identity.get("kind") == "service":
        return {"count": len(alerts)}
    return alerts

# Off only if explicitly disabled. The volume is bounded by the throttle itself:
# a scope can log at most `max_failures` failures before it is locked out, so
# the thing that stops the brute force is also what stops the audit trail from
# becoming an unauthenticated write amplifier.
# v0.27: when on, an admin without two-factor can do nothing but turn it on.
# An environment setting, not policy, for the same reason as the sign-in
# throttle: PUT /policy is open to analysts, and this guards the admins.
REQUIRE_ADMIN_2FA = os.environ.get("SHADOWFAX_REQUIRE_ADMIN_2FA", "").strip().lower() in (
    "1", "true", "yes", "on")


def _needs_2fa_enrolment(user: dict[str, Any]) -> bool:
    return (REQUIRE_ADMIN_2FA and user.get("role") == "admin"
            and not user.get("totp_enabled"))


def _session_restriction(user: dict[str, Any]) -> str | None:
    """Why a signed-in session may do nothing yet but fix its own account, or
    None. One place, so the API, ingest and the live stream cannot disagree."""
    if user.get("must_change_password"):
        return ("password change required: an administrator reset this password; "
                "choose your own with POST /auth/password")
    if _needs_2fa_enrolment(user):
        return ("two-factor required: this server requires it for administrators; "
                "turn it on with POST /auth/totp/setup")
    return None


SELF_MONITOR = os.environ.get("SHADOWFAX_SELF_MONITOR", "1").strip().lower() not in (
    "0", "false", "no", "off")

# Application startup

DB_WAIT_SECONDS = _env_positive_int("SHADOWFAX_DB_WAIT_SECONDS", 60)


async def _init_db_when_ready() -> None:
    """Create or upgrade the schema, waiting for PostgreSQL if it isn't up yet
    (v0.34). After a reboot the database can take a few seconds longer to
    start than Shadowfax; crashing and being restarted would get there too,
    but noisily. SQLite is a file and never needs waiting for."""
    if not db.DATABASE_URL:
        db.init_db()
        return
    import psycopg
    deadline = time.monotonic() + DB_WAIT_SECONDS
    attempt = 0
    while True:
        attempt += 1
        try:
            db.init_db()
            return
        except psycopg.OperationalError as exc:
            if time.monotonic() >= deadline:
                raise
            reason = (str(exc).strip().splitlines() or ["not reachable"])[0].strip()
            print(f"  SHADOWFAX: waiting for the database (attempt {attempt}): {reason}",
                  flush=True)
            await asyncio.sleep(2)


def _end_streams_on_stop() -> None:
    """Ctrl+C (or a service stop) also ends every open dashboard stream (v0.49).

    uvicorn's graceful shutdown waits for open connections to close, and a
    dashboard's live stream never closes by itself, so with a tab open Ctrl+C
    appeared to do nothing. uvicorn has installed its own handlers by the time
    this runs; each is kept and called after the streams are told to end.
    Only possible on the main thread, which is where uvicorn runs the app; the
    test client runs it elsewhere and simply doesn't get this.
    """
    for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        sig = getattr(signal, name, None)
        if sig is None:
            continue
        try:
            previous = signal.getsignal(sig)
            if not callable(previous) or getattr(previous, "_shadowfax", False):
                continue

            def handler(signum, frame, previous=previous):
                bus.close_all()
                previous(signum, frame)

            handler._shadowfax = True
            signal.signal(sig, handler)
        except (ValueError, OSError):
            return


def _engine_upgrade(conn) -> bool:
    """Rescan every agent once when this version's detectors haven't yet
    (v1.4). A new version can word or file an alert differently. Rescanned
    here, those changes are the upgrade's; left to the agent's next event, a
    full rescan would count them as alerts that event retired, and raise a
    false history_rewritten blaming whoever sent it."""
    was = db.get_engine_version(conn)
    if was == VERSION:
        return False
    print(f"  SHADOWFAX: rescanning every agent with the {VERSION} detectors (was {was or 'before 1.4'})",
          flush=True)
    with _scan_lock:
        _scan_cache.clear()     # scans kept from other detectors can't be resumed
    _rescan_all(conn)
    db.set_engine_version(conn, VERSION)
    return True


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _FORWARD_READY, FORWARD_WORKER
    # Capture the running loop so bus.publish() can signal it from the sync
    # threadpool where the mutating endpoints run.
    bus.set_loop(asyncio.get_running_loop())
    _end_streams_on_stop()
    _FORWARD_READY = False
    await _init_db_when_ready()
    with db.get_conn() as conn:
        _bootstrap_admin(conn)
        if db.get_policy(conn) is None:
            db.set_policy(conn, DEFAULT_POLICY)
            conn.commit()
        if db.event_count(conn) == 0:
            _load_events(conn, SAMPLE_EVENTS)
            conn.commit()
        elif db.alert_row_count(conn) == 0:
            # Events survived a restart or a schema migration but alerts did
            # not (the pre-v0.3 alerts table is dropped on upgrade). Rebuild
            # them: alerts are a pure function of events and the active policy.
            _rescan_all(conn)
            conn.commit()
        else:
            _engine_upgrade(conn)
        db.set_engine_version(conn, VERSION)
        conn.commit()
        _forward_baseline(conn)
        conn.commit()
    _FORWARD_READY = True
    FORWARD_WORKER = forward.Worker(FORWARD, VERSION, db.get_conn, _record_forward_failure)
    FORWARD_WORKER.start()
    intel_stop = threading.Event()
    if INTEL_FETCH:
        threading.Thread(target=_intel_loop, args=(intel_stop,), name="shadowfax-intel",
                         daemon=True).start()
    threading.Thread(target=_silence_loop, args=(intel_stop,), name="shadowfax-silence",
                     daemon=True).start()
    demo_stop = threading.Event()
    if public_demo.ENABLED:
        _demo_start(demo_stop)
    yield
    demo_stop.set()
    intel_stop.set()
    FORWARD_WORKER.stop()


# Public demo (v0.44; see public_demo.py).

_demo_caller: Any = None    # tests replace the loopback HTTP with the test client


def _demo_accounts(conn: sqlite3.Connection) -> str:
    """Make sure the shared visitor (viewer) and the replay's operator (admin)
    exist. The operator gets a new random password on every start, kept only
    in this process; the visitor's is random and never used: visitors get a
    session from POST /auth/visitor instead. Returns the operator's password."""
    password = auth.generate_password()
    for name, role, pw in ((public_demo.OPERATOR, "admin", password),
                           (public_demo.VISITOR, "viewer", auth.generate_password())):
        pw_hash, salt = auth.hash_password(pw)
        user = db.get_user_by_username(conn, name)
        if user is None:
            db.create_user(conn, name, pw_hash, salt, role)
        else:
            db.set_password(conn, user["id"], pw_hash, salt, must_change=False)
            if user["role"] != role:
                db.set_role(conn, user["id"], role)
            if user.get("disabled"):
                db.set_disabled(conn, user["id"], False)
    conn.commit()
    return password


def _demo_start(stop: threading.Event) -> None:
    if not public_demo.ALLOW_MODEL:
        assistant.MODEL_OFF = True
    with db.get_conn() as conn:
        password = _demo_accounts(conn)
    print(f"SHADOWFAX: public demo mode. Visitors can look around read-only; the data resets every "
          f"{public_demo.RESET_MINUTES} minute(s).", flush=True)
    public_demo.start(public_demo.OPERATOR, password, stop, _demo_caller)


def _deliver_handoff(conn: sqlite3.Connection, event: dict[str, Any]) -> str:
    """Write the receiving half of a hand-off into the other agent's timeline
    (v0.46), marked as tainted if it passes on something an injection planted
    in what the sender read. Returns the receiving agent's id."""
    policy = db.get_policy(conn) or DEFAULT_POLICY
    window = timedelta(minutes=policy.get("prompt_injection_window_minutes", 60))
    at = timeutil.parse(event["timestamp"])
    # A day back, so a URL the sender was already using before an injection
    # mentioned it doesn't count as planted.
    since = (at - max(window, timedelta(days=1))).isoformat()
    history = db.get_events_for_actor_since(conn, event["actor_id"], since)
    taint = handoff.taint_of(history, event, window)
    received = handoff.received(event, taint)
    db.insert_event(conn, received)
    return received["actor_id"]


def _refuse_shared_visitor(identity: dict[str, Any]) -> None:
    """The visitor account is shared by everyone looking at the demo: changing
    its password or turning on two-factor would lock all of them out."""
    if public_demo.ENABLED and identity.get("username") == public_demo.VISITOR:
        raise HTTPException(403, "the visitor account is shared, so its password and two-factor "
                                 "can't be changed")


# Alert forwarding (v0.31; see forward.py). Configured from the environment
# only: an API that could set the destination could make the server send
# requests anywhere.
FORWARD = forward.Config.from_env()
FORWARD_WORKER: forward.Worker | None = None
# Alerts produced while starting up (sample data, a rebuild) are history, not
# news: nothing is queued until the baseline below has been taken.
_FORWARD_READY = False
_FORWARD_FAILURE_QUIET = timedelta(hours=1)
# Set while a request reloads the sample data: those alerts are a fresh copy of
# the demo history, not news, and get a new baseline instead of being sent.
# Per thread, so ingest running alongside a reset is still forwarded.
_forward_hold = threading.local()
_forward_failure_last: dict[str, datetime] = {}


def _forward_baseline(conn: sqlite3.Connection) -> None:
    """The first time a destination is configured, every existing alert is
    recorded as already seen, so turning forwarding on does not replay the
    whole history into the SIEM (unless SHADOWFAX_FORWARD_BACKFILL asks)."""
    for dest in FORWARD.destinations:
        if db.forward_knows(conn, dest.name):
            continue
        ids = [r[0] for r in conn.execute("SELECT id, severity FROM alerts")
               if FORWARD.wants({"severity": r[1]})]
        db.forward_enqueue(conn, ids, dest.name, "pending" if FORWARD.backfill else "baseline")
        # Mark the destination known even when there is nothing to baseline.
        if not ids:
            db.forward_enqueue(conn, ["(baseline)"], dest.name, "baseline")


def _forward_enqueue(conn: sqlite3.Connection, alerts: list[dict[str, Any]]) -> None:
    if not (_FORWARD_READY and FORWARD.enabled) or getattr(_forward_hold, "on", False):
        return
    ids = [a["id"] for a in alerts if FORWARD.wants(a)]
    # v0.42: a muted alert isn't sent. If its rule ends, it goes at the
    # agent's next event, when this runs again.
    muted = db.suppressed_ids(conn, ids)
    ids = [i for i in ids if i not in muted]
    for dest in FORWARD.destinations:
        db.forward_enqueue(conn, ids, dest.name)


def _record_forward_failure(conn: sqlite3.Connection, where: str, alert_ids: list[str],
                            last_error: str) -> None:
    """Alerts given up on: an event under shadowfax-forward, which the detector
    turns into forwarding_failed. At most one per destination an hour while it
    stays broken -- the event is the outage, not each alert in it."""
    now = _naive_utc_now()
    last = _forward_failure_last.get(where)
    if not SELF_MONITOR or (last and now - last < _FORWARD_FAILURE_QUIET):
        return
    _forward_failure_last[where] = now
    db.insert_event(conn, {
        "timestamp": now.isoformat(), "actor_id": forward.FORWARD_ACTOR_ID,
        "actor_type": SELF_ACTOR_TYPE, "task": "alert_forwarding",
        "event_type": "forward_failed", "target": where,
        "metadata": {"destination": where, "alerts": len(alert_ids),
                     "alert_ids": alert_ids[:20], "last_error": last_error},
    })
    _rescan_actor(conn, forward.FORWARD_ACTOR_ID)
    bus.publish({"type": "change", "reason": "forwarding", "actors": [forward.FORWARD_ACTOR_ID]})


def _bootstrap_admin(conn: sqlite3.Connection) -> None:
    """Create the first admin account on a fresh database.

    Username and password come from SHADOWFAX_ADMIN_USERNAME /
    SHADOWFAX_ADMIN_PASSWORD. What happens when no password is given depends on
    where Shadowfax is running:

    * **From source** (`uvicorn app:app`): admin/admin, with a loud warning.
      Convenient for development and tests, and it looks like what it is.
    * **From the published image** (v0.17): the Dockerfile sets
      SHADOWFAX_GENERATE_ADMIN_PASSWORD, and a random password is generated and
      printed to the log once. An image anyone can `docker run` must not carry a
      credential everyone already knows -- a security tool shipping admin/admin
      is the finding it exists to raise.

    An empty SHADOWFAX_ADMIN_PASSWORD counts as unset. `SHADOWFAX_ADMIN_PASSWORD=`
    with nothing after it is a mistake, and honouring it literally would create
    an admin whose password is the empty string.
    """
    if db.count_users(conn) > 0:
        return
    username = os.environ.get("SHADOWFAX_ADMIN_USERNAME") or "admin"
    password = os.environ.get("SHADOWFAX_ADMIN_PASSWORD") or None
    generate = os.environ.get("SHADOWFAX_GENERATE_ADMIN_PASSWORD", "") not in ("", "0", "false")
    # v0.45: a public demo never starts with admin/admin, however it's run.
    generate = generate or public_demo.ENABLED

    source = "environment"
    if password is None:
        if generate:
            password = secrets.token_urlsafe(18)
            source = "generated"
        else:
            password = "admin"
            source = "default"

    pw_hash, salt = auth.hash_password(password)
    db.create_user(conn, username, pw_hash, salt, "admin")
    conn.commit()

    # The warning follows the password, not where it came from: docker-compose
    # sets admin/admin explicitly for local use, and that deserves the same
    # warning as falling back to it.
    if source == "default" or password == "admin":
        print(
            "\n" + "=" * 72 + "\n"
            f"  SHADOWFAX: created an admin account with a known password  ->  {username} / admin\n"
            "  FOR LOCAL DEVELOPMENT ONLY. Set SHADOWFAX_ADMIN_USERNAME and\n"
            "  SHADOWFAX_ADMIN_PASSWORD, and change this password, before exposing\n"
            "  the API beyond your machine.\n"
            + "=" * 72 + "\n"
        )
    elif source == "generated":
        # Printed once, on the start that created the account, and never stored
        # anywhere but as a hash. Lose it and the fix is recover.py (see the
        # README), or SHADOWFAX_ADMIN_PASSWORD on the first start.
        print(
            "\n" + "=" * 72 + "\n"
            "  SHADOWFAX: created the first admin account with a generated password\n"
            f"    username: {username}\n"
            f"    password: {password}\n"
            "  It is shown once, here. Sign in and choose your own (Change password\n"
            "  in the dashboard, or `shadowfax passwd`), or set\n"
            "  SHADOWFAX_ADMIN_PASSWORD on first start instead.\n"
            + "=" * 72 + "\n"
        )
    else:
        print(f"SHADOWFAX: created admin account '{username}' from the environment.")


def _cors_origins() -> list[str]:
    """Allowed dashboard origins. Override with SHADOWFAX_CORS_ORIGINS (a
    comma-separated list). CORS is no longer open to all origins."""
    raw = os.environ.get("SHADOWFAX_CORS_ORIGINS")
    if raw:
        return [o.strip() for o in raw.split(",") if o.strip()]
    return ["http://localhost:5173", "http://127.0.0.1:5173"]


app = FastAPI(
    title=APP_NAME,
    version=VERSION,
    lifespan=lifespan,
)


def _finite(value: Any) -> Any:
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, dict):
        return {k: _finite(v) for k, v in value.items()}
    return [_finite(v) for v in value] if isinstance(value, (list, tuple)) else value


@app.exception_handler(RequestValidationError)
async def _refused(_request: Request, exc: RequestValidationError) -> JSONResponse:
    """The usual 422, which quotes what was sent. A number too big for JSON
    (1e999) in the quote made it a 500 instead (v1.55)."""
    return JSONResponse(_finite({"detail": jsonable_encoder(exc.errors())}), status_code=422)


# v0.48.1: added first, so it sits inside the size limit: text that can't be
# stored is cleaned from a body that has already been allowed in.
app.add_middleware(limits.CleanText)
# Added before CORS so that CORS wraps it: a 413 the browser cannot read, for
# want of an Access-Control-Allow-Origin header, would look like a network error.
app.add_middleware(limits.BodySizeLimit, limit=lambda: LIMITS.max_body_bytes)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins(),
    # The dashboard's dev server is another origin and has to send its cookie
    # (v1.59). Never together with "*", which would mean every site there is.
    allow_credentials="*" not in _cors_origins(),
    allow_methods=["*"],
    allow_headers=["*"],
)


# Request models

_MAX = limits.FIELD_MAX_LENGTH


class EventRequest(BaseModel):
    # Bounded (v0.17.1): an identifier long enough to be storage is not an
    # identifier. The whole body is capped before this ever parses.
    timestamp: str = Field(max_length=_MAX["timestamp"])
    actor_id: str = Field(min_length=1, max_length=_MAX["actor_id"])
    actor_type: str = Field(min_length=1, max_length=_MAX["actor_type"])
    task: str | None = Field(None, max_length=_MAX["task"])
    event_type: str = Field(min_length=1, max_length=_MAX["event_type"])
    target: str = Field(max_length=_MAX["target"])
    metadata: dict[str, Any] = {}

    @field_validator("timestamp")
    @classmethod
    def _timestamp_is_iso(cls, value: str) -> str:
        # v0.21: one strict shape, stored as naive UTC. See timeutil.py for the
        # two outages a loosely-parsed timestamp caused.
        return timeutil.normalise(value)

    @field_validator("metadata")
    @classmethod
    def _metadata_is_bounded(cls, value: dict[str, Any]) -> dict[str, Any]:
        size = limits.metadata_size(value)
        if size > LIMITS.max_metadata_bytes:
            raise ValueError(f"metadata is {size:,} bytes; the limit is "
                             f"{LIMITS.max_metadata_bytes:,} (SHADOWFAX_MAX_METADATA_BYTES)")
        return value


class AlertStateUpdate(BaseModel):
    """Analyst state for an alert. Every field is optional; only those provided
    are changed. Keyed on the stable alert id, so it survives a rescan.

    `acknowledged_by` is not accepted from the client: it is set from the
    authenticated session, so an acknowledgement always records who really made
    it."""
    acknowledged: bool | None = None
    assigned_to: str | None = None
    note: str | None = None


class LoginRequest(BaseModel):
    # Bounded (v0.21): the attempted username is stored with every failure, and
    # this endpoint is unauthenticated -- a 2 MB username was 2 MB of disk per
    # request, in a ledger that is never pruned.
    username: str = Field(max_length=64)
    password: str = Field(max_length=1024)
    # v0.25: the second factor, for accounts that have it -- a code from the
    # authenticator app, or one of the recovery codes.
    totp_code: str | None = Field(default=None, max_length=16)
    recovery_code: str | None = Field(default=None, max_length=32)


class CreateUserRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    # Either a password the admin chose, or `generate: true` (v0.23), in which
    # case Shadowfax picks one, returns it once, and the new user must change it.
    password: str | None = Field(default=None, max_length=1024)
    generate: bool = False
    role: str = "analyst"


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(max_length=1024)
    new_password: str = Field(max_length=1024)


class UpdateUserRequest(BaseModel):
    # v0.24: change a role, or switch an account off or back on. Either or both.
    role: str | None = None
    disabled: bool | None = None


class ResetPasswordRequest(BaseModel):
    # Either a password the admin chose, or none and `generate: true`, in which
    # case Shadowfax picks one and returns it exactly once.
    new_password: str | None = None
    generate: bool = False


class CreateApiKeyRequest(BaseModel):
    label: str | None = None


class SearchRequest(BaseModel):
    query: str


# Browser sessions (v1.59). A program signs in and holds its whole token. The
# dashboard's is split in two, and neither half is worth anything alone:
#
# * One half is in a cookie the page's scripts can't read, so a script that
#   gets into the page can't take the session away with it.
# * The other is held by the page and sent in a header, so a request made by
#   another site, which carries the cookie, doesn't carry a session.
#
# The second matters on one's own computer as well. A cookie for localhost is
# sent to every port, so any web server on the machine, one an agent started
# included, is handed the cookie by a browser that visits it.
#
# A refresh changes the page's half only. The token is still new each time,
# and tabs that haven't heard yet keep the 30 seconds of grace they need.
SESSION_HEADER = "x-shadowfax-session"
ASK_FOR_COOKIE = "new"      # sent as that header, when signing in


def _session_cookie(request: Request) -> tuple[str, bool]:
    """The cookie's name, and whether it is for HTTPS only. The port is in the
    name because cookies don't keep ports apart: two servers on one computer
    would otherwise sign each other out."""
    if request.url.scheme == "https":
        return "__Host-shadowfax", True
    try:
        port = request.url.port
    except ValueError:      # a Host header with something odd after the colon
        port = None
    return f"shadowfax_{port or 80}", False


def _bearer(request: Request) -> str | None:
    header = request.headers.get("authorization") or ""
    return header[7:].strip() if header.lower().startswith("bearer ") else None


def _caller_token(request: Request) -> str | None:
    """The session token a request carries: whole in Authorization, or half in
    the cookie and half in the header. A cookie alone is nobody."""
    token = _bearer(request)
    if token is not None:
        return token
    page = request.headers.get(SESSION_HEADER)
    cookie = request.cookies.get(_session_cookie(request)[0])
    return f"{cookie}.{page}" if page and cookie else None


def _new_token(request: Request, response: Response) -> tuple[str, dict[str, str]]:
    """A token for a sign-in, and how the caller is given it: whole, or for a
    browser that asked, one half as a cookie and the other in the answer."""
    if request.headers.get(SESSION_HEADER) != ASK_FOR_COOKIE:
        token = auth.new_session_token()
        return token, {"token": token}
    cookie, page = auth.new_session_token(), auth.new_session_token()
    name, secure = _session_cookie(request)
    response.set_cookie(name, cookie, max_age=SESSION_TTL_HOURS * 3600, path="/",
                        httponly=True, secure=secure, samesite="strict")
    return f"{cookie}.{page}", {"page_token": page}


# Authentication dependencies

def _identity(
    request: Request,
    x_api_key: str | None = Header(None),
) -> dict[str, Any]:
    """Resolve the caller from a session (see _caller_token) or an `X-API-Key`
    service key. Raises 401 if neither identifies a live caller."""
    with db.get_conn() as conn:
        if x_api_key:
            row = db.get_api_key(conn, auth.api_key_fingerprint(x_api_key))
            if row:
                db.touch_api_key(conn, row["id"])
                conn.commit()
                return {"kind": "service", "role": row["role"], "label": row["label"],
                        "api_key_id": row["id"]}
        token = _caller_token(request)
        if token:
            user = db.get_session_user(conn, auth.token_fingerprint(token))
            if user:
                return {"kind": "user", "id": user["id"],
                        "username": user["username"], "role": user["role"],
                        "must_change_password": user["must_change_password"],
                        "totp_enabled": user["totp_enabled"],
                        "session_fp": auth.token_fingerprint(token)}
    raise HTTPException(status_code=401, detail="authentication required",
                        headers={"WWW-Authenticate": "Bearer"})


def require_session(identity: dict[str, Any] = Depends(_identity)) -> dict[str, Any]:
    """A signed-in user, even one who must change their password first. Only
    the endpoints that let them do that -- and see who they are, and sign out --
    use this directly."""
    if identity["kind"] != "user":
        raise HTTPException(403, "a signed-in user is required for this action")
    return identity


def require_enrolling(identity: dict[str, Any] = Depends(require_session)) -> dict[str, Any]:
    """A signed-in user whose password is their own (v0.27). The two-factor
    endpoints use this, so an admin who must turn two-factor on can."""
    if identity.get("must_change_password"):
        raise HTTPException(403, _session_restriction({"must_change_password": True}))
    return identity


def require_user(identity: dict[str, Any] = Depends(require_session)) -> dict[str, Any]:
    # v0.19: after an admin reset, the password is one someone else has seen.
    # Until the owner replaces it, the session can change it and nothing else --
    # enforced here, on the server, so a client that skips the prompt gains
    # nothing. v0.27: the same for an admin without two-factor, when required.
    reason = _session_restriction(identity)
    if reason:
        raise HTTPException(403, reason)
    return identity


def require_role(minimum: str):
    def dep(identity: dict[str, Any] = Depends(require_user)) -> dict[str, Any]:
        if not auth.role_at_least(identity["role"], minimum):
            raise HTTPException(403, f"this action requires the '{minimum}' role or higher")
        return identity
    return dep


def allow_ingest(identity: dict[str, Any] = Depends(_identity)) -> dict[str, Any]:
    """Ingestion is open to a service API key or to an analyst-or-higher user."""
    if identity["kind"] == "service":
        return identity
    reason = _session_restriction(identity)
    if reason:
        # v0.21: a session that must change its password could still ingest,
        # because this dependency bypassed require_user. It can't now; nor (v0.27)
        # an admin who must turn two-factor on.
        raise HTTPException(403, reason)
    if auth.role_at_least(identity.get("role"), "analyst"):
        return identity
    raise HTTPException(403, "ingest requires a service API key or an analyst (or higher) user")


# Internal helpers

# Resumable scans (v0.41)
#
# Alerts are a pure function of (an actor's events, policy, indicators), and
# until v0.41 every ingest computed that function from scratch: one more event
# for an agent with 50,000 meant reading and judging all 50,001 (0.76 s, and
# growing). Now each actor's scan is kept alive between ingests and only fed
# what's new. It is the same computation, resumed, not an approximation:
#
# * The scan is only resumed when the policy and every enabled feed are exactly
#   what it started with, and the new events sort after everything it has seen.
#   Anything else (an edit, a feed refresh, an event backdated before the last
#   one) starts a fresh scan of the whole history, as before.
# * Before resuming, the actor's event count up to the last one seen is checked
#   against the scan's own count. A rolled-back transaction, a reset or an
#   archive changes it, and the scan is thrown away rather than trusted.
# * SHADOWFAX_VERIFY_SCANS=1 runs the full scan as well every time and records
#   any difference. The test suite runs with it on.
#
# The cache is per process and bounded; losing it costs one full scan per actor.
SCAN_CACHE_SIZE = int(os.environ.get("SHADOWFAX_SCAN_CACHE_ACTORS", "2000"))
VERIFY_SCANS = os.environ.get("SHADOWFAX_VERIFY_SCANS") == "1"
_scan_cache: "OrderedDict[str, dict[str, Any]]" = OrderedDict()
_scan_lock = threading.Lock()
SCAN_STATS = {"full": 0, "resumed": 0, "only_new_written": 0, "mismatches": 0}


def _scan_key(conn: sqlite3.Connection, policy: dict[str, Any]) -> tuple:
    return (json.dumps(policy, sort_keys=True, default=str), db.intel_version(conn))


def _full_scan(conn: sqlite3.Connection, actor_id: str, policy: dict[str, Any],
               index: intel.Index, key: tuple) -> dict[str, Any]:
    events = db.get_events_for_actor(conn, actor_id)
    alerts: list[dict[str, Any]] = []
    scan = None
    if events:
        scan, alerts = detectors.full_scan(actor_id, events, policy, index)
    last = events[-1] if events else None
    last_id = max((e["id"] for e in events), default=0)
    return {"key": key, "scan": scan, "alerts": alerts, "last_id": last_id, "stored": None,
            "mark": db.actor_mark(conn, actor_id, last_id),
            "last_order": (last["timestamp"], last["id"]) if last else ("", 0)}


def _scan_actor(conn: sqlite3.Connection, actor_id: str) -> tuple[list[dict[str, Any]], int | None]:
    """The actor's alerts, and, when the scan was resumed from one whose alerts
    were all stored, how many of them are already in the table (the rest are
    new). None means the table has to be compared in full."""
    policy = db.get_policy(conn) or DEFAULT_POLICY
    index = _intel_index(conn)
    key = _scan_key(conn, policy)
    with _scan_lock:
        state = _scan_cache.pop(actor_id, None)
        resumed = False
        if (state is not None and state["key"] == key and state["scan"] is not None
                and db.actor_mark(conn, actor_id, state["last_id"]) == state["mark"]):
            new = db.get_events_for_actor_after(conn, actor_id, state["last_id"])
            if all((e["timestamp"], e["id"]) > state["last_order"] for e in new):
                stored = state["stored"] if state["stored"] == len(state["alerts"]) else None
                state["stored"] = None   # until the caller says these are written
                try:
                    for e in new:
                        state["scan"].send(e)
                    if new:
                        state["last_id"] = max(e["id"] for e in new)
                        state["last_order"] = (new[-1]["timestamp"], new[-1]["id"])
                        state["mark"] = db.actor_mark(conn, actor_id, state["last_id"])
                    resumed = True
                except Exception:
                    state = None   # a scan that failed part-way can't be trusted
        if not resumed:
            state = _full_scan(conn, actor_id, policy, index, key)
            stored = None
            SCAN_STATS["full"] += 1
        else:
            SCAN_STATS["resumed"] += 1
            if VERIFY_SCANS:
                fresh = _full_scan(conn, actor_id, policy, index, key)
                if fresh["alerts"] != state["alerts"]:
                    SCAN_STATS["mismatches"] += 1
                    print(f"[scan] resumed scan of {actor_id} differed from a full one; using the full one",
                          flush=True)
                    state, stored = fresh, None
        _scan_cache[actor_id] = state
        while len(_scan_cache) > SCAN_CACHE_SIZE:
            _scan_cache.popitem(last=False)
        return list(state["alerts"]), stored


def _scan_stored(actor_id: str, n: int) -> None:
    """The first `n` of the actor's kept alerts are now in the table."""
    with _scan_lock:
        state = _scan_cache.get(actor_id)
        if state is not None and len(state["alerts"]) == n:
            state["stored"] = n


def _forget_scans() -> None:
    with _scan_lock:
        _scan_cache.clear()


def _rescan_actor(conn: sqlite3.Connection, actor_id: str,
                  retired: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Bring an actor's stored alerts up to date. With `retired`, also collect
    the alerts this removed (only a full scan can remove any: a resumed one
    only adds)."""
    alerts, stored = _scan_actor(conn, actor_id)
    if stored is not None:
        db.add_alerts(conn, alerts[stored:])
        SCAN_STATS["only_new_written"] += 1
        if VERIFY_SCANS and sorted(a["id"] for a in db.query_alerts(conn, actor_id=actor_id, limit=10**9,
                                                                    suppressed="include")) \
                != sorted(a["id"] for a in alerts):
            SCAN_STATS["mismatches"] += 1
            print(f"[scan] stored alerts of {actor_id} drifted from its kept scan", flush=True)
            db.replace_alerts_for_actor(conn, actor_id, alerts)
    else:
        if retired is not None:
            after = {a["id"] for a in alerts}
            # v0.48.2: a finding that only moved isn't retired. An earlier event
            # arriving late moves a once-per-actor alert like undeclared_agent
            # onto it, with the same words; nothing the engine concluded
            # changed, so it isn't history being rewritten. Matched one for one,
            # so two copies of a finding becoming one still counts the other.
            before = conn.execute("SELECT id, category, severity, message FROM alerts WHERE actor_id = ?",
                                  (actor_id,)).fetchall()
            known = {r["id"] for r in before}
            moved = Counter((a["category"], a["message"]) for a in alerts if a["id"] not in known)
            for r in before:
                if r["id"] in after:
                    continue
                if moved[(r["category"], r["message"])] > 0:
                    moved[(r["category"], r["message"])] -= 1
                    continue
                retired.append({"id": r["id"], "category": r["category"], "severity": r["severity"]})
        db.replace_alerts_for_actor(conn, actor_id, alerts)
    _scan_stored(actor_id, len(alerts))
    # Queued in the same transaction as the alerts themselves, so a crash
    # between the two cannot lose one (v0.31).
    _forward_enqueue(conn, alerts)
    return alerts


def _rescan_after_ingest(conn: sqlite3.Connection, actor_id: str,
                         identity: dict[str, Any]) -> list[dict[str, Any]]:
    """Rescan after an ingest, recording any alert the new events retired (v0.21).

    A policy change retiring alerts is the analyst's own doing; an ingest doing
    so means new events changed what the engine concluded about events it had
    already judged. That is written into the ledger under shadowfax-ingest and
    raises history_rewritten, naming the credential, so it is never silent.
    """
    retired: list[dict[str, Any]] = []
    alerts = _rescan_actor(conn, actor_id, retired)
    if retired and SELF_MONITOR:
        _, label = ratelimit.principal_of(identity)
        db.insert_event(conn, {
            "timestamp": _naive_utc_now().isoformat(),
            "actor_id": INGEST_ACTOR_ID, "actor_type": SELF_ACTOR_TYPE,
            "task": "platform_ingest", "event_type": "alerts_retired",
            "target": actor_id,
            "metadata": {"actor_id": actor_id, "principal": label, "retired": retired},
        })
        _rescan_actor(conn, INGEST_ACTOR_ID)
    return alerts


def _rescan_all(conn: sqlite3.Connection) -> None:
    for actor_id, _ in db.distinct_actors(conn):
        _rescan_actor(conn, actor_id)


def _load_events(conn: sqlite3.Connection, events: list[dict[str, Any]]) -> None:
    for e in events:
        db.insert_event(conn, e)
    _rescan_all(conn)


# Self-monitoring: Shadowfax's own front door (v0.10)

def _naive_utc_now() -> datetime:
    """UTC, without a tzinfo, to match the event corpus.

    Every timestamp in the event store is a naive ISO string, and the detectors
    compare them directly. Mixing an aware timestamp in would not be a style
    inconsistency, it would be a TypeError the first time a detector subtracted
    one from the other -- so self-monitoring events are written in the same
    shape as everything else.
    """
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)


def _client_source(request: Request) -> str:
    """The peer address this request arrived from.

    `X-Forwarded-For` is deliberately ignored. It is set by the client, so
    keying the throttle on it would let an attacker reset their own counter by
    changing a header -- the control would belong to them, not to us. An
    operator behind a proxy needs the proxy to present the real peer address;
    that requirement is documented rather than quietly assumed away.
    """
    client = getattr(request, "client", None)
    host = getattr(client, "host", None) if client else None
    return host or "unknown"


def _record_auth_event(conn: sqlite3.Connection, event_type: str, username: str,
                       source: str, at: datetime, **detail: Any) -> None:
    """Write one front-door event into Shadowfax's own hash-chained log.

    This is the point of the whole feature: an attack on the monitoring platform
    lands in the same append-only ledger, raises alerts through the same
    detectors and appears in the same dashboard as an attack on anything else
    Shadowfax watches. There is no separate audit path to keep in sync, and no
    privileged log a compromised admin could edit more quietly than the rest.

    The attempted username is recorded as metadata, never as the actor id --
    it is attacker-supplied text, and it is fenced as data accordingly.
    """
    if not SELF_MONITOR:
        return
    db.insert_event(conn, {
        "timestamp": at.isoformat(),
        "actor_id": SELF_ACTOR_ID,
        "actor_type": SELF_ACTOR_TYPE,
        "task": "platform_authentication",
        "event_type": event_type,
        "target": SELF_TARGET,
        "metadata": {"attempted_username": username, "source": source, **detail},
    })
    _rescan_actor(conn, SELF_ACTOR_ID)
    bus.publish({"type": "change", "reason": "auth", "actors": [SELF_ACTOR_ID]})


def _charge_ingest(identity: dict[str, Any], cost: int, response: Response) -> None:
    """Spend `cost` events from the caller's budget, or refuse the request whole
    with 429 (v0.20). The first refusal of an episode is recorded as evidence."""
    key, label = ratelimit.principal_of(identity)
    decision = INGEST_LIMITER.spend(key, cost)
    headers = {"X-RateLimit-Limit": str(INGEST_LIMITER.per_minute),
               "X-RateLimit-Remaining": str(decision.remaining)}
    if decision.allowed:
        response.headers.update(headers)
        return
    if decision.new_episode and SELF_MONITOR:
        with db.get_conn() as conn:
            db.insert_event(conn, {
                "timestamp": _naive_utc_now().isoformat(),
                "actor_id": INGEST_ACTOR_ID,
                "actor_type": SELF_ACTOR_TYPE,
                "task": "platform_ingest",
                "event_type": INGEST_THROTTLED,
                "target": label,
                "metadata": {"principal": label, "requested": cost,
                             "budget_per_minute": INGEST_LIMITER.per_minute},
            })
            _rescan_actor(conn, INGEST_ACTOR_ID)
            conn.commit()
        bus.publish({"type": "change", "reason": "ingest_throttled", "actors": [INGEST_ACTOR_ID]})
    raise HTTPException(
        429, f"{label} is over its ingest budget of {INGEST_LIMITER.per_minute:,} events "
             f"per minute; retry in {decision.retry_after_seconds}s "
             f"(SHADOWFAX_INGEST_EVENTS_PER_MINUTE)",
        headers={**headers, "Retry-After": str(decision.retry_after_seconds)})


# Event endpoints

@app.post("/events")
def ingest_events(events: list[EventRequest], response: Response,
                  identity: dict = Depends(allow_ingest)):
    """Ingest one or more events and refresh alerts for the affected actors."""
    if not events:
        raise HTTPException(400, "no events provided")
    reserved = sorted({ev.event_type for ev in events} & set(RESERVED_EVENT_TYPES))
    if reserved:
        # These event types carry a claim that a dedicated endpoint validates --
        # a finding's category and emitter, a manifest's tool list. Accepting
        # them raw skipped that validation: until v0.18 a raw "finding" event
        # could raise a critical canary_triggered alert "reported by shadowfax"
        # against anyone. Each now has exactly one way in.
        raise HTTPException(400, f"event_type {reserved[0]!r} cannot be posted as a raw "
                                 f"event; use {RESERVED_EVENT_TYPES[reserved[0]]}")
    for ev in events:
        _refuse_reserved_actor(ev.actor_id)
        if ev.event_type == handoff.HANDOFF:
            why = handoff.refusal(ev.model_dump(), RESERVED_ACTORS)
            if why:
                raise HTTPException(400, why)
    if len(events) > LIMITS.max_events_per_request:
        # Each affected actor is rescanned, so the batch bounds the work one
        # request can cause. 413 with the number, so a client can split.
        raise HTTPException(413, f"{len(events):,} events in one request; the limit is "
                                 f"{LIMITS.max_events_per_request:,} "
                                 f"(SHADOWFAX_MAX_EVENTS_PER_REQUEST) -- split the batch")
    _charge_ingest(identity, len(events), response)
    with db.get_conn() as conn:
        affected_actors: set[str] = set()
        for ev in events:
            event = ev.model_dump()
            # v0.50: credentials are masked before anything is stored, so the
            # database never holds one, whatever the client sent. Detection
            # compares them by fingerprint.
            event["target"] = mask_secrets(event.get("target") or "")
            event["metadata"] = mask_secrets_in(event.get("metadata") or {})
            event["id"] = db.insert_event(conn, event)
            affected_actors.add(ev.actor_id)
            if ev.event_type == handoff.HANDOFF:
                affected_actors.add(_deliver_handoff(conn, event))
        new_alerts: list[dict[str, Any]] = []
        for actor_id in affected_actors:
            new_alerts.extend(_rescan_after_ingest(conn, actor_id, identity))
        conn.commit()
        asks = ask_first.enabled(db.get_policy(conn))
    bus.publish({"type": "change", "reason": "ingest", "actors": list(affected_actors)})
    # v1.64: so the connector only shows a call before it runs when that's wanted.
    return {"ingested": len(events), "affected_actors": list(affected_actors),
            "alerts": _alerts_for(identity, new_alerts), "ask_first": asks}


# When an agent last showed a call before running it, for Settings to say.
_LAST_CHECK: dict[str, str] = {}


@app.post("/check")
def check_before(events: list[EventRequest], response: Response, identity: dict = Depends(allow_ingest)):
    """A call an agent is about to make: should it wait for a yes? (v1.64)

    Nothing is stored unless it has to wait. Then that goes on the agent's
    timeline and in the ledger, whatever the answer turns out to be. The
    answer itself is given in the agent's own window: Shadowfax never sees it,
    only the call, reported as usual if it ran.
    """
    if not events or len(events) > ask_first.MAX_CALLS * 10:
        raise HTTPException(400, f"send 1 to {ask_first.MAX_CALLS * 10} calls")
    actor_id = events[0].actor_id
    if any(e.event_type != "tool_call" or e.actor_id != actor_id for e in events):
        raise HTTPException(400, "only one agent's own tool calls can be checked")
    _refuse_reserved_actor(actor_id)
    _charge_ingest(identity, 1, response)
    with db.get_conn() as conn:
        policy = db.get_policy(conn) or DEFAULT_POLICY
        if not ask_first.enabled(policy):
            return {"ask_first": False, "wait": False}
        _LAST_CHECK["at"], _LAST_CHECK["agent"] = _naive_utc_now().isoformat(), actor_id
        calls = [{**(c := e.model_dump()), "target": mask_secrets(c.get("target") or ""),
                  "metadata": mask_secrets_in(c.get("metadata") or {})} for e in events]
        history = db.latest_events_for_actor(conn, actor_id, ask_first.HISTORY)
        found = ask_first.judge(actor_id, calls, history, policy, _intel_index(conn), db.active_suppressions(conn))
        if found is None:
            return {"ask_first": True, "wait": False}
        why = ask_first.words(found)
        n = found["event_id"] - max((e["id"] for e in history), default=0) - 1
        call = calls[n]
        db.insert_event(conn, {
            **{k: call[k] for k in ("actor_id", "actor_type", "task", "target")},
            "timestamp": _naive_utc_now().isoformat(), "event_type": ask_first.EVENT_TYPE,
            "metadata": {"tool": call["metadata"].get("tool"), "category": found["category"], "why": why,
                         "session_id": call["metadata"].get("session_id")}})
        _rescan_after_ingest(conn, actor_id, identity)
        conn.commit()
    bus.publish({"type": "change", "reason": "ingest", "actors": [actor_id]})
    return {"ask_first": True, "wait": True, "why": why, "category": found["category"]}


class AskFirst(BaseModel):
    enabled: bool


@app.get("/ask-first")
def get_ask_first(identity: dict = Depends(require_role("viewer"))):
    with db.get_conn() as conn:
        on = ask_first.enabled(db.get_policy(conn) or DEFAULT_POLICY)
    return {"enabled": on, "last_check": _LAST_CHECK.get("at"), "last_agent": _LAST_CHECK.get("agent")}


@app.put("/ask-first")
def set_ask_first(req: AskFirst, request: Request, identity: dict = Depends(require_role("analyst"))):
    """One switch out of the policy, so Settings can turn it without the
    editor. It's saved, and recorded in the ledger, as any policy change is."""
    with db.get_conn() as conn:
        policy = dict(db.get_policy(conn) or DEFAULT_POLICY)
    if ask_first.enabled(policy) != req.enabled:
        section = policy.get("ask_first") if isinstance(policy.get("ask_first"), dict) else {}
        update_policy({**policy, "ask_first": {**section, "enabled": req.enabled}}, request, identity)
    return get_ask_first(identity)


# v1.67: Undo. The copies are on the computer the agent runs on and never sent
# anywhere, so this only works for someone sitting at that computer, with
# Shadowfax running there as them (the desktop app, or the Windows start file).
# Anywhere else the answer says what to run instead.
UNDO_DONE = "files_put_back"


def _same_computer(request: Request) -> bool:
    host = request.client.host if request.client else ""
    # A proxy on this computer passes on callers from others, and says so.
    passed_on = any(h in request.headers for h in ("x-forwarded-for", "forwarded", "x-real-ip", "x-forwarded-host"))
    return host in ("127.0.0.1", "::1") and not passed_on


class UndoRequest(BaseModel):
    paths: list[str] | None = Field(default=None, max_length=shadowfax_agent.UNDO_FILES)


class UndoSwitch(BaseModel):
    enabled: bool


def _undo_view(entry: dict) -> dict:
    files = [{"path": f["path"], "size": f.get("size"), "now": f["now"], "kept": f["kept"]} for f in entry["files"] if f["now"] != "same"]
    files.sort(key=lambda f: f["now"] != "gone")
    return {**{k: entry.get(k) for k in ("id", "when", "agent", "tool", "command", "why", "missed", "cut", "cwd", "call")},
            "gone": sum(f["now"] == "gone" for f in files), "changed": sum(f["now"] == "changed" for f in files), "files": files[:200], "more": max(0, len(files) - 200)}


@app.get("/undo")
def list_undo(request: Request, identity: dict = Depends(require_role("analyst"))):
    if not _same_computer(request):
        return {"here": False, "enabled": None, "entries": []}
    return {"here": True, "enabled": shadowfax_agent.undo_on(), "days": shadowfax_agent.UNDO_DAYS,
            "entries": [_undo_view(e) for e in shadowfax_agent.undo_entries(limit=60)]}


@app.put("/undo")
def switch_undo(req: UndoSwitch, request: Request, identity: dict = Depends(require_role("analyst"))):
    if not _same_computer(request):
        raise HTTPException(403, "the copies are on another computer: run `python shadowfax_agent.py undo --off` there")
    shadowfax_agent.set_undo(req.enabled)
    return list_undo(request, identity)


@app.post("/undo/{entry_id}")
def undo_one(entry_id: str, req: UndoRequest, request: Request, identity: dict = Depends(require_role("analyst"))):
    """Puts back what an agent deleted or overwrote. What's there now is kept
    first. The ledger gets how many files and who did it, not their names."""
    if not _same_computer(request):
        raise HTTPException(403, "the copies are on another computer: run `python shadowfax_agent.py undo` there")
    try:
        done = shadowfax_agent.put_back(entry_id, req.paths)
    except KeyError:
        raise HTTPException(404, "that copy is no longer kept") from None
    if done["restored"]:
        with db.get_conn() as conn:
            db.insert_event(conn, {
                "timestamp": _naive_utc_now().isoformat(), "actor_id": cases.CASE_ACTOR_ID, "actor_type": cases.CASE_ACTOR_TYPE, "task": "undo",
                "event_type": UNDO_DONE, "target": f"undo:{entry_id}",
                "metadata": {"by": identity["username"], "files": len(done["restored"]), "not_done": len(done["failed"])}})
            conn.commit()
        bus.publish({"type": "change", "reason": "undo"})
    return done


class TryRequest(BaseModel):
    kind: str = Field(default="command", max_length=20)
    text: str = Field(max_length=try_it.LIMIT * 2)


@app.post("/try")
def try_command(req: TryRequest, identity: dict = Depends(require_role("viewer"))):
    """What Shadowfax would say about a command, a tool call or a text (v1.66).
    Nothing is run or stored."""
    with db.get_conn() as conn:
        policy = db.get_policy(conn) or DEFAULT_POLICY
        index, rules = _intel_index(conn), db.active_suppressions(conn)
    try:
        return try_it.look(req.kind, req.text, policy, index, rules)
    except try_it.Refused as exc:
        raise HTTPException(400, str(exc)) from None


@app.get("/findings")
def export_findings(actor_id: str | None = None,
                    identity: dict = Depends(require_role("viewer"))):
    """Export Shadowfax's findings as envelopes (v0.15). See
    `findings-envelope.md`.

    v0.11 made Shadowfax a consumer of the shared format; this makes it a
    producer, so the portfolio's other tools can read Shadowfax the way
    Shadowfax reads them. Read-only.

    One envelope per actor, because the format describes a single subject.
    Without `actor_id` the response is a JSON array of them -- the array is
    Shadowfax's own convenience and is **not** part of the format; each element
    is a conformant envelope, and a consumer that wants one takes one.

    Worth knowing: Shadowfax's own ingest will refuse these. A finding's key
    becomes an alert category and `POST /findings` rejects any key that
    collides with a native detector category -- which is every key in here.
    That is not an oversight. It means Shadowfax cannot be fed its own output,
    and the feedback loop is closed by construction rather than by a rule
    somebody has to remember.
    """
    with db.get_conn() as conn:
        if actor_id is not None:
            if not db.get_events_for_actor(conn, actor_id):
                raise HTTPException(404, f"no events for actor '{actor_id}'")
            actors = [actor_id]
        else:
            actors = [a for a, _ in db.distinct_actors(conn)]

        envelopes = []
        for aid in actors:
            alerts = db.query_alerts(conn, actor_id=aid, limit=1000)
            events = db.get_events_for_actor(conn, aid)
            envelopes.append(envelope.from_alerts(aid, alerts, events, VERSION))

    return envelopes[0] if actor_id is not None else envelopes


@app.post("/findings")
def ingest_findings(doc: dict[str, Any], response: Response,
                    identity: dict = Depends(allow_ingest)):
    """Ingest a findings envelope (v0.11). See `findings-envelope.md`.

    Shadowfax knows nothing about the emitter. Anything that writes the envelope
    is ingestible, which is what makes
    `maltriage sample.exe --envelope | shadowfax ingest` a pipe rather than an
    integration.

    Findings are stored as ordinary events and turned back into alerts by a
    detector, so they obey the same invariant as everything else: alerts are a
    pure function of (an actor's events, policy), recomputed on every rescan.
    Writing alert rows directly would have been fewer lines and would have left
    rows that quietly disappeared at the next rescan of that actor.
    """
    findings = doc.get("findings")
    if isinstance(findings, list) and len(findings) > LIMITS.max_events_per_request:
        raise HTTPException(413, f"{len(findings):,} findings in one envelope; the limit is "
                                 f"{LIMITS.max_events_per_request:,} "
                                 f"(SHADOWFAX_MAX_EVENTS_PER_REQUEST) -- split the envelope")
    _charge_ingest(identity, len(findings) if isinstance(findings, list) else 1, response)
    try:
        envelope.validate(doc, detectors.NATIVE_CATEGORIES,
                          reserved_tools=frozenset({detectors.TOOL_NAME}))
    except envelope.EnvelopeError as err:
        # Reject the whole document rather than keeping the findings we happen
        # to like. A partially-accepted envelope hides an emitter's bug, and
        # whoever is writing the next emitter deserves to be told exactly which
        # field is wrong.
        raise HTTPException(400, f"invalid findings envelope: {err.describe()}")

    tool = doc["source"]["tool"]
    actor_id = envelope.actor_for(doc["subject"])
    _refuse_reserved_actor(actor_id)

    with db.get_conn() as conn:
        actor_types = dict(db.distinct_actors(conn))
        events = envelope.to_events(doc, actor_types)

        already = db.known_finding_ids(
            conn, tool, [e["metadata"]["finding"]["id"] for e in events], actor_id)
        fresh = [e for e in events if e["metadata"]["finding"]["id"] not in already]

        for event in fresh:
            db.insert_event(conn, event)
        alerts = _rescan_actor(conn, actor_id) if fresh else []
        conn.commit()

    if fresh:
        bus.publish({"type": "change", "reason": "findings", "actors": [actor_id]})

    return {
        "accepted": len(fresh),
        "skipped": len(already),
        "actor_id": actor_id,
        "envelope": envelope.summarise(doc),
        "alerts": _alerts_for(identity, alerts),
    }


@app.get("/events")
def list_events(actor_id: str | None = None, identity: dict = Depends(require_role("viewer"))):
    with db.get_conn() as conn:
        if actor_id:
            return db.get_events_for_actor(conn, actor_id)
        return db.get_all_events(conn)


# Alert endpoints

@app.get("/alerts")
def list_alerts(
    severity: list[str] | None = Query(None),
    actor_type: list[str] | None = Query(None),
    actor_id: str | None = None,
    category: list[str] | None = Query(None),
    search: str | None = None,
    since: str | None = None,
    until: str | None = None,
    limit: int = 500,
    suppressed: str = "hide",
    identity: dict = Depends(require_role("viewer")),
):
    # v0.42: muted alerts are left out unless asked for (?suppressed=include
    # or only); each row carries `suppressed_by`, the rule that mutes it.
    if suppressed not in db.SUPPRESSION_MODES:
        raise HTTPException(400, f"suppressed must be one of {', '.join(db.SUPPRESSION_MODES)}")
    with db.get_conn() as conn:
        alerts = db.query_alerts(conn, severity, actor_type, actor_id, category,
                                 search, since, until, limit, suppressed)
        counts = db.case_note_counts(conn, cases.CASE_ACTOR_ID, cases.NOTE)
    for a in alerts:
        a["note_count"] = counts.get(cases.subject_key("alert", a["id"]), 0)
    return alerts


@app.patch("/alerts/{alert_id}/state")
def update_alert_state(alert_id: str, update: AlertStateUpdate,
                       identity: dict = Depends(require_role("analyst"))):
    """Acknowledge, assign or annotate a single alert.

    State attaches to the alert's deterministic id and lives in its own table,
    so it persists across the rescans that rebuild the alert on every new event
    for that actor. `acknowledged_by` is taken from the signed-in analyst, not
    from the request body.
    """
    with db.get_conn() as conn:
        before = db.get_alert(conn, alert_id)
        if before is None:
            raise HTTPException(404, f"no alert with id '{alert_id}'")
        state = db.set_alert_state(
            conn,
            alert_id,
            acknowledged=update.acknowledged,
            acknowledged_by=identity["username"] if update.acknowledged else None,
            assigned_to=update.assigned_to,
            note=update.note,
        )
        # v0.35: who did what to the case, in the ledger beside the notes.
        changes = cases.describe_state_change(before, state)
        if changes:
            db.insert_event(conn, cases.update_event(
                "alert", alert_id, identity["username"], changes,
                _naive_utc_now().isoformat()))
        conn.commit()
    bus.publish({"type": "change", "reason": "alert_state", "alert_id": alert_id})
    return state


@app.get("/alerts/{alert_id}/explain")
def explain_alert(alert_id: str, identity: dict = Depends(require_role("viewer"))):
    """A natural-language explanation of one alert, for an analyst.

    Read-only: it assembles an evidence brief from the stored alert and its
    actor's events and asks the investigation assistant to describe it. It
    creates and changes nothing -- the assistant explains, it never decides.
    With no model configured the narrative is generated deterministically from
    the same brief.
    """
    with db.get_conn() as conn:
        alert = db.get_alert(conn, alert_id)
        if alert is None:
            raise HTTPException(404, f"no alert with id '{alert_id}'")
        events = db.get_events_for_actor(conn, alert["actor_id"])
    brief = assistant.build_alert_brief(alert, events)
    return assistant.explain(brief)


@app.get("/alerts/{alert_id}/second-opinion")
def second_opinion_alert(alert_id: str, identity: dict = Depends(require_role("viewer"))):
    """The case that one alert is harmless (v1.10): what points that way, what
    cuts against it, and how strong the case is. Read-only, like explain: it
    mutes, acknowledges and closes nothing. See second_opinion.py."""
    with db.get_conn() as conn:
        alert = db.get_alert(conn, alert_id)
        if alert is None:
            raise HTTPException(404, f"no alert with id '{alert_id}'")
        events = db.get_events_for_actor(conn, alert["actor_id"])
        policy = db.get_policy(conn) or DEFAULT_POLICY
        actor_alerts = db.query_alerts(conn, actor_id=alert["actor_id"], limit=100_000, suppressed="include")
        rules = db.list_suppressions(conn)
    incidents = correlate.correlate(actor_alerts, policy.get("correlation_window_minutes", 30),
                                    policy.get("attack_chain_min_stages", 3))
    declared = (permissions.resolve(alert["actor_id"], policy).profile is not None
                if alert.get("actor_type") == permissions.GOVERNED_ACTOR_TYPE else None)
    facts = second_opinion.facts(alert, events, actor_alerts, second_opinion.find_incident(alert, incidents),
                                 declared, rules)
    return assistant.second_opinion(assistant.build_alert_brief(alert, events), facts)


@app.get("/healthz")
def healthz():
    """Liveness, for a container runtime. Unauthenticated by necessity and
    deliberately uninteresting: a health check that needed a credential would be
    useless to an orchestrator, and one that reported internals would be a free
    reconnaissance endpoint. It says the process is up and which version is
    running -- nothing about the data, the users or the configuration."""
    return {"status": "ok", "service": APP_NAME, "version": VERSION}


@app.get("/stats")
def stats(identity: dict = Depends(require_role("viewer"))):
    with db.get_conn() as conn:
        # v0.42: counted, not loaded. The dashboard asks for this on every
        # change, and loading every event to count them grew with history.
        return {
            "alert_counts": db.alert_counts(conn),
            # v1.32: machine and human, for the top bar's split.
            "alert_origins": db.alert_origin_counts(conn),
            # v1.34: shown in the navigation's foot.
            "version": VERSION,
            "actor_count": len(db.distinct_actors(conn)),
            "event_count": db.event_count(conn),
            "muted_count": db.muted_count(conn),
        }


# Live stream

@app.post("/stream/ticket")
def stream_ticket(identity: dict = Depends(require_user)):
    """A single-use, 30-second ticket for opening the live stream (v0.17.1).

    Asked for with the session in a header, where it belongs. The ticket is
    what then goes in the stream's URL -- because the browser's EventSource
    cannot set headers -- and a URL is what access logs record. A logged ticket
    has already been spent by the connection that logged it. See tickets.py.
    """
    ticket = STREAM_TICKETS.issue(identity["id"], identity["session_fp"])
    return {"ticket": ticket, "expires_in": int(tickets.TTL_SECONDS)}


def _token_usable(session_fp: str) -> bool:
    with db.get_conn() as conn:
        return db.get_session_user(conn, session_fp) is not None


def _session_alive(session_fp: str) -> bool:
    # A must-change session is not a live one for streaming (v0.21): the bearer
    # path used to check only that the session existed.
    with db.get_conn() as conn:
        user = db.session_family_alive(conn, session_fp)
    return user is not None and _session_restriction(user) is None


@app.get("/stream")
async def stream(ticket: str | None = None, token: str | None = None,
                 authorization: str | None = Header(None)):
    """Server-Sent Events: a `change` event is pushed whenever alerts change,
    replacing the dashboard's poll loop.

    A browser opens it with `?ticket=` from `POST /stream/ticket`. Other clients
    may send `Authorization: Bearer` instead. Any signed-in user may stream;
    service API keys may not.

    `?token=` -- the session token itself in the URL -- was how the dashboard
    connected until v0.17.1. It is refused outright, with a message saying
    what to do instead, rather than kept working "for compatibility": every
    request that still used it would be another session token in a log.
    """
    if token is not None:
        raise HTTPException(401, "session tokens are not accepted in URLs, where "
                                 "access logs record them; get a single-use ticket "
                                 "from POST /stream/ticket and pass ?ticket=")
    session_fp = None
    if ticket is not None:
        grant = STREAM_TICKETS.redeem(ticket)
        if grant is not None:
            session_fp = grant.session_fp
    elif authorization and authorization.lower().startswith("bearer "):
        session_fp = auth.token_fingerprint(authorization[7:].strip())
        # The stream then follows the session through refreshes, but the token
        # that opens it has to be one that works now, not one already replaced.
        if not await asyncio.to_thread(_token_usable, session_fp):
            session_fp = None
    if session_fp is None or not await asyncio.to_thread(_session_alive, session_fp):
        raise HTTPException(status_code=401, detail="authentication required")

    queue = bus.subscribe()

    async def gen():
        try:
            # An immediate hello confirms the connection is open.
            yield "event: hello\ndata: {}\n\n"
            while True:
                try:
                    message = await asyncio.wait_for(queue.get(),
                                                     timeout=STREAM_KEEPALIVE_SECONDS)
                    if message is bus.SHUTDOWN:
                        # The server is stopping (v0.49). The dashboard
                        # reconnects by itself when it's back.
                        yield "event: goodbye\ndata: {\"reason\": \"server stopping\"}\n\n"
                        return
                    yield f"event: change\ndata: {json.dumps(message)}\n\n"
                except asyncio.TimeoutError:
                    # The stream outlives the moment it was authorised, so it
                    # re-checks: sign out (or let the session expire) and every
                    # stream that session opened ends at its next keepalive.
                    if not await asyncio.to_thread(_session_alive, session_fp):
                        yield "event: goodbye\ndata: {\"reason\": \"session ended\"}\n\n"
                        return
                    # A comment line keeps proxies and the browser from timing
                    # the idle connection out.
                    yield ": keepalive\n\n"
        finally:
            bus.unsubscribe(queue)

    return StreamingResponse(gen(), media_type="text/event-stream")


# Actor endpoints

@app.get("/actors")
def list_actors(identity: dict = Depends(require_role("viewer"))):
    with db.get_conn() as conn:
        actors = db.distinct_actors(conn)
        risk = db.actor_risk_scores(conn)
        out = []
        for actor_id, actor_type in actors:
            events = db.get_events_for_actor(conn, actor_id)
            r = risk.get(actor_id, EMPTY_RISK)
            out.append({
                "actor_id": actor_id,
                "actor_type": actor_type,
                "event_count": len(events),
                "risk_score": r["score"],
                "critical": r["critical"], "high": r["high"], "medium": r["medium"],
                "low": r["low"], "info": r["info"],
            })
        out.sort(key=lambda a: a["risk_score"], reverse=True)
        return out


@app.get("/actors/{actor_id}")
def actor_detail(actor_id: str, identity: dict = Depends(require_role("viewer"))):
    with db.get_conn() as conn:
        events = db.get_events_for_actor(conn, actor_id)
        if not events:
            raise HTTPException(404, f"no events for actor '{actor_id}'")
        # The timeline shows everything, muted alerts too, each marked.
        alerts = db.query_alerts(conn, actor_id=actor_id, limit=1000, suppressed="include")
        risk = db.actor_risk_scores(conn).get(actor_id, EMPTY_RISK)
        policy = db.get_policy(conn) or DEFAULT_POLICY
        return {"actor_id": actor_id, "events": events, "alerts": alerts, "risk": risk,
                "permissions": permissions.describe(actor_id, policy, detectors.session_of(events)),
                "manifest": manifest.describe(events, policy),
                # v1.6: Claude Code's settings and its skills and plugins.
                "settings": watchers.describe(events),
                "extensions": skill_scan.describe(events),
                "subject_report": subjects.report(actor_id, events, alerts)}


# The overview strip (v1.41)

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
OVERVIEW_BUILDING_BLOCKS = {"undeclared_agent"}      # context, as the table treats it


@app.get("/overview")
def overview(hours: int = Query(24, ge=1, le=24 * 14), identity: dict = Depends(require_role("viewer"))):
    """What the page's overview strip shows, whatever the table is filtered
    to: open alerts by hour and severity over the last `hours`, the agents with
    the most open alerts, the incidents, and the computers' AI inventory.
    Open means not acknowledged and not muted; building blocks are left out."""
    now = _naive_utc_now().replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
    start = now - timedelta(hours=hours)
    with db.get_conn() as conn:
        alerts = db.query_alerts(conn, limit=100_000)
        policy = db.get_policy(conn) or DEFAULT_POLICY
        inventory_events = db.events_of_types(conn, ["ai_inventory"], limit=2000)
    open_ = [a for a in alerts if not a.get("acknowledged") and a["category"] not in OVERVIEW_BUILDING_BLOCKS]
    buckets = [{"start": (start + timedelta(hours=i)).isoformat(), **{s: 0 for s in _SEV_RANK}} for i in range(hours)]
    for a in open_:
        try:
            ts = datetime.fromisoformat(str(a["timestamp"])[:19])
        except ValueError:
            continue
        i = int((ts - start).total_seconds() // 3600)
        if 0 <= i < hours and a["severity"] in _SEV_RANK:
            buckets[i][a["severity"]] += 1
    by_actor: dict[str, dict[str, Any]] = {}
    for a in open_:
        row = by_actor.setdefault(a["actor_id"], {"actor_id": a["actor_id"], "actor_type": a["actor_type"],
                                                   "open": 0, "worst": "info"})
        row["open"] += 1
        if _SEV_RANK.get(a["severity"], 4) < _SEV_RANK[row["worst"]]:
            row["worst"] = a["severity"]
    busiest = sorted(by_actor.values(), key=lambda r: (_SEV_RANK[r["worst"]], -r["open"], r["actor_id"]))[:5]
    incidents = correlate.correlate(alerts, policy.get("correlation_window_minutes", 30),
                                    policy.get("attack_chain_min_stages", 3))
    top = max(incidents, key=lambda i: (i.get("risk_score") or 0, i["end"]), default=None)
    hosts: dict[str, dict[str, Any]] = {}
    for e in inventory_events:                      # oldest first: the latest per computer wins
        meta = e.get("metadata") if isinstance(e.get("metadata"), dict) else {}
        hosts[str(meta.get("host") or e.get("target") or "?")] = meta
    ais = [ai for meta in hosts.values() for ai in (meta.get("ais") or []) if isinstance(ai, dict)]
    return {
        "hours": hours, "buckets": buckets,
        "open": {s: sum(1 for a in open_ if a["severity"] == s) for s in _SEV_RANK},
        "busiest": busiest,
        "incidents": {"count": len(incidents),
                      "worst": min((i["severity"] for i in incidents), key=lambda s: _SEV_RANK.get(s, 4), default=None),
                      "top": {k: top[k] for k in ("id", "actor_id", "severity", "risk_score", "summary")} if top else None},
        "computers": {
            "count": len(hosts),
            "unwatched": sum(1 for ai in ais if ai.get("can_act") and ai.get("watched") in ("not watched", "partly")),
            "hijacked": sum(1 for ai in ais if ai.get("stray") or ai.get("launchers")),
            "exposed": sum(len(m.get("exposed") or []) for m in hosts.values() if isinstance(m.get("exposed"), list)),
            "outdated": sum(len(m.get("outdated") or []) for m in hosts.values() if isinstance(m.get("outdated"), list)),
            # v1.44: Vite dev servers open to the network with CVE-2026-140097, or an unknown version.
            "devservers": sum(1 for m in hosts.values() if isinstance(m.get("devservers"), list)
                              for r in m["devservers"] if isinstance(r, dict) and (r.get("vulnerable") or not r.get("version"))),
            # v1.48: releases known to be malware installed, and Python startup hooks no package owns.
            "badpackages": sum(len(m.get("badpackages") or []) + len(m.get("startuphooks") or [])
                               for m in hosts.values() if isinstance(m.get("badpackages") or [], list)
                               and isinstance(m.get("startuphooks") or [], list)),
        },
    }


@app.get("/inventory")
def ai_inventory(identity: dict = Depends(require_role("viewer"))):
    """The AI agents and apps installed on each computer, as its connector
    last reported them (v1.38: shadowfax_agent.py discover), newest first."""
    with db.get_conn() as conn:
        events = db.events_of_types(conn, ["ai_inventory"], limit=2000)
    latest: dict[str, dict[str, Any]] = {}
    for e in events:                      # oldest first, so the last one per computer wins
        meta = e.get("metadata") if isinstance(e.get("metadata"), dict) else {}
        host = str(meta.get("host") or e.get("target") or "?")
        ais = [a for a in (meta.get("ais") or []) if isinstance(a, dict)] if isinstance(meta.get("ais"), list) else []
        # v1.40: and the MCP servers open to the network, the MCP tools with known holes.
        # v1.44: and the dev servers open to the network. v1.48: bad packages and startup hooks.
        risks = {k: [r for r in meta.get(k) or [] if isinstance(r, dict)][:20] if isinstance(meta.get(k), list) else []
                 for k in ("exposed", "outdated", "devservers", "badpackages", "startuphooks")}
        latest[host] = {"host": host, "platform": meta.get("platform"), "actor_id": e["actor_id"],
                        "reported_at": e["timestamp"], "ais": ais, **risks}
    return sorted(latest.values(), key=lambda r: r["reported_at"], reverse=True)


class ReportRequest(BaseModel):
    start: str = Field(max_length=10)
    end: str = Field(max_length=10)
    prepared_for: str = Field("", max_length=400)
    prepared_by: str = Field("", max_length=400)
    leave_out: list[str] = Field(default_factory=list, max_length=500)
    short: bool = False


def _build_report(conn: sqlite3.Connection, req: ReportRequest) -> dict[str, Any]:
    now = _naive_utc_now()
    try:
        start, end = report.period(req.start, req.end, now.date())
    except report.Refused as why:
        raise HTTPException(400, str(why)) from None
    since, before = start.isoformat(), (end + timedelta(days=1)).isoformat()
    events = [e for e in db.activity(conn, since, before) if not report.is_sample(e)]
    seen: dict[tuple[str, str], dict[str, Any]] = {}
    for e in events:
        r = seen.setdefault((e["actor_id"], e["actor_type"]), {"actor_id": e["actor_id"], "actor_type": e["actor_type"], "n": 0,
                                                               "first": e["timestamp"], "last": e["timestamp"]})
        r["n"] += 1
        r["last"] = e["timestamp"]
    real = {e["id"] for e in events}
    policy = db.get_policy(conn) or DEFAULT_POLICY
    held = [e for e in db.events_of_types(conn, [ask_first.EVENT_TYPE], since, limit=100_000) if e["timestamp"] < before]
    changes = [e for e in db.events_of_types(conn, list(report.CHANGE_TYPES), since, limit=100_000) if e["timestamp"] < before]
    oldest = next((e["timestamp"] for e in db.first_event_at(conn, len(SAMPLE_EVENTS)) if not report.is_sample(e)), None)
    return report.build(
        start=start, end=end, now=now, version=VERSION, calls=[c for c in db.tool_calls(conn, since, before) if c["id"] in real],
        seen=list(seen.values()), alerts=[a for a in db.query_alerts(conn, since=since, until=before, limit=1_000_000, suppressed="include")
                                          if a["event_id"] in real],
        held=held, updates=db.events_of_types(conn, [cases.UPDATE], since, limit=1_000_000), changes=changes,
        ledger=verify_ledger({}), archives=db.ledger_archives(conn), inventory=ai_inventory({}), first_event=oldest,
        profiles=None if not permissions.section(policy) else {a for (a, kind) in seen if kind == "ai_agent" and permissions.resolve(a, policy, a.split(":", 1)[0]).profile is not None},
        leave_out=req.leave_out, prepared_for=req.prepared_for, prepared_by=req.prepared_by, short=req.short)


@app.post("/report/preview")
def preview_report(req: ReportRequest, identity: dict = Depends(require_role("analyst"))):
    """The activity report for a period, worked out and not kept (v1.65)."""
    with db.get_conn() as conn:
        return _build_report(conn, req)


@app.post("/report")
def make_report(req: ReportRequest, identity: dict = Depends(require_role("analyst"))):
    """The same, given a number and written into the ledger with its main
    figures, so a copy that has been changed can be told from the real one."""
    with db.get_conn() as conn:
        doc = _build_report(conn, req)
        doc["number"] = report.number(doc)
        db.insert_event(conn, {
            "timestamp": doc["made_at"], "actor_id": cases.CASE_ACTOR_ID, "actor_type": cases.CASE_ACTOR_TYPE, "task": "reporting",
            "event_type": report.EVENT_TYPE, "target": f"report:{doc['number']}",
            "metadata": {"by": identity["username"], "number": doc["number"], "period": doc["period"], "prepared_for": doc["prepared_for"],
                         "figures": doc["figures"], "short": doc["short"], "left_out": [a for a in req.leave_out if a in doc["all_agents"]]}})
        conn.commit()
    bus.publish({"type": "change", "reason": "report"})
    return doc


@app.get("/reports")
def list_reports(identity: dict = Depends(require_role("viewer"))):
    """The reports that were saved, newest first, to check a copy against."""
    with db.get_conn() as conn:
        events = db.events_of_types(conn, [report.EVENT_TYPE], limit=200)
    return [{"at": e["timestamp"], **{k: (e.get("metadata") or {}).get(k) for k in ("number", "by", "period", "prepared_for", "figures", "left_out")}}
            for e in reversed(events)]


# Sessions, step by step (v1.68)

@app.get("/sessions")
def list_sessions(days: int = Query(7, ge=1, le=90), limit: int = Query(200, ge=1, le=500), identity: dict = Depends(require_role("viewer"))):
    """What each agent did, a session at a time, newest first, with the alerts
    it raised and what it used."""
    since = (_naive_utc_now() - timedelta(days=days)).isoformat()
    with db.get_conn() as conn:
        rows = db.session_rows(conn, since)
        alerts = db.query_alerts(conn, limit=100_000)
        policy = db.get_policy(conn) or DEFAULT_POLICY
    found = replay.sessions(rows, alerts, policy)
    known = [s["used"]["cost"] for s in found if s["used"] and s["used"]["cost"] is not None]
    return {"days": days, "count": len(found), "cost": round(sum(known), 6) if known else None, "prices_as_of": prices.AS_OF,
            "tokens": sum(s["used"]["tokens"]["total"] for s in found if s["used"]), "sessions": found[:limit]}


@app.get("/sessions/{session_id}")
def one_session(session_id: str, identity: dict = Depends(require_role("viewer"))):
    if not re.fullmatch(r"e\d{1,15}", session_id):
        raise HTTPException(404, "no such session")
    with db.get_conn() as conn:
        first = db.event_by_id(conn, int(session_id[1:]))
        if first is None or first["actor_type"] != replay.AGENT:
            raise HTTPException(404, "no such session")
        agent, at = replay.base(first["actor_id"], first["metadata"]), timeutil.parse(first["timestamp"])
        # A session is a day or two at most; the id is its first event in the list, and more may have come in since.
        near = db.agent_events_between(conn, agent, (at - timedelta(days=2)).isoformat(), (at + timedelta(days=4)).isoformat())
        events = next((g for g in replay.groups(near) if any(e["id"] == first["id"] for e in g)), [first])
        alerts = [a for who in {e["actor_id"] for e in events} for a in db.query_alerts(conn, actor_id=who, limit=5000, suppressed="include")]
        policy = db.get_policy(conn) or DEFAULT_POLICY
    return {**replay.steps(events, alerts, policy), "id": session_id}


@app.get("/subjects")
def list_subjects(identity: dict = Depends(require_role("viewer"))):
    """Everything other tools have reported findings about (v0.26), worst first,
    then most recently reported."""
    with db.get_conn() as conn:
        out = []
        for actor_id in db.actors_with_findings(conn):
            s = subjects.summary(actor_id, db.get_events_for_actor(conn, actor_id),
                                 db.query_alerts(conn, actor_id=actor_id, limit=5000))
            if s:
                out.append(s)
    out.sort(key=lambda s: s["last_reported"], reverse=True)
    out.sort(key=lambda s: subjects.SEVERITY_RANK.get(s["worst"], 99))
    return out


@app.get("/subjects/{actor_id:path}")
def subject_report(actor_id: str, identity: dict = Depends(require_role("viewer"))):
    """One subject's findings, grouped by the tool that reported them (v0.26).
    `actor_id` is the subject's Shadowfax id -- `file:sha256:...`,
    `host:10.0.0.9`, or an actor's own id -- and may contain slashes."""
    with db.get_conn() as conn:
        r = subjects.report(actor_id, db.get_events_for_actor(conn, actor_id),
                            db.query_alerts(conn, actor_id=actor_id, limit=5000))
    if r is None:
        raise HTTPException(404, f"no findings have been reported about '{actor_id}'")
    return r


@app.post("/agents/{agent_id}/manifest")
def post_manifest(agent_id: str, doc: dict[str, Any], response: Response,
                  identity: dict = Depends(allow_ingest)):
    """Record what an agent is configured with -- its tools and MCP servers --
    so Shadowfax can compare it with what the agent is allowed (v0.18).

    Posted by whatever starts the agent, ideally every time it does. Several
    shapes are accepted (see manifest.py); anything unrecognised rejects the
    whole manifest, because silently dropping a tool would report it absent.
    An unchanged manifest is acknowledged and not stored again.
    """
    if not agent_id.strip() or len(agent_id) > limits.FIELD_MAX_LENGTH["actor_id"]:
        raise HTTPException(422, "agent id must be 1-256 characters")
    _refuse_reserved_actor(agent_id)
    _charge_ingest(identity, 1, response)
    try:
        parsed = manifest.parse(doc)
    except manifest.ManifestError as err:
        raise HTTPException(400, f"invalid manifest — {err.describe()}")

    with db.get_conn() as conn:
        actor_type = dict(db.distinct_actors(conn)).get(agent_id, permissions.GOVERNED_ACTOR_TYPE)
        history = db.get_events_for_actor(conn, agent_id)
        previous = [e for e in history if e["event_type"] == manifest.EVENT_TYPE]
        latest_digest = ((previous[-1].get("metadata") or {}).get("digest")
                         if previous else None)
        # v0.37: a partial manifest (one MCP server's tools, from a proxy) is
        # folded into the previous one, so it can't erase the agent's other tools.
        parsed = manifest.merge(previous[-1] if previous else None, parsed)
        changed = (latest_digest != parsed.digest
                   # the same tools, now known to be the whole list
                   or (parsed.complete and bool(previous) and not manifest.is_complete(previous[-1])))
        alerts: list[dict[str, Any]] = []
        if changed:
            db.insert_event(conn, manifest.to_event(parsed, agent_id, actor_type))
            alerts = _rescan_after_ingest(conn, agent_id, identity)
        conn.commit()
        policy = db.get_policy(conn) or DEFAULT_POLICY
        resolution = permissions.resolve(agent_id, policy)

    if changed:
        bus.publish({"type": "change", "reason": "manifest", "actors": [agent_id]})
    assessed = manifest.assess(parsed.tools, resolution.profile)
    return {
        "agent_id": agent_id,
        "changed": changed,
        "digest": parsed.digest,
        "tools": len(parsed.tools),
        "mcp_servers": list(parsed.servers),
        "complete": parsed.complete,
        "profile": resolution.name,
        "excess": [t for t in assessed if t["severity"]],
        "alerts": _alerts_for(identity, [a for a in alerts if a["category"] in
                   ("excess_capability", "capability_drift", "undeclared_agent",
                    "tool_definition_changed", "prompt_injection", "tool_poisoned")]),
    }


@app.get("/agents/{agent_id}/profile-draft")
def agent_profile_draft(agent_id: str, identity: dict = Depends(require_role("analyst"))):
    """A first draft of a permission profile for this agent, from what it has
    actually done (v0.29) -- see profile_draft.py for why not from its manifest.
    Read-only: nothing is saved until an analyst puts it in the policy."""
    with db.get_conn() as conn:
        events = db.get_events_for_actor(conn, agent_id)
        policy = db.get_policy(conn) or DEFAULT_POLICY
    result = profile_draft.draft(agent_id, events, policy)
    if result is None:
        raise HTTPException(404, f"'{agent_id}' has made no tool calls and declared no "
                                 f"manifest, so there is nothing to draft from")
    return result


@app.get("/actors/{actor_id}/permissions")
def actor_permissions(
    actor_id: str,
    tool: str | None = Query(None, description="a tool the actor might call"),
    target: str | None = Query(None, description="a target the actor might touch"),
    actor_type: str = Query(permissions.GOVERNED_ACTOR_TYPE),
    identity: dict = Depends(require_role("viewer")),
):
    """The permission profile that governs an actor, and -- given a tool, a
    target, or both -- whether that action would be reported (v0.16).

    This is the detector's own judgement asked in advance, for writing a profile
    or for an agent runtime that wants to refuse before it acts. It deliberately
    does not 404 for an actor with no events: the most useful time to ask what a
    new agent may do is before it has done anything.
    """
    with db.get_conn() as conn:
        policy = db.get_policy(conn) or DEFAULT_POLICY
        # A Claude Code subagent (`<session>:<type>`) works under its session's
        # profile when it has none of its own (v0.47), once its events say so.
        session = detectors.session_of(db.get_events_for_actor(conn, actor_id)) if ":" in actor_id else None
    out = {"actor_id": actor_id, **permissions.describe(actor_id, policy, session)}
    if tool is not None or target is not None:
        out["check"] = {"tool": tool, "target": target,
                        **permissions.check(actor_id, policy, tool, target, actor_type, session)}
    return out


# Incident endpoints (correlation)

@app.get("/incidents")
def list_incidents(identity: dict = Depends(require_role("viewer"))):
    """Alerts correlated into incidents: a burst of one actor's alerts within
    the policy's correlation window. Computed on read from stored alerts."""
    with db.get_conn() as conn:
        policy = db.get_policy(conn) or DEFAULT_POLICY
        alerts = db.query_alerts(conn, limit=100_000)
        counts = db.case_note_counts(conn, cases.CASE_ACTOR_ID, cases.NOTE)
    window = policy.get("correlation_window_minutes", 30)
    chain_min = policy.get("attack_chain_min_stages", 3)
    incidents = correlate.correlate(alerts, window, chain_min)
    for i in incidents:
        i["note_count"] = counts.get(cases.subject_key("incident", i["id"]), 0)
    return incidents


# The agent map (v1.1)

@app.get("/agents/map")
def get_agent_map(hours: int | None = Query(None, ge=1, le=24 * 366,
                                            description="only hand-offs in the last this many hours"),
                  identity: dict = Depends(require_role("viewer"))):
    """Which agents handed work to which, with tainted hand-offs, secrets
    handed over and confused deputies marked. See agent_map.py."""
    since = None
    if hours is not None:
        since = (_naive_utc_now() - timedelta(hours=hours)).isoformat()
    with db.get_conn() as conn:
        events = db.events_of_types(conn, [handoff.HANDOFF, handoff.RECEIVED], since)
        actors = sorted({e["actor_id"] for e in events} | {str(e.get("target") or "") for e in events} - {""})
        alerts = [a for actor in actors for a in db.query_alerts(conn, actor_id=actor, limit=10_000)]
        risks = db.actor_risk_scores(conn)
    return agent_map.build(events, alerts, risks)


# Case notes (v0.35)

class NoteRequest(BaseModel):
    body: str = Field(max_length=cases.MAX_NOTE_CHARS * 2)


def _incident_and_members(conn, incident_id: str) -> tuple[dict | None, list[dict]]:
    policy = db.get_policy(conn) or DEFAULT_POLICY
    alerts = db.query_alerts(conn, limit=100_000)
    incidents = correlate.correlate(alerts, policy.get("correlation_window_minutes", 30),
                                    policy.get("attack_chain_min_stages", 3))
    incident = next((i for i in incidents if i["id"] == incident_id), None)
    if incident is None:
        return None, []
    by_id = {a["id"]: a for a in alerts}
    return incident, [by_id[aid] for aid in incident["alert_ids"] if aid in by_id]


def _check_subject_id(subject_id: str) -> None:
    if not cases.valid_subject_id(subject_id):
        raise HTTPException(404, "no such alert or incident")


def _add_note(kind: str, subject_id: str, req: NoteRequest, identity: dict) -> dict:
    body, problem = cases.clean_body(req.body)
    if problem:
        raise HTTPException(400, problem)
    with db.get_conn() as conn:
        if kind == "alert":
            if db.get_alert(conn, subject_id) is None:
                raise HTTPException(404, f"no alert with id '{subject_id}'")
        elif _incident_and_members(conn, subject_id)[0] is None:
            raise HTTPException(404, f"no incident with id '{subject_id}'")
        event = cases.note_event(kind, subject_id, identity["username"], body,
                                 _naive_utc_now().isoformat())
        event_id = db.insert_event(conn, event)
        conn.commit()
    bus.publish({"type": "change", "reason": "note", "subject": cases.subject_key(kind, subject_id)})
    return cases.timeline([{**event, "id": event_id}])[0]


@app.get("/alerts/{alert_id}/notes")
def alert_notes(alert_id: str, identity: dict = Depends(require_role("viewer"))):
    """The case timeline for one alert: notes and triage changes, oldest first.
    Readable even after the alert itself has been retired, because what people
    wrote about it is still part of the record."""
    _check_subject_id(alert_id)
    with db.get_conn() as conn:
        events = db.case_events(conn, cases.CASE_ACTOR_ID, [cases.subject_key("alert", alert_id)])
    return cases.timeline(events)


@app.post("/alerts/{alert_id}/notes")
def add_alert_note(alert_id: str, req: NoteRequest,
                   identity: dict = Depends(require_role("analyst"))):
    """Add a note to an alert. Append-only: a correction is a new note."""
    _check_subject_id(alert_id)
    return _add_note("alert", alert_id, req, identity)


@app.get("/incidents/{incident_id}/notes")
def incident_notes(incident_id: str, identity: dict = Depends(require_role("viewer"))):
    """An incident's case timeline: notes on the incident itself, plus the notes
    and triage changes on each of its alerts, labelled with the alert."""
    _check_subject_id(incident_id)
    with db.get_conn() as conn:
        incident, members = _incident_and_members(conn, incident_id)
        labels = {cases.subject_key("alert", a["id"]): f"{a['severity']} {a['category']}"
                  for a in members}
        targets = [cases.subject_key("incident", incident_id), *labels]
        events = db.case_events(conn, cases.CASE_ACTOR_ID, targets)
    if incident is None and not events:
        raise HTTPException(404, f"no incident with id '{incident_id}'")
    return cases.timeline(events, labels)


@app.post("/incidents/{incident_id}/notes")
def add_incident_note(incident_id: str, req: NoteRequest,
                      identity: dict = Depends(require_role("analyst"))):
    _check_subject_id(incident_id)
    return _add_note("incident", incident_id, req, identity)


# Suppression rules (v0.42). See suppress.py for what they are and aren't.

class SuppressionRequest(BaseModel):
    category: str = Field(..., max_length=64)
    actor: str = Field("*", max_length=suppress.MAX_PATTERN)
    target: str = Field("*", max_length=suppress.MAX_PATTERN)
    reason: str = Field("", max_length=2000)
    days: int = suppress.DEFAULT_DAYS


class SuppressionEnd(BaseModel):
    reason: str | None = Field(None, max_length=2000)


def _check_suppression(conn: sqlite3.Connection, req: SuppressionRequest) -> tuple[str, str, str]:
    category, actor, target = req.category.strip(), req.actor.strip(), req.target.strip()
    problems = suppress.validate(category, actor, target, req.reason, req.days,
                                 set(detectors.NATIVE_CATEGORIES) | db.known_categories(conn))
    if problems:
        raise HTTPException(400, {"message": "rule refused", "problems": problems})
    return category, actor, target


def _record_suppression(conn: sqlite3.Connection, action: str, rule: dict[str, Any], by: str,
                        **detail: Any) -> None:
    """Into the ledger: muting alerts changes what analysts see, and who did
    it, when and why is evidence."""
    db.insert_event(conn, {
        "timestamp": _naive_utc_now().isoformat(), "actor_id": cases.CASE_ACTOR_ID,
        "actor_type": cases.CASE_ACTOR_TYPE, "task": "alert_triage", "event_type": suppress.CHANGE_EVENT,
        "target": f"suppression:{rule['id']}",
        "metadata": {"action": action, "by": by, "rule": suppress.describe(rule),
                     "category": rule["category"], "actor": rule["actor"], "target": rule["target"],
                     "reason": rule["reason"], "expires_at": rule["expires_at"], **detail},
    })


@app.get("/suppressions")
def list_suppressions(identity: dict = Depends(require_role("viewer"))):
    """Every rule, active, ended or expired, with what each mutes right now."""
    with db.get_conn() as conn:
        return {"rules": db.list_suppressions(conn), "max_days": suppress.MAX_DAYS,
                "default_days": suppress.DEFAULT_DAYS, "never": suppress.NEVER}


@app.post("/suppressions/preview")
def preview_suppression(req: SuppressionRequest, identity: dict = Depends(require_role("analyst"))):
    """What a rule would mute, before it's made. Checks the rule the same way."""
    with db.get_conn() as conn:
        category, actor, target = _check_suppression(conn, req)
        return db.preview_suppression(conn, category, actor, target)


@app.post("/suppressions", status_code=201)
def create_suppression(req: SuppressionRequest, identity: dict = Depends(require_role("analyst"))):
    now = _naive_utc_now()
    with db.get_conn() as conn:
        category, actor, target = _check_suppression(conn, req)
        rule = db.create_suppression(
            conn, category=category, actor=actor, target=target, reason=req.reason.strip(),
            created_by=identity["username"], created_at=now.isoformat(),
            expires_at=(now + timedelta(days=req.days)).isoformat())
        preview = db.preview_suppression(conn, category, actor, target)
        _record_suppression(conn, "created", rule, identity["username"], days=req.days,
                            muting=preview["total"])
        conn.commit()
    bus.publish({"type": "change", "reason": "suppression"})
    return {**rule, "muting": preview}


@app.post("/suppressions/{rule_id}/end")
def end_suppression(rule_id: int, req: SuppressionEnd | None = None,
                    identity: dict = Depends(require_role("analyst"))):
    """End a rule early. Its alerts come back straight away; the rule is kept."""
    with db.get_conn() as conn:
        rule = db.get_suppression(conn, rule_id)
        if rule is None:
            raise HTTPException(404, f"no rule {rule_id}")
        if rule["ended_at"]:
            raise HTTPException(409, f"rule {rule_id} already ended")
        reason = (req.reason or "").strip() if req else ""
        db.end_suppression(conn, rule_id, identity["username"], reason or None)
        _record_suppression(conn, "ended", rule, identity["username"], end_reason=reason or None)
        conn.commit()
        rule = db.get_suppression(conn, rule_id)
    bus.publish({"type": "change", "reason": "suppression"})
    return rule


@app.get("/incidents/{incident_id}")
def incident_detail(incident_id: str, identity: dict = Depends(require_role("viewer"))):
    with db.get_conn() as conn:
        policy = db.get_policy(conn) or DEFAULT_POLICY
        alerts = db.query_alerts(conn, limit=100_000)
    window = policy.get("correlation_window_minutes", 30)
    chain_min = policy.get("attack_chain_min_stages", 3)
    incidents = correlate.correlate(alerts, window, chain_min)
    incident = next((i for i in incidents if i["id"] == incident_id), None)
    if incident is None:
        raise HTTPException(404, f"no incident with id '{incident_id}'")
    by_id = {a["id"]: a for a in alerts}
    members = [by_id[aid] for aid in incident["alert_ids"] if aid in by_id]
    return {**incident, "alerts": members, "report": correlate.render_report(incident, by_id)}


@app.get("/incidents/{incident_id}/explain")
def explain_incident(incident_id: str, identity: dict = Depends(require_role("viewer"))):
    """A natural-language threat summary of one correlated incident.

    Read-only, like /alerts/{id}/explain: correlation and detection have already
    decided the facts; the assistant only turns the incident's evidence brief
    into prose. Falls back to a deterministic narrative when no model is set.
    """
    with db.get_conn() as conn:
        policy = db.get_policy(conn) or DEFAULT_POLICY
        alerts = db.query_alerts(conn, limit=100_000)
    window = policy.get("correlation_window_minutes", 30)
    chain_min = policy.get("attack_chain_min_stages", 3)
    incidents = correlate.correlate(alerts, window, chain_min)
    incident = next((i for i in incidents if i["id"] == incident_id), None)
    if incident is None:
        raise HTTPException(404, f"no incident with id '{incident_id}'")
    by_id = {a["id"]: a for a in alerts}
    members = [by_id[aid] for aid in incident["alert_ids"] if aid in by_id]
    brief = assistant.build_incident_brief(incident, members)
    return assistant.explain(brief)


@app.post("/search")
def nl_search(req: SearchRequest, identity: dict = Depends(require_role("viewer"))):
    """Natural-language alert search (v0.5.2). The assistant *translates* the
    plain-English query into a Shadowfax alert filter; every proposed value is
    validated against known enums, then the deterministic `query_alerts` runs
    it. Read-only: it creates nothing and decides nothing -- it only chooses
    which existing alerts to show, and returns how it read the query so the
    analyst can see and adjust it."""
    with db.get_conn() as conn:
        categories = db.distinct_alert_categories(conn)
        translated = assistant.translate_query(req.query, categories)
        f = translated["filters"]
        alerts = db.query_alerts(
            conn,
            severity=f.get("severity"),
            actor_type=f.get("actor_type"),
            actor_id=f.get("actor_id"),
            category=f.get("category"),
            search=f.get("search"),
            since=f.get("since"),
            until=f.get("until"),
        )
    return {**translated, "count": len(alerts), "alerts": alerts}


@app.get("/digest")
def triage_digest(limit: int = digest_mod.DEFAULT_LIMIT, narrative: bool = True,
                  identity: dict = Depends(require_role("viewer"))):
    """The triage queue (v0.8): the open incidents that most need an analyst.

    Read-only. The ranking is computed deterministically by `digest.py` from
    facts already on record -- severity, completed attack chains, unacknowledged
    volume, age -- and every item carries the reasons behind its position. The
    assistant may add a covering narrative, but it cannot re-order the queue and
    nothing here acknowledges, closes or acts on anything: an incident leaves the
    digest only when a human acknowledges its alerts.
    """
    with db.get_conn() as conn:
        policy = db.get_policy(conn) or DEFAULT_POLICY
        alerts = db.query_alerts(conn, limit=100_000)
    window = policy.get("correlation_window_minutes", 30)
    chain_min = policy.get("attack_chain_min_stages", 3)
    incidents = correlate.correlate(alerts, window, chain_min)
    by_id = {a["id"]: a for a in alerts}
    result = digest_mod.build_digest(incidents, by_id, limit=limit)
    result["text"] = digest_mod.render_digest(result)
    if narrative:
        explained = assistant.explain(assistant.build_digest_brief(result))
        result["narrative"] = explained.get("narrative")
        result["source"] = explained.get("source")
    return result


def allow_integrity_check(identity: dict[str, Any] = Depends(_identity)) -> dict[str, Any]:
    """Any signed-in user, or any API key (v0.34). Checking the ledger and
    copying its head somewhere else are jobs for a schedule, and a scheduled
    job can't keep a session going now that tokens rotate. Neither endpoint
    shows any event's content."""
    if identity["kind"] == "service":
        return identity
    return require_role("viewer")(require_user(identity))


@app.get("/ledger/verify")
def verify_ledger(identity: dict = Depends(allow_integrity_check)):
    """Verify the tamper-evident event ledger (v0.9).

    Recomputes the hash chain over every stored event in insertion order and
    compares it with the stored links and the recorded head. Reports the *first*
    position where they diverge, so a break is located rather than merely
    announced. Read-only, and safe to run on a schedule.
    """
    with db.get_conn() as conn:
        entries = db.ledger_entries(conn)
        head = db.get_ledger_head(conn)
        archived, start = db.ledger_checkpoint(conn)
        archives = db.ledger_archives(conn)
    report = ledger.verify_chain(entries, head["entry_count"], head["head_hash"],
                                 start_hash=start, start_count=archived)
    report["summary"] = ledger.describe(report)
    report["recorded_head"] = head
    # v0.41: where the entries no longer stored went. `archive.py verify`
    # checks the files themselves against these hashes.
    report["archives"] = [{k: a[k] for k in ("archived_at", "cutoff", "events", "start_count", "end_count",
                                             "end_hash", "file_name", "file_sha256")} for a in archives]
    return report


@app.get("/ledger/head")
def ledger_head(at: int | None = Query(None, ge=0),
                identity: dict = Depends(allow_integrity_check)):
    """The ledger's current head hash and entry count.

    Export this somewhere outside the database's own trust boundary -- a log
    server, a signed commit, a colleague's inbox. Anchoring the head off-box is
    what turns "we can tell it changed" into something a third party can check.

    `?at=N` (v0.34) gives the head as it was when the ledger had N entries, so
    a copy saved earlier can be checked: if the hash differs, history before
    that point has been rewritten -- even if the rewriter recomputed the whole
    chain so that `/ledger/verify` passes.
    """
    with db.get_conn() as conn:
        head = db.get_ledger_head(conn)
        if at is None:
            return head
        if at > head["entry_count"]:
            raise HTTPException(404, f"the ledger has {head['entry_count']} entries, not {at}")
        try:
            return {"entry_count": at, "head_hash": db.ledger_hash_at(conn, at)}
        except db.ArchivedPosition as exc:
            raise HTTPException(410, f"entry {at} has been archived, into {exc}; "
                                     f"check it there with archive.py verify")


@app.get("/assistant/status")
def assistant_status(identity: dict = Depends(require_role("viewer"))):
    """Whether explanations come from a model or the deterministic fallback, so
    the dashboard can label them honestly."""
    return assistant.status()


# Policy endpoints

@app.get("/attack")
def attack_registry(identity: dict = Depends(require_role("viewer"))):
    """The shared MITRE ATT&CK technique registry (id -> name, tactic, url).
    Alerts reference these ids; this is where the metadata lives."""
    return attack.registry()


@app.get("/policy")
def get_policy(identity: dict = Depends(require_role("viewer"))):
    with db.get_conn() as conn:
        return db.get_policy(conn) or DEFAULT_POLICY


def _switched_off(old: Any, new: Any, where: str = "") -> list[str]:
    """The parts of a policy that looked for something and no longer do:
    gone, emptied, or `enabled` turned off."""
    out = []
    for key, was in old.items():
        now, name = new.get(key) if isinstance(new, dict) else None, f"{where}{key}"
        if key == "enabled":
            if was is True and now is not True:
                out.append(where.rstrip(".") or name)
        elif was not in (None, "", [], {}, 0, False) and now in (None, "", [], {}):
            out.append(name)
        elif isinstance(was, dict) and isinstance(now, dict) and where.count(".") < 2:
            out += _switched_off(was, now, name + ".")
    return sorted(set(out))


@app.put("/policy")
def update_policy(policy: dict[str, Any], request: Request, identity: dict = Depends(require_role("analyst"))):
    # Refused before it is stored, not after: a malformed permission profile
    # does not fail loudly when it runs, it quietly grants more than it says.
    problems = permissions.validate(policy) + memory.validate(policy) + secret_scan.validate(policy)
    if not set(policy) & set(DEFAULT_POLICY):
        # v1.55: `{}` was accepted, and switched most detectors off.
        problems.append("it has none of the policy's sections, so saving it would switch the detectors off; "
                        "send the whole policy (GET /policy) with your change in it")
    if problems:
        raise HTTPException(400, {"message": "policy refused", "problems": problems})
    with db.get_conn() as conn:
        # v1.55: who changed it, and what it no longer looks for, goes in the
        # ledger. Without that, a stolen session could blind Shadowfax and
        # leave nothing behind.
        before = db.get_policy(conn)
        if before != policy:
            _record_auth_event(conn, "policy_changed", identity.get("username") or "?",
                               request.client.host if request.client else "?", datetime.now(timezone.utc).replace(tzinfo=None),
                               changed=sorted(k for k in set(before) | set(policy) if before.get(k) != policy.get(k))[:60],
                               switched_off=_switched_off(before, policy)[:60])
        db.set_policy(conn, policy)
        _rescan_all(conn)
        conn.commit()
    bus.publish({"type": "change", "reason": "policy"})
    return {"status": "policy updated, all actors rescanned"}


# Administrative endpoints

@app.post("/reset")
def reset(identity: dict = Depends(require_role("admin"))):
    _forget_scans()
    with db.get_conn() as conn:
        db.wipe_all(conn)
        db.set_policy(conn, DEFAULT_POLICY)
        # Sample events get new ids, so their alerts get new ids too: without
        # this, every reset would replay the whole demo history into the SIEM.
        _forward_hold.on = True
        try:
            _load_events(conn, SAMPLE_EVENTS)
        finally:
            _forward_hold.on = False
        for dest in FORWARD.destinations:
            db.forward_enqueue(conn, [r[0] for r in conn.execute("SELECT id FROM alerts")],
                               dest.name, "baseline")
        conn.commit()
    bus.publish({"type": "change", "reason": "reset"})
    return {"status": "reset to bundled sample data"}


# Two-factor sign-in (v0.25)

def _second_factor(conn: sqlite3.Connection, user: dict, req: "LoginRequest", reserved: int,
                   source: str, now: datetime) -> tuple[bool, dict, str]:
    """Check the second factor once the password is known to be right.

    With no code at all the reply asks for one and the reserved failure is
    withdrawn -- the password was right, nothing has failed yet. A wrong code
    is an ordinary failure: throttled, counted towards lockout, recorded. The
    check runs under the write lock and re-reads the last accepted step, so
    two requests racing with the same code cannot both get in.
    """
    if not req.totp_code and not req.recovery_code:
        db.withdraw_login_attempt(conn, reserved)
        conn.commit()
        raise HTTPException(401, {"message": "enter the code from your authenticator app",
                                  "mfa_required": True})
    conn.execute("BEGIN IMMEDIATE")
    fresh = db.get_user_by_username(conn, user["username"])
    if req.recovery_code:
        left = db.use_recovery_code(conn, fresh["id"], totp.recovery_fingerprint(req.recovery_code))
        conn.commit()
        if left is None:
            return False, {"context": "recovery_code"}, "invalid recovery code"
        _record_auth_event(conn, "recovery_code_used", user["username"], source, now,
                           remaining=left)
        return True, {}, ""
    step = totp.verify(fresh["totp_secret"], req.totp_code, last_step=fresh["totp_last_step"])
    if step is None:
        conn.commit()
        return False, {"context": "totp"}, "invalid code"
    db.set_totp_last_step(conn, fresh["id"], step)
    conn.commit()
    return True, {}, ""


# Authentication endpoints

@app.get("/demo")
def demo_status():
    """Whether this server is a public demo, and when its data next resets.
    Unauthenticated, because the sign-in page asks before anyone has signed
    in. Says nothing a visitor couldn't see on the page anyway."""
    if not public_demo.ENABLED:
        return {"enabled": False}
    return public_demo.STATE.as_dict()


@app.post("/auth/visitor")
def visitor_session(request: Request, response: Response):
    """A session for the shared, read-only visitor account (v0.44). Only in
    demo mode; elsewhere this endpoint doesn't exist."""
    if not public_demo.ENABLED:
        raise HTTPException(404, "Not Found")
    with db.get_conn() as conn:
        user = db.get_user_by_username(conn, public_demo.VISITOR)
        if user is None or user["role"] != "viewer":
            raise HTTPException(503, "the demo isn't ready yet")
        token, given = _new_token(request, response)
        issued = datetime.now(timezone.utc)
        expires = issued + timedelta(hours=SESSION_TTL_HOURS)
        token_expires = _token_expiry(issued, expires)
        db.create_session(conn, auth.token_fingerprint(token), user["id"], expires.isoformat(),
                          token_expires.isoformat())
        db.trim_sessions(conn, user["id"], public_demo.MAX_VISITOR_SESSIONS)
        conn.commit()
    return {**given,
            "user": {"username": user["username"], "role": "viewer", "must_change_password": False,
                     "totp_enabled": False, "must_enrol_2fa": False},
            "expires_at": expires.isoformat(), **_token_timing(issued, token_expires)}


@app.post("/auth/login")
def login(req: LoginRequest, request: Request, response: Response):
    """Sign in, subject to backoff and lockout (v0.10).

    The order below is deliberate. The throttle is consulted *before* the
    username is looked up, and a failure is recorded whether or not the account
    exists, so a caller cannot tell real usernames from imaginary ones by how
    the endpoint behaves. When there is no such user, `auth.dummy_verify` does
    the same argon2 work a real check would, closing the timing side channel
    that a straight early return leaves open.

    Every refusal is recorded, and the security-relevant ones are written into
    Shadowfax's own hash-chained ledger -- see `_record_auth_event`.
    """
    source = _client_source(request)
    now = _naive_utc_now()
    window_start = now - timedelta(minutes=LOGIN_THROTTLE.window_minutes)

    with db.get_conn() as conn:
        # Read the counts and reserve this attempt under one write lock (v0.21).
        # The check used to read failures, then spend ~0.1s hashing, then
        # write: forty concurrent guesses all read "0 failures" and all got a
        # real password check against a policy of five. Now each attempt is
        # counted -- as a failure, until proven otherwise -- before the slow
        # part, so concurrent guesses see each other.
        conn.execute("BEGIN IMMEDIATE")
        failures = db.recent_login_failures(conn, req.username, source, window_start)
        # Two scopes: this username from this source, and this source across
        # every username it has tried. The second is what stops spraying, where
        # no single scope ever reaches its own threshold.
        source_failures = db.recent_source_failures(conn, source, window_start)
        decision = throttle.strictest(
            throttle.evaluate(failures, now, LOGIN_THROTTLE),
            throttle.evaluate(source_failures, now, LOGIN_THROTTLE.for_source()),
        )

        if not decision.allowed:
            # Refused before any credential work: a locked-out caller costs us
            # a cheap index read, not a 200,000-round key derivation. That is
            # the difference between a throttle and a self-inflicted DoS, and
            # it is also why the refusal is not recorded as another row --
            # a flood must not be able to grow our own tables.
            conn.commit()
            raise HTTPException(
                429, decision.message(),
                headers={"Retry-After": str(decision.retry_after_seconds)},
            )

        reserved = db.record_login_attempt(conn, req.username, source, "failure", now)
        conn.commit()

        user = db.get_user_by_username(conn, req.username)
        if user is None:
            ok = auth.dummy_verify(req.password)
        else:
            ok = auth.verify_password(req.password, user["salt"], user["password_hash"])
        failure_context: dict[str, Any] = {}
        refusal = "invalid username or password"

        if ok and user["disabled"]:
            # The right password for a switched-off account (v0.24). Saying so
            # tells nothing to anyone who does not already hold the password,
            # and the owner deserves a better answer than "wrong password".
            # The reserved failure stands, so it is throttled like any other
            # refusal, and the attempt is evidence: a disabled account being
            # used is often the reason it was disabled.
            _record_auth_event(conn, "auth_disabled_account", req.username, source, now)
            conn.commit()
            raise HTTPException(403, "this account is disabled; ask an administrator")

        if ok and user["totp_enabled"]:
            ok, failure_context, refusal = _second_factor(conn, user, req, reserved, source, now)

        if not ok:
            _record_auth_event(conn, "auth_failure", req.username, source, now,
                               **failure_context)

            # Re-evaluate including the failure just recorded, so the lockout
            # event is emitted exactly once -- at the attempt that trips it,
            # not on every refused attempt afterwards.
            after = throttle.strictest(
                throttle.evaluate(failures + [now], now, LOGIN_THROTTLE),
                throttle.evaluate(source_failures + [now], now,
                                  LOGIN_THROTTLE.for_source()),
            )
            if after.locked:
                _record_auth_event(conn, "auth_lockout", req.username, source, now,
                                   locked_for_seconds=after.retry_after_seconds,
                                   failures=after.failures)
                # Rare and bounded, so a good moment to take out the rubbish
                # without putting a DELETE on every failed sign-in.
                db.prune_login_attempts(
                    conn, now - timedelta(hours=LOGIN_ATTEMPT_RETENTION_HOURS))
            conn.commit()
            # One message for both branches. "Invalid username or password" is
            # the whole point: naming which half was wrong is a free gift to
            # anyone enumerating accounts. (A wrong second factor says so: by
            # then the caller has shown it holds the password.)
            raise HTTPException(401, refusal)

        # v0.33: the one moment we hold the plain password, so the moment to
        # move a pre-v0.33 PBKDF2 hash (or argon2 with older settings) onto
        # today's argon2id. Nobody has to reset anything.
        if auth.needs_rehash(user["password_hash"]):
            new_hash, new_salt = auth.hash_password(req.password)
            db.upgrade_password_hash(conn, user["id"], new_hash, new_salt)

        token, given = _new_token(request, response)
        issued = datetime.now(timezone.utc)
        expires = issued + timedelta(hours=SESSION_TTL_HOURS)
        token_expires = _token_expiry(issued, expires)
        db.create_session(conn, auth.token_fingerprint(token), user["id"], expires.isoformat(),
                          token_expires.isoformat())
        db.record_login_attempt(conn, req.username, source, "success", now)
        # A successful sign-in clears the scope's failures, so a user who
        # mistypes twice and then gets it right carries nothing forward.
        db.clear_login_failures(conn, req.username, source)
        db.prune_login_attempts(conn, now - timedelta(hours=LOGIN_ATTEMPT_RETENTION_HOURS))
        conn.commit()

    return {
        **given,
        "user": {"username": user["username"], "role": user["role"],
                 "must_change_password": bool(user.get("must_change_password")),
                 "totp_enabled": bool(user.get("totp_enabled")),
                 "must_enrol_2fa": _needs_2fa_enrolment(user)},
        "expires_at": expires.isoformat(),
        **_token_timing(issued, token_expires),
    }


def _token_expiry(issued: datetime, session_ends: datetime) -> datetime:
    return min(issued + timedelta(minutes=SESSION_IDLE_MINUTES), session_ends)


def _token_timing(issued: datetime, token_expires: datetime) -> dict[str, Any]:
    """When this token dies, and when a client should swap it: a third of the
    way through, so a missed refresh or two still leaves time."""
    life = max(1, int((token_expires - issued).total_seconds()))
    return {"token_expires_at": token_expires.isoformat(),
            "refresh_after_seconds": max(1, life // 3)}


@app.post("/auth/refresh")
def refresh_session(request: Request):
    """Swap a session token for a new one (v0.33).

    The old token keeps working for SESSION_GRACE_SECONDS, so requests already
    on their way don't fail, and then it is dead. Refreshing a token that was
    already swapped is the signature of a stolen copy: either the thief or the
    owner refreshed first, and now the other one is trying. There is no way to
    tell which is which, so the whole session is ended -- both lose it, the
    owner signs in again, the thief can't -- and `session_token_reuse` is
    raised. A second refresh within the grace period is treated as a
    double-click (409), not an attack.
    """
    old = _caller_token(request)
    if not old:
        raise HTTPException(401, "authentication required", headers={"WWW-Authenticate": "Bearer"})
    old_fp = auth.token_fingerprint(old)
    now = datetime.now(timezone.utc)
    with db.get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = db.get_session_row(conn, old_fp)
        state = db.token_state(row, now) if row is not None else "unknown"
        if row is not None and row["disabled"]:
            state = "disabled"
        if state == "grace":
            conn.commit()
            raise HTTPException(409, "this token was already refreshed; use the newer one")
        if state == "replaced":
            db.delete_session_family(conn, row["family"])
            superseded = datetime.fromisoformat(row["superseded_at"])
            if superseded.tzinfo is None:
                superseded = superseded.replace(tzinfo=timezone.utc)
            _record_auth_event(conn, "session_token_reuse", row["username"],
                               _client_source(request), _naive_utc_now(),
                               replaced_seconds_ago=int((now - superseded).total_seconds()),
                               session=row["family"][:8])
            conn.commit()
            raise HTTPException(401, "session ended: this token had already been replaced, "
                                     "so a copy of it may be in someone else's hands. "
                                     "Sign in again.")
        if state != "live":
            if row is not None and state in ("ended", "idle"):
                db.delete_session_family(conn, row["family"])
            conn.commit()
            raise HTTPException(401, "session expired; sign in again",
                                headers={"WWW-Authenticate": "Bearer"})
        fresh = auth.new_session_token()
        if _bearer(request) is not None:
            token, given = fresh, {"token": fresh}
        else:
            # The cookie stays as it is: it can't be swapped at the same
            # moment as the half every open tab holds.
            token = f"{request.cookies[_session_cookie(request)[0]]}.{fresh}"
            given = {"page_token": fresh}
        session_ends = datetime.fromisoformat(row["expires_at"])
        if session_ends.tzinfo is None:
            session_ends = session_ends.replace(tzinfo=timezone.utc)
        token_expires = _token_expiry(now, session_ends)
        db.rotate_session(conn, row, auth.token_fingerprint(token), token_expires.isoformat())
        conn.commit()
    return {**given, "expires_at": session_ends.isoformat(),
            **_token_timing(now, token_expires)}


@app.get("/auth/lockouts")
def list_lockouts(identity: dict = Depends(require_role("admin"))):
    """Scopes currently locked out, and those partway there.

    Read-only. The throttle decides what "locked" means here exactly as it does
    on the sign-in path -- one implementation of the rule, so this view cannot
    drift from the behaviour it describes.
    """
    now = _naive_utc_now()
    window_start = now - timedelta(minutes=LOGIN_THROTTLE.window_minutes)
    out = []
    with db.get_conn() as conn:
        for scope in db.login_failure_scopes(conn, window_start):
            decision = throttle.evaluate(scope["failures"], now, LOGIN_THROTTLE)
            out.append({
                "username": scope["username"],
                "source": scope["source"],
                "failures": len(scope["failures"]),
                "locked": decision.locked,
                "locked_until": decision.locked_until.isoformat() if decision.locked_until else None,
                "retry_after_seconds": decision.retry_after_seconds if not decision.allowed else 0,
                "last_failure": max(scope["failures"]).isoformat() if scope["failures"] else None,
            })
    out.sort(key=lambda s: (not s["locked"], -s["failures"]))
    return {
        "now": now.isoformat(),
        "settings": {
            "window_minutes": LOGIN_THROTTLE.window_minutes,
            "max_failures": LOGIN_THROTTLE.max_failures,
            "lockout_minutes": LOGIN_THROTTLE.lockout_minutes,
            "backoff_after": LOGIN_THROTTLE.backoff_after,
        },
        "scopes": out,
    }


@app.delete("/auth/lockouts/{username}")
def clear_lockout(username: str, identity: dict = Depends(require_role("admin"))):
    """Release a locked-out user (admin only).

    Lockouts expire on their own, so this is for the case where a colleague is
    locked out and needs back in now. It is an explicit, attributable action
    rather than a side effect of something else -- and it is written into the
    ledger, because "the lockout went away" is exactly the kind of event whose
    absence from an audit trail would be suspicious.
    """
    now = _naive_utc_now()
    with db.get_conn() as conn:
        cleared = db.clear_login_failures(conn, username)
        if cleared:
            _record_auth_event(conn, "auth_lockout_cleared", username, "admin", now,
                               cleared_by=identity["username"], cleared=cleared)
        conn.commit()
    return {"username": username, "cleared_failures": cleared}


@app.post("/auth/logout")
def logout(request: Request, response: Response, identity: dict = Depends(require_session)):
    with db.get_conn() as conn:
        db.delete_session(conn, identity["session_fp"])
        conn.commit()
    if _bearer(request) is None:
        name, secure = _session_cookie(request)
        response.delete_cookie(name, path="/", httponly=True, secure=secure, samesite="strict")
    return {"status": "logged out"}


@app.get("/auth/me")
def whoami(identity: dict = Depends(require_session)):
    with db.get_conn() as conn:
        user = db.get_user_by_username(conn, identity["username"])
    return {"username": identity["username"], "role": identity["role"],
            "must_change_password": bool(identity.get("must_change_password")),
            "totp_enabled": bool(user and user["totp_enabled"]),
            "must_enrol_2fa": bool(user) and _needs_2fa_enrolment(user)}


class TotpSetupRequest(BaseModel):
    current_password: str = Field(max_length=1024)


class TotpConfirmRequest(BaseModel):
    code: str = Field(max_length=16)


class TotpDisableRequest(BaseModel):
    current_password: str = Field(max_length=1024)
    code: str | None = Field(default=None, max_length=16)
    recovery_code: str | None = Field(default=None, max_length=32)


def _check_current_password(conn: sqlite3.Connection, username: str, password: str,
                            source: str, now: datetime, context: str) -> dict:
    """The current password, through the sign-in throttle (v0.25; the same
    steps as POST /auth/password). A stolen session must not be enough to turn
    two-factor on with the thief's phone, or off."""
    window_start = now - timedelta(minutes=LOGIN_THROTTLE.window_minutes)
    conn.execute("BEGIN IMMEDIATE")
    decision = throttle.evaluate(db.recent_login_failures(conn, username, source, window_start),
                                 now, LOGIN_THROTTLE)
    if not decision.allowed:
        conn.commit()
        raise HTTPException(429, decision.message(),
                            headers={"Retry-After": str(decision.retry_after_seconds)})
    reserved = db.record_login_attempt(conn, username, source, "failure", now)
    conn.commit()
    user = db.get_user_by_username(conn, username)
    if user is None or not auth.verify_password(password, user["salt"], user["password_hash"]):
        _record_auth_event(conn, "auth_failure", username, source, now, context=context)
        conn.commit()
        raise HTTPException(401, "current password is incorrect")
    # Only this attempt is withdrawn, not the scope's history: a right password
    # followed by a wrong code must still count, or this endpoint would be a way
    # to guess codes without ever being throttled.
    db.withdraw_login_attempt(conn, reserved)
    conn.commit()
    return user


@app.get("/auth/totp")
def totp_status(identity: dict = Depends(require_enrolling)):
    with db.get_conn() as conn:
        user = db.get_user_by_username(conn, identity["username"])
        left = db.recovery_codes_left(conn, user["id"]) if user["totp_enabled"] else 0
    return {"enabled": bool(user["totp_enabled"]), "recovery_codes_left": left,
            "pending": bool(user["totp_pending_secret"]),
            "required": REQUIRE_ADMIN_2FA and user["role"] == "admin"}


@app.post("/auth/totp/setup")
def totp_setup(req: TotpSetupRequest, request: Request,
               identity: dict = Depends(require_enrolling)):
    """Start turning two-factor on (v0.25). Returns a new secret and the
    otpauth:// URI an authenticator app reads from a QR code. Nothing changes
    for sign-in until a code from the app confirms it (POST /auth/totp/confirm),
    so a mistyped secret cannot lock anyone out."""
    _refuse_shared_visitor(identity)
    source, now = _client_source(request), _naive_utc_now()
    with db.get_conn() as conn:
        user = _check_current_password(conn, identity["username"], req.current_password,
                                       source, now, "totp_setup")
        if user["totp_enabled"]:
            raise HTTPException(409, "two-factor is already on; turn it off first to "
                                     "move it to another device")
        secret = totp.new_secret()
        db.set_totp_pending(conn, user["id"], secret)
        conn.commit()
    return {"secret": secret, "uri": totp.provisioning_uri(secret, identity["username"]),
            "digits": totp.DIGITS, "period": totp.STEP_SECONDS}


@app.post("/auth/totp/confirm")
def totp_confirm(req: TotpConfirmRequest, request: Request,
                 identity: dict = Depends(require_enrolling)):
    """Finish turning two-factor on with a first code from the app. Returns the
    recovery codes -- once."""
    _refuse_shared_visitor(identity)
    source, now = _client_source(request), _naive_utc_now()
    with db.get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        user = db.get_user_by_username(conn, identity["username"])
        if not user["totp_pending_secret"]:
            raise HTTPException(409, "start with POST /auth/totp/setup")
        step = totp.verify(user["totp_pending_secret"], req.code)
        if step is None:
            raise HTTPException(400, "that code does not match; check the app's clock "
                                     "and try the current code")
        codes = totp.new_recovery_codes()
        db.enable_totp(conn, user["id"], user["totp_pending_secret"], step,
                       [totp.recovery_fingerprint(c) for c in codes])
        _record_auth_event(conn, "totp_enabled", identity["username"], source, now)
        conn.commit()
    return {"status": "two-factor is on", "recovery_codes": codes,
            "note": "each recovery code works once; keep them somewhere other than your phone"}


@app.post("/auth/totp/disable")
def totp_disable(req: TotpDisableRequest, request: Request,
                 identity: dict = Depends(require_user)):
    """Turn your own two-factor off: current password and a current code (or a
    recovery code), so neither a stolen session nor a stolen password alone can."""
    _refuse_shared_visitor(identity)
    source, now = _client_source(request), _naive_utc_now()
    with db.get_conn() as conn:
        user = _check_current_password(conn, identity["username"], req.current_password,
                                       source, now, "totp_disable")
        if not user["totp_enabled"]:
            raise HTTPException(409, "two-factor is not on")
        if REQUIRE_ADMIN_2FA and user["role"] == "admin":
            raise HTTPException(409, "this server requires two-factor for administrators; "
                                     "to move it to a new phone, ask another admin to "
                                     "remove it, then turn it on again")
        conn.execute("BEGIN IMMEDIATE")
        user = db.get_user_by_username(conn, identity["username"])
        if req.recovery_code:
            good = db.use_recovery_code(conn, user["id"],
                                        totp.recovery_fingerprint(req.recovery_code)) is not None
        else:
            good = totp.verify(user["totp_secret"], req.code or "",
                               last_step=user["totp_last_step"]) is not None
        if not good:
            db.record_login_attempt(conn, identity["username"], source, "failure", now)
            _record_auth_event(conn, "auth_failure", identity["username"], source, now,
                               context="totp_disable")
            conn.commit()
            raise HTTPException(401, "invalid code")
        db.disable_totp(conn, user["id"])
        _record_auth_event(conn, "totp_disabled", identity["username"], source, now,
                           changed_by=identity["username"])
        conn.commit()
    return {"status": "two-factor is off"}


def _password_refusal(problems: list[str]) -> HTTPException:
    return HTTPException(400, {"message": "password refused", "problems": problems})


@app.post("/auth/password")
def change_password(req: ChangePasswordRequest, request: Request,
                    identity: dict = Depends(require_session)):
    """Change your own password (v0.19).

    The current password is required even though the caller is signed in: a
    session left open on someone else's screen must not be enough to take the
    account over. Wrong guesses go through the same throttle as sign-in, against
    the same (username, source) scope, and are recorded as `auth_failure` events
    -- so this endpoint cannot be used as an unthrottled password oracle by
    anyone holding a stolen session.

    Every other session the user has is ended; the one making the change stays
    signed in. Streams those sessions opened close at their next keepalive.
    """
    _refuse_shared_visitor(identity)
    source = _client_source(request)
    now = _naive_utc_now()
    window_start = now - timedelta(minutes=LOGIN_THROTTLE.window_minutes)
    username = identity["username"]

    with db.get_conn() as conn:
        # Counted before the slow check, under the write lock -- see login.
        conn.execute("BEGIN IMMEDIATE")
        failures = db.recent_login_failures(conn, username, source, window_start)
        decision = throttle.evaluate(failures, now, LOGIN_THROTTLE)
        if not decision.allowed:
            conn.commit()
            raise HTTPException(429, decision.message(),
                                headers={"Retry-After": str(decision.retry_after_seconds)})
        db.record_login_attempt(conn, username, source, "failure", now)
        conn.commit()

        user = db.get_user_by_username(conn, username)
        if user is None or not auth.verify_password(req.current_password, user["salt"],
                                                    user["password_hash"]):
            _record_auth_event(conn, "auth_failure", username, source, now,
                               context="password_change")
            conn.commit()
            raise HTTPException(401, "current password is incorrect")

        # The current password was right: like a successful sign-in, that
        # clears the scope -- including the attempt reserved above -- whether
        # or not the new password is then acceptable.
        db.clear_login_failures(conn, username, source)
        conn.commit()

        problems = auth.password_problems(req.new_password, username)
        if auth.verify_password(req.new_password, user["salt"], user["password_hash"]):
            problems.append("must differ from the current password")
        if problems:
            raise _password_refusal(problems)

        pw_hash, salt = auth.hash_password(req.new_password)
        db.set_password(conn, user["id"], pw_hash, salt, must_change=False)
        ended = db.delete_sessions_for_user(conn, user["id"], keep_fp=identity["session_fp"])
        db.clear_login_failures(conn, username, source)
        _record_auth_event(conn, "password_changed", username, source, now,
                           other_sessions_ended=ended)
        conn.commit()
    return {"status": "password changed", "other_sessions_ended": ended}


# User management (admin only)

@app.get("/users")
def list_users(identity: dict = Depends(require_role("admin"))):
    with db.get_conn() as conn:
        return db.list_users(conn)


@app.post("/users")
def create_user(req: CreateUserRequest, request: Request,
                identity: dict = Depends(require_role("admin"))):
    """Create an account (admin only).

    `generate: true` (v0.23) has Shadowfax choose the password and return it
    once; the account is then must-change, because the admin has seen it --
    the same reasoning as a reset. This is what the dashboard does. Every new
    account is written into the ledger, and a new *admin* raises
    `admin_account_created`: an extra administrator is the classic way to keep
    a foothold.
    """
    if not auth.is_valid_role(req.role):
        raise HTTPException(400, f"invalid role '{req.role}', expected one of {list(auth.ROLES)}")
    if req.generate == (req.password is not None):
        raise HTTPException(400, "give exactly one of password or generate: true")
    password = auth.generate_password() if req.generate else req.password
    problems = auth.password_problems(password, req.username)
    if problems:
        raise _password_refusal(problems)
    with db.get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if db.get_user_by_username(conn, req.username):
            raise HTTPException(409, f"user '{req.username}' already exists")
        pw_hash, salt = auth.hash_password(password)
        user = db.create_user(conn, req.username, pw_hash, salt, req.role,
                              must_change=req.generate)
        _record_auth_event(conn, "user_created", req.username, _client_source(request),
                           _naive_utc_now(), role=req.role, created_by=identity["username"],
                           generated=req.generate)
        conn.commit()
    if req.generate:
        return {**user, "password": password,
                "note": "shown once; give it to the user over a channel you trust"}
    return user


@app.post("/users/{username}/password")
def reset_password(username: str, req: ResetPasswordRequest, request: Request,
                   identity: dict = Depends(require_role("admin"))):
    """An administrator sets someone else's password (v0.19).

    The result is a password the admin has seen, so it is marked must-change:
    the owner's next sign-in can do nothing but replace it. Every session the
    user had is ended at once -- the usual reason for a reset is that the old
    password, or a session, is no longer trusted. Recorded in the ledger as
    `password_reset`, naming the admin who did it.

    `generate: true` has Shadowfax choose the password and return it once, so
    an admin never has to invent one (or reuse one).
    """
    if username == identity["username"]:
        raise HTTPException(400, "to change your own password use POST /auth/password, "
                                 "which asks for the current one")
    if req.generate == (req.new_password is not None):
        raise HTTPException(400, "give exactly one of new_password or generate: true")
    new_password = auth.generate_password() if req.generate else req.new_password
    problems = auth.password_problems(new_password, username)
    if problems:
        raise _password_refusal(problems)

    now = _naive_utc_now()
    with db.get_conn() as conn:
        user = db.get_user_by_username(conn, username)
        if user is None:
            raise HTTPException(404, f"no user '{username}'")
        pw_hash, salt = auth.hash_password(new_password)
        db.set_password(conn, user["id"], pw_hash, salt, must_change=True)
        ended = db.delete_sessions_for_user(conn, user["id"])
        _record_auth_event(conn, "password_reset", username, _client_source(request), now,
                           reset_by=identity["username"], sessions_ended=ended)
        conn.commit()
    out = {"status": "password reset; it must be changed at next sign-in",
           "username": username, "sessions_ended": ended}
    if req.generate:
        out["password"] = new_password
        out["note"] = "shown once; give it to the user over a channel you trust"
    return out


class RecoveryCodesRequest(BaseModel):
    current_password: str = Field(max_length=1024)
    code: str = Field(max_length=16)


@app.post("/auth/totp/recovery-codes")
def totp_new_recovery_codes(req: RecoveryCodesRequest, request: Request,
                            identity: dict = Depends(require_user)):
    """Replace your recovery codes (v0.27) -- after using some, or if the old
    list may have been seen. The password and a current code from the app, both:
    a fresh set of codes is as good as a second factor. Every old code stops
    working; the new ones are returned once."""
    _refuse_shared_visitor(identity)
    source, now = _client_source(request), _naive_utc_now()
    with db.get_conn() as conn:
        user = _check_current_password(conn, identity["username"], req.current_password,
                                       source, now, "recovery_codes")
        if not user["totp_enabled"]:
            raise HTTPException(409, "two-factor is not on")
        conn.execute("BEGIN IMMEDIATE")
        user = db.get_user_by_username(conn, identity["username"])
        step = totp.verify(user["totp_secret"], req.code, last_step=user["totp_last_step"])
        if step is None:
            db.record_login_attempt(conn, identity["username"], source, "failure", now)
            _record_auth_event(conn, "auth_failure", identity["username"], source, now,
                               context="recovery_codes")
            conn.commit()
            raise HTTPException(401, "invalid code")
        db.set_totp_last_step(conn, user["id"], step)
        codes = totp.new_recovery_codes()
        db.replace_recovery_codes(conn, user["id"], [totp.recovery_fingerprint(c) for c in codes])
        _record_auth_event(conn, "recovery_codes_regenerated", identity["username"], source, now)
        conn.commit()
    return {"recovery_codes": codes,
            "note": "the previous codes no longer work; each new one works once"}


@app.post("/users/{username}/totp/reset")
def reset_user_totp(username: str, request: Request,
                    identity: dict = Depends(require_role("admin"))):
    """Remove someone else's two-factor (v0.25) -- for the lost phone with the
    recovery codes lost too. Their sessions end, and the removal raises
    `mfa_removed`: taking a second factor off an account is also exactly what an
    attacker with an admin session would do before using a stolen password."""
    if username == identity["username"]:
        raise HTTPException(400, "turn your own two-factor off with POST /auth/totp/disable")
    source, now = _client_source(request), _naive_utc_now()
    with db.get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        user = db.get_user_by_username(conn, username)
        if user is None:
            raise HTTPException(404, f"no user '{username}'")
        if not user["totp_enabled"]:
            raise HTTPException(409, f"'{username}' does not have two-factor on")
        db.disable_totp(conn, user["id"])
        ended = db.delete_sessions_for_user(conn, user["id"])
        _record_auth_event(conn, "totp_reset", username, source, now,
                           changed_by=identity["username"], sessions_ended=ended)
        conn.commit()
    return {"username": username, "status": "two-factor removed", "sessions_ended": ended}


@app.patch("/users/{username}")
def update_user(username: str, req: UpdateUserRequest, request: Request,
                identity: dict = Depends(require_role("admin"))):
    """Change a user's role, or disable or re-enable the account (v0.24).

    Disabling ends every session at once and refuses sign-in; nothing is
    deleted, so everything the account did keeps a name attached. Two guards:
    an admin cannot change their own role or disable themselves (ask another
    admin -- a one-click way to lock yourself out is not a feature), and the
    last enabled admin cannot be demoted or disabled, or nobody could manage
    accounts at all. Each change is written into the ledger, and making
    someone an admin raises `admin_role_granted`.
    """
    if req.role is None and req.disabled is None:
        raise HTTPException(400, "give a role, disabled, or both")
    if req.role is not None and not auth.is_valid_role(req.role):
        raise HTTPException(400, f"invalid role '{req.role}', expected one of {list(auth.ROLES)}")
    if username == identity["username"]:
        raise HTTPException(400, "you cannot change your own role or disable your own "
                                 "account; another admin has to")
    source, now = _client_source(request), _naive_utc_now()
    with db.get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        user = db.get_user_by_username(conn, username)
        if user is None:
            raise HTTPException(404, f"no user '{username}'")
        new_role = req.role if req.role is not None else user["role"]
        new_disabled = bool(req.disabled) if req.disabled is not None else bool(user["disabled"])
        is_active_admin = user["role"] == "admin" and not user["disabled"]
        stays_active_admin = new_role == "admin" and not new_disabled
        if is_active_admin and not stays_active_admin and db.count_active_admins(conn) <= 1:
            raise HTTPException(409, f"'{username}' is the last enabled admin; make "
                                     f"someone else an admin first")
        ended = 0
        changes = []
        if new_role != user["role"]:
            db.set_role(conn, user["id"], new_role)
            _record_auth_event(conn, "user_role_changed", username, source, now,
                               old_role=user["role"], new_role=new_role,
                               changed_by=identity["username"])
            changes.append(f"role {user['role']} -> {new_role}")
        if new_disabled != bool(user["disabled"]):
            db.set_disabled(conn, user["id"], new_disabled)
            if new_disabled:
                ended = db.delete_sessions_for_user(conn, user["id"])
            _record_auth_event(conn, "user_disabled" if new_disabled else "user_enabled",
                               username, source, now, changed_by=identity["username"],
                               sessions_ended=ended)
            changes.append("disabled" if new_disabled else "enabled")
        conn.commit()
    return {"username": username, "role": new_role, "disabled": new_disabled,
            "changes": changes or ["nothing to change"], "sessions_ended": ended}


# Alert forwarding status (v0.31, admin only)

@app.get("/forwarding")
def forwarding_status(identity: dict = Depends(require_role("admin"))):
    """Where alerts are forwarded, and how delivery is going. Destinations are
    described without their secrets."""
    with db.get_conn() as conn:
        status = db.forward_status(conn)
    return {
        "enabled": FORWARD.enabled,
        "min_severity": FORWARD.min_severity,
        "destinations": [{"name": d.name, "where": d.describe(), "format": d.fmt,
                          "signed": bool(d.secret) if d.name == "webhook" else None,
                          **{k: v for k, v in status.get(d.name, {}).items()}}
                         for d in FORWARD.destinations],
    }


@app.post("/forwarding/test")
def forwarding_test(identity: dict = Depends(require_role("admin"))):
    """Send a test alert to every destination now, and say what happened. The
    test alert is not stored and not queued; severity info, category
    forwarding_test, so a SIEM rule can ignore it."""
    if not FORWARD.enabled:
        raise HTTPException(409, "forwarding is not configured; set SHADOWFAX_FORWARD_WEBHOOK_URL "
                                 "and/or SHADOWFAX_FORWARD_SYSLOG")
    probe = {"id": "test-" + secrets.token_hex(6), "severity": "info", "category": "forwarding_test",
             "message": f"Shadowfax forwarding test from {identity['username']}",
             "actor_id": forward.FORWARD_ACTOR_ID, "actor_type": SELF_ACTOR_TYPE,
             "target": "siem", "timestamp": _naive_utc_now().isoformat(), "attack": []}
    results = []
    for dest in FORWARD.destinations:
        try:
            forward.send(dest, probe, VERSION)
            results.append({"where": dest.describe(), "ok": True})
        except forward.ForwardError as exc:
            results.append({"where": dest.describe(), "ok": False, "error": str(exc)})
    return {"test_alert_id": probe["id"], "results": results}


# API keys for programmatic ingest (admin only)

@app.get("/api-keys")
def list_api_keys(identity: dict = Depends(require_role("admin"))):
    with db.get_conn() as conn:
        return db.list_api_keys(conn)


@app.post("/api-keys")
def create_api_key(req: CreateApiKeyRequest, request: Request,
                   identity: dict = Depends(require_role("admin"))):
    key = auth.new_api_key()
    with db.get_conn() as conn:
        rec = db.create_api_key(conn, auth.api_key_fingerprint(key),
                                auth.api_key_display_prefix(key), req.label, "service")
        # Issued and revoked keys are ledger events (v0.23): a key is a
        # credential, and "who could ingest, and since when" is evidence.
        _record_auth_event(conn, "api_key_created", identity["username"], _client_source(request),
                           _naive_utc_now(), key_id=rec["id"], key_prefix=rec["prefix"],
                           key_label=req.label)
        conn.commit()
    # The plaintext key is returned exactly once and never stored in the clear.
    return {**rec, "api_key": key, "note": "store this now; it will not be shown again"}


@app.delete("/api-keys/{key_id}")
def delete_api_key(key_id: int, request: Request,
                   identity: dict = Depends(require_role("admin"))):
    with db.get_conn() as conn:
        existing = next((k for k in db.list_api_keys(conn) if k["id"] == key_id), None)
        if existing is None:
            raise HTTPException(404, f"no API key with id {key_id}")
        db.delete_api_key(conn, key_id)
        _record_auth_event(conn, "api_key_revoked", identity["username"], _client_source(request),
                           _naive_utc_now(), key_id=key_id, key_prefix=existing["prefix"],
                           key_label=existing["label"])
        conn.commit()
    return {"status": "deleted"}


# Threat intelligence feeds (v0.39; see intel.py)
#
# Feeds can be added from the dashboard, unlike forwarding destinations, which
# is why intel.fetch only goes to public https addresses it has checked. A lab
# that hosts its own feed inside its network can allow that with
# SHADOWFAX_INTEL_ALLOW_PRIVATE=1; SHADOWFAX_INTEL_FETCH=0 turns downloading off
# entirely (watchlists still work).
INTEL_FETCH = os.environ.get("SHADOWFAX_INTEL_FETCH", "1") != "0"
INTEL_ALLOW_PRIVATE = os.environ.get("SHADOWFAX_INTEL_ALLOW_PRIVATE") == "1"
MAX_INTEL_FEEDS = 25
MAX_WATCHLIST = 10000
_intel_fetcher: intel.Fetcher | None = None     # tests put a fake download here
_intel_cache: dict[str, Any] = {"key": None, "index": None}
_intel_lock = threading.Lock()


def _intel_now() -> str:
    """When a feed listed or dropped something, to the microsecond: events keep
    the precision they were sent with, and one in the same second as a refresh
    must still fall on the right side of it."""
    return datetime.now(timezone.utc).replace(tzinfo=None).isoformat()


def _intel_index(conn: sqlite3.Connection) -> intel.Index:
    """The matching index, rebuilt only when a feed or its indicators changed."""
    key = db.intel_version(conn)
    with _intel_lock:
        if _intel_cache["key"] != key:
            _intel_cache["index"] = intel.Index(
                intel.listing_from_row(r) for r in db.intel_listings(conn))
            _intel_cache["key"] = key
        return _intel_cache["index"]


def _record_intel_change(conn: sqlite3.Connection, action: str, feed: str, by: str,
                         **detail: Any) -> None:
    """Feed changes go into the ledger: switching a feed off makes its alerts
    disappear, and who did that, and when, is evidence."""
    db.insert_event(conn, {
        "timestamp": _naive_utc_now().isoformat(), "actor_id": detectors.INTEL_ACTOR_ID,
        "actor_type": SELF_ACTOR_TYPE, "task": "threat_intel", "event_type": "intel_feed_change",
        "target": feed, "metadata": {"action": action, "by": by, **detail},
    })


def _intel_rescan(conn: sqlite3.Connection) -> None:
    for actor_id, _ in db.distinct_actors(conn):
        if actor_id != detectors.INTEL_ACTOR_ID:
            _rescan_actor(conn, actor_id)


def _intel_refresh(feed_id: int) -> dict[str, Any]:
    """Download one feed and bring its indicators up to date. The download
    happens before any database work, so a slow feed holds no lock."""
    with db.get_conn() as conn:
        feed = db.intel_feed(conn, feed_id)
    if feed is None:
        raise HTTPException(404, "no such feed")
    if feed["kind"] != "remote":
        raise HTTPException(400, "a watchlist has no address to download from; edit its entries instead")
    attempted = _intel_now()
    try:
        if not INTEL_FETCH and _intel_fetcher is None:
            raise intel.IntelError("downloading feeds is switched off on this server "
                                   "(SHADOWFAX_INTEL_FETCH=0)")
        url = intel.resolve_url(feed["url"])
        body = (_intel_fetcher or (lambda u: intel.fetch(u, INTEL_ALLOW_PRIVATE)))(url)
        listed, dropped = intel.classify_all(intel.parse(body, feed["format"], feed["field"]))
        if not listed:
            raise intel.IntelError("the download had no entries Shadowfax could use; check the "
                                   "format and field")
    except intel.IntelError as exc:
        with db.get_conn() as conn:
            db.intel_feed_status(conn, feed_id, attempted, None, str(exc), None)
            conn.commit()
        return {"ok": False, "error": str(exc)}
    with db.get_conn() as conn:
        counts = db.intel_replace(conn, feed_id, listed, attempted)
        db.intel_feed_status(conn, feed_id, attempted, attempted, None, dropped)
        changed = any(counts[k] for k in ("added", "relisted", "retired"))
        if changed and feed["enabled"]:
            _intel_rescan(conn)
        conn.commit()
    if changed:
        bus.publish({"type": "change", "reason": "intel"})
    return {"ok": True, **counts, "dropped": dropped}


def _intel_due(now: datetime) -> list[int]:
    with db.get_conn() as conn:
        feeds = db.intel_feeds(conn)
    due = []
    for f in feeds:
        if f["kind"] != "remote" or not f["enabled"]:
            continue
        last = timeutil.parse(f["last_attempt_at"]) if f["last_attempt_at"] else None
        if last is None or now - last >= timedelta(minutes=f["refresh_minutes"]):
            due.append(f["id"])
    return due


# Going quiet (v1.4). Removing Shadowfax's hooks is reported (the ConfigChange
# hook runs before the change takes effect), and then the agent goes quiet:
# from then on Shadowfax hears nothing, which no event can say. So this
# checks, every minute, for an agent whose last word was turning its hooks
# off, and once it has been quiet for `silence_after_tamper_minutes` writes a
# `reporting_stopped` event for it, which the detectors turn into an alert.
def _quiet_for(minutes: float) -> str:
    if minutes < 120:
        return f"{int(minutes)} min"
    if minutes < 2880:
        return f"{int(minutes // 60)} hours"
    return f"{int(minutes // 1440)} days"


def _silence_sweep(conn, now: datetime | None = None) -> list[str]:
    """Write `reporting_stopped` for each agent gone quiet since turning its
    hooks off; returns their ids."""
    now = now or _naive_utc_now()
    policy = db.get_policy(conn) or DEFAULT_POLICY
    wait = timedelta(minutes=policy.get("silence_after_tamper_minutes", 30))
    latest: dict[str, dict[str, Any]] = {}
    for a in db.query_alerts(conn, category=["agent_config_tampered"], limit=10**6, suppressed="include"):
        if watchers.silences(a["message"]) and (a["actor_id"] not in latest
                                                 or a["timestamp"] > latest[a["actor_id"]]["timestamp"]):
            latest[a["actor_id"]] = a
    quiet = []
    for actor, a in sorted(latest.items()):
        since = timeutil.parse(a["timestamp"])
        if now - since < wait:
            continue
        later = db.get_events_for_actor_after(conn, actor, a["event_id"])
        # The rest of the change itself (the edit's own report, arriving just
        # after) isn't the agent speaking again; anything after that is.
        tail = since + timedelta(minutes=2)
        if any((e["event_type"] != "reporting_stopped" and timeutil.parse(e["timestamp"]) > tail)
               or (e["event_type"] == "reporting_stopped"
                   and (e.get("metadata") or {}).get("after_event_id") == a["event_id"]) for e in later):
            continue            # it spoke again, or this silence is already recorded
        db.insert_event(conn, {
            "timestamp": now.replace(microsecond=0).isoformat(), "actor_id": actor,
            "actor_type": a.get("actor_type") or "ai_agent", "task": None, "event_type": "reporting_stopped",
            "target": "shadowfax",
            "metadata": {"after_event_id": a["event_id"], "after": a["timestamp"].replace("T", " ")[:16],
                         "minutes": _quiet_for((now - since).total_seconds() / 60)}})
        _rescan_actor(conn, actor)
        quiet.append(actor)
    return quiet


def _silence_loop(stop: threading.Event) -> None:
    while not stop.wait(60):
        try:
            with db.get_conn() as conn:
                quiet = _silence_sweep(conn)
                conn.commit()
            if quiet:
                bus.publish({"type": "change", "reason": "reporting_stopped", "actors": quiet})
        except Exception:   # one bad pass must not end the checking for good
            pass


def _intel_loop(stop: threading.Event) -> None:
    while not stop.wait(60):
        try:
            due = _intel_due(_naive_utc_now())
        except Exception:   # one bad pass must not end refreshing for good
            continue
        for feed_id in due:
            # Each on its own (v1.57): one feed that breaks used to stop every
            # feed after it, on every pass. Its status says so, and it waits
            # its turn like the rest.
            try:
                _intel_refresh(feed_id)
            except Exception as exc:
                try:
                    with db.get_conn() as conn:
                        db.intel_feed_status(conn, feed_id, _intel_now(), None,
                                             f"couldn't refresh the feed ({type(exc).__name__})", None)
                        conn.commit()
                except Exception:
                    pass


class IntelFeedRequest(BaseModel):
    preset: str | None = Field(None, max_length=40)
    name: str | None = Field(None, max_length=80)
    url: str | None = Field(None, max_length=2048)
    format: str = "text"
    field: str | None = Field(None, max_length=64)
    severity: str = "high"
    refresh_minutes: int = intel.DEFAULT_REFRESH_MINUTES
    description: str | None = Field(None, max_length=400)
    attack: list[str] = Field(default_factory=list, max_length=8)
    watchlist: bool = False
    enabled: bool = True


class IntelFeedUpdate(BaseModel):
    name: str | None = Field(None, max_length=80)
    enabled: bool | None = None
    severity: str | None = None
    refresh_minutes: int | None = None
    description: str | None = Field(None, max_length=400)


class WatchlistRequest(BaseModel):
    values: list[str] = Field(max_length=MAX_WATCHLIST)


def _check_feed_settings(severity: str | None, refresh: int | None, attack_ids: list[str] | None) -> None:
    if severity is not None and severity not in intel.SEVERITIES:
        raise HTTPException(400, f"severity must be one of {', '.join(intel.SEVERITIES)}")
    if refresh is not None and not intel.MIN_REFRESH_MINUTES <= refresh <= 7 * 24 * 60:
        raise HTTPException(400, f"refresh every {intel.MIN_REFRESH_MINUTES} minutes to 7 days "
                                 f"(10080 minutes); providers ban clients that ask too often")
    unknown = [t for t in (attack_ids or []) if t not in attack.registry()]
    if unknown:
        raise HTTPException(400, f"unknown ATT&CK technique {unknown[0]!r}")


def _public_feed(f: dict[str, Any]) -> dict[str, Any]:
    keep = ("id", "name", "kind", "url", "format", "field", "severity", "attack", "description",
            "refresh_minutes", "enabled", "created_at", "created_by", "last_attempt_at",
            "last_success_at", "last_error", "last_dropped", "listed", "retired")
    return {k: f.get(k) for k in keep}


@app.get("/intel/presets")
def intel_presets(identity: dict = Depends(require_role("viewer"))):
    return [{"key": k, **{f: p[f] for f in ("name", "url", "format", "field", "severity",
                                             "description")}} for k, p in intel.PRESETS.items()]


@app.get("/intel/feeds")
def intel_feeds(identity: dict = Depends(require_role("viewer"))):
    with db.get_conn() as conn:
        feeds = [_public_feed(f) for f in db.intel_feeds(conn)]
    return {"feeds": feeds, "fetching": INTEL_FETCH}


@app.post("/intel/feeds")
def intel_add_feed(req: IntelFeedRequest, identity: dict = Depends(require_role("admin"))):
    if req.preset:
        preset = intel.PRESETS.get(req.preset)
        if preset is None:
            raise HTTPException(400, f"no preset called {req.preset!r}")
        rec = {"kind": "remote", "name": preset["name"], "url": preset["url"],
               "format": preset["format"], "field": preset["field"], "severity": preset["severity"],
               "attack": preset["attack"], "description": preset["description"],
               "refresh_minutes": intel.DEFAULT_REFRESH_MINUTES, "enabled": req.enabled}
    elif req.watchlist:
        if not (req.name or "").strip():
            raise HTTPException(400, "give the watchlist a name")
        _check_feed_settings(req.severity, None, req.attack)
        rec = {"kind": "manual", "name": req.name.strip(), "url": None, "format": "text",
               "field": None, "severity": req.severity, "attack": req.attack,
               "description": req.description, "refresh_minutes": intel.DEFAULT_REFRESH_MINUTES,
               "enabled": req.enabled}
    else:
        if not (req.name or "").strip() or not req.url:
            raise HTTPException(400, "a feed needs a name and a URL (or a preset)")
        if req.format not in intel.FORMATS:
            raise HTTPException(400, f"format must be one of {', '.join(intel.FORMATS)}")
        if req.format == "json" and not req.field:
            raise HTTPException(400, "a JSON feed needs the name of the field that holds each entry")
        try:
            intel.check_template(req.url, INTEL_ALLOW_PRIVATE)
        except intel.IntelError as exc:
            raise HTTPException(400, str(exc))
        _check_feed_settings(req.severity, req.refresh_minutes, req.attack)
        rec = {"kind": "remote", "name": req.name.strip(), "url": req.url.strip(),
               "format": req.format, "field": req.field, "severity": req.severity,
               "attack": req.attack, "description": req.description,
               "refresh_minutes": req.refresh_minutes, "enabled": req.enabled}
    with db.get_conn() as conn:
        feeds = db.intel_feeds(conn)
        if len(feeds) >= MAX_INTEL_FEEDS:
            raise HTTPException(400, f"at most {MAX_INTEL_FEEDS} feeds")
        if any(f["name"].lower() == rec["name"].lower() for f in feeds):
            raise HTTPException(409, f"there is already a feed called {rec['name']!r}")
        feed_id = db.intel_feed_create(conn, rec, identity["username"])
        _record_intel_change(conn, "added", rec["name"], identity["username"],
                             kind=rec["kind"], url=rec["url"], severity=rec["severity"])
        conn.commit()
        feed = db.intel_feed(conn, feed_id)
    bus.publish({"type": "change", "reason": "intel"})
    return _public_feed(feed)


@app.patch("/intel/feeds/{feed_id}")
def intel_update_feed(feed_id: int, req: IntelFeedUpdate, identity: dict = Depends(require_role("admin"))):
    changes = {k: v for k, v in req.model_dump().items() if v is not None}
    _check_feed_settings(changes.get("severity"), changes.get("refresh_minutes"), None)
    if "name" in changes:
        changes["name"] = changes["name"].strip()
        if not changes["name"]:
            raise HTTPException(400, "a feed needs a name")
    with db.get_conn() as conn:
        feed = db.intel_feed(conn, feed_id)
        if feed is None:
            raise HTTPException(404, "no such feed")
        if "name" in changes and any(f["name"].lower() == changes["name"].lower() and f["id"] != feed_id
                                     for f in db.intel_feeds(conn)):
            raise HTTPException(409, f"there is already a feed called {changes['name']!r}")
        real = {k: v for k, v in changes.items() if feed.get(k) != v}
        if real:
            db.intel_feed_update(conn, feed_id, real)
            _record_intel_change(conn, "changed", feed["name"], identity["username"],
                                 changes={k: [feed.get(k), v] for k, v in real.items()})
            if {"enabled", "severity"} & set(real):
                _intel_rescan(conn)
        conn.commit()
        feed = db.intel_feed(conn, feed_id)
    if real:
        bus.publish({"type": "change", "reason": "intel"})
    return _public_feed(feed)


@app.delete("/intel/feeds/{feed_id}")
def intel_delete_feed(feed_id: int, identity: dict = Depends(require_role("admin"))):
    with db.get_conn() as conn:
        feed = db.intel_feed(conn, feed_id)
        if feed is None:
            raise HTTPException(404, "no such feed")
        db.intel_feed_delete(conn, feed_id)
        _record_intel_change(conn, "removed", feed["name"], identity["username"],
                             listed=feed["listed"], retired=feed["retired"])
        _intel_rescan(conn)
        conn.commit()
    bus.publish({"type": "change", "reason": "intel"})
    return {"status": "removed", "name": feed["name"]}


@app.post("/intel/feeds/{feed_id}/refresh")
def intel_refresh_feed(feed_id: int, identity: dict = Depends(require_role("admin"))):
    return _intel_refresh(feed_id)


@app.put("/intel/feeds/{feed_id}/entries")
def intel_set_watchlist(feed_id: int, req: WatchlistRequest, identity: dict = Depends(require_role("admin"))):
    listed, dropped = intel.classify_all(req.values)
    rejected = [v for v in req.values if v.strip() and intel.classify(v) is None][:20]
    with db.get_conn() as conn:
        feed = db.intel_feed(conn, feed_id)
        if feed is None:
            raise HTTPException(404, "no such feed")
        if feed["kind"] != "manual":
            raise HTTPException(400, "only a watchlist's entries can be edited; a feed's come from its download")
        now = _intel_now()
        counts = db.intel_replace(conn, feed_id, listed, now)
        db.intel_feed_status(conn, feed_id, now, now, None, dropped)
        changed = any(counts[k] for k in ("added", "relisted", "retired"))
        if changed:
            _record_intel_change(conn, "entries_changed", feed["name"], identity["username"],
                                 added=counts["added"], retired=counts["retired"])
            if feed["enabled"]:
                _intel_rescan(conn)
        conn.commit()
    if changed:
        bus.publish({"type": "change", "reason": "intel"})
    return {**counts, "rejected": rejected, "dropped": dropped}


@app.get("/intel/feeds/{feed_id}/entries")
def intel_feed_entries(feed_id: int, retired: bool = False, limit: int = Query(200, ge=1, le=MAX_WATCHLIST),
                       identity: dict = Depends(require_role("analyst"))):
    with db.get_conn() as conn:
        if db.intel_feed(conn, feed_id) is None:
            raise HTTPException(404, "no such feed")
        return db.intel_indicators(conn, feed_id, limit, include_retired=retired)


@app.get("/intel/lookup")
def intel_lookup(value: str = Query(..., min_length=1, max_length=2048),
                 identity: dict = Depends(require_role("analyst"))):
    """Is this on any feed? The value as given, its host, and each parent
    domain or covering network that a feed lists."""
    c = intel.classify(value)
    with db.get_conn() as conn:
        index = intel.Index(intel.listing_from_row(r) for r in conn.execute(
            """SELECT i.feed_id, f.name AS feed_name, f.severity, f.attack, i.kind, i.value,
                      i.first_listed, i.retired_at
               FROM intel_indicators i JOIN intel_feeds f ON f.id = i.feed_id"""))
        hits = index.match([value.strip()], datetime(1970, 1, 1))
        enabled = {f["id"]: f["enabled"] for f in db.intel_feeds(conn)}
    seen = set()
    out = []
    for m in hits:
        key = (m.listing.feed_id, m.listing.value)
        if key in seen:
            continue
        seen.add(key)
        out.append({"feed_id": m.listing.feed_id, "feed": m.listing.feed,
                    "enabled": enabled.get(m.listing.feed_id, False), "kind": m.listing.kind,
                    "value": m.listing.value, "first_listed": m.listing.first_listed,
                    "retired_at": m.listing.retired_at})
    return {"value": value, "understood_as": c[0] if c else None, "listed": out}


# Serving the dashboard (v0.12)
#
# When a built dashboard is present, the API serves it from its own origin. This
# is what makes the packaged container a single process on a single port: no
# second web server, no CORS to configure, and no "works on my machine" gap
# between the port the dashboard was built for and the port it ends up on.
#
# The mount is registered last, after every API route, because routes are
# matched in order -- so /alerts, /docs and the rest keep winning and only
# genuinely unclaimed paths fall through to a file. The dashboard has no
# client-side router, so there are no deep links for this to mishandle.
#
# In development there is no dist/ directory and nothing is mounted: the Vite
# dev server serves the dashboard on :5173 and talks to this API on :8000,
# which is the CORS allowlist's reason for existing.
_DASHBOARD_DIST = Path(__file__).parent / "frontend" / "dist"

# What the dashboard's page may load and run (v1.57): its own scripts, styles,
# fonts and pictures, and this server. A script that gets into the page some
# other way (written into the markup, or from another address) doesn't run,
# and nothing can be sent anywhere else. Pictures may also be data: URLs, for
# the two-factor QR code, which is drawn in the page. Only on the dashboard's
# own files: /docs is FastAPI's page and loads its scripts from elsewhere.
DASHBOARD_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                               "font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; "
                               "frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


class _DashboardFiles(StaticFiles):
    """v1.35.1: the page itself is checked with the server every time it's
    opened, so an upgrade shows at once. Without this, browsers and the
    desktop app kept the old page for hours (a guess from how old the file
    was) and with it the old scripts: an upgraded dashboard looked unchanged.
    The scripts and styles under assets/ have their contents' hash in their
    names, so those can be kept for good."""

    async def get_response(self, path: str, scope):
        response = await super().get_response(path, scope)
        if path.startswith("assets/") and response.status_code == 200:
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        elif response.headers.get("content-type", "").startswith("text/html"):
            response.headers["Cache-Control"] = "no-cache"
        response.headers.update(DASHBOARD_HEADERS)
        return response


if _DASHBOARD_DIST.is_dir():
    app.mount("/", _DashboardFiles(directory=str(_DASHBOARD_DIST), html=True),
              name="dashboard")
