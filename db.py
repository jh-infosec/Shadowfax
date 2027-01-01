"""
SQLite persistence layer for Shadowfax.

Stores events, alerts and application policy.

Three tables:
  events  - raw ingested activity, one row per event
  alerts  - detector output, one row per fired alert, references an event
  policy  - a single-row table holding the current policy as JSON

Alerts are recomputed (not incrementally patched) whenever new events arrive
for an actor, or whenever the policy changes. This trades a bit of CPU for
correctness and restart-safety: there's no fragile in-memory sliding-window
state to reconstruct after a crash, since every detector is a pure function
of (that actor's ordered event history, current policy).
"""

from __future__ import annotations
import agent_risks
import json
import ledger
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

# Where the database lives. SHADOWFAX_DB lets a container point it at a mounted
# volume, so the data survives the container and is not baked into the image
# layer. Defaults beside the code, which is what a local checkout wants.
#
# The tests reassign this module attribute directly rather than setting the
# variable, so it stays a plain module-level value and not a function call.
DB_PATH = Path(os.environ.get("SHADOWFAX_DB") or (Path(__file__).parent / "shadowfax.db"))
# v0.32: PostgreSQL instead, when set (see pgcompat.py). SQLite stays the default.
DATABASE_URL = (os.environ.get("SHADOWFAX_DATABASE_URL") or "").strip() or None


def read_password_file(path: str | None) -> str | None:
    """The database password from a file (v0.34), the way Docker secrets work.

    A password in SHADOWFAX_DATABASE_URL sits in the environment, where
    `docker inspect`, crash reports and `/proc/<pid>/environ` all show it. A
    file mounted read-only into the container shows up in none of those. A
    missing or empty file is an error at start-up rather than a confusing
    "password authentication failed" later.
    """
    if not path:
        return None
    try:
        with open(path, encoding="utf-8") as f:
            password = f.read().strip()
    except OSError as exc:
        raise RuntimeError(f"SHADOWFAX_DATABASE_PASSWORD_FILE: cannot read {path}: "
                           f"{exc.strerror or exc}") from None
    if not password:
        raise RuntimeError(f"SHADOWFAX_DATABASE_PASSWORD_FILE: {path} is empty")
    return password


DATABASE_PASSWORD = read_password_file(
    (os.environ.get("SHADOWFAX_DATABASE_PASSWORD_FILE") or "").strip() or None)

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    actor_type TEXT NOT NULL,
    task TEXT,
    event_type TEXT NOT NULL,
    target TEXT NOT NULL,
    metadata TEXT NOT NULL DEFAULT '{}',
    ingested_at TEXT NOT NULL DEFAULT (datetime('now')),
    -- Tamper-evident ledger (v0.9). Each event chains to the one before it, so
    -- a later edit, deletion or reordering breaks the chain detectably.
    prev_hash TEXT,
    entry_hash TEXT
);

-- The chain's head: how many entries the ledger should hold and the hash it
-- should end on. Kept so truncation is visible -- entries lopped off the end
-- leave a shorter but internally valid chain, which only this record catches.
CREATE TABLE IF NOT EXISTS ledger_head (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    entry_count INTEGER NOT NULL DEFAULT 0,
    head_hash TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
-- Archives (v0.41): each time old events are moved out of the database into
-- an archive file, a row here says which, where they went, and the hash the
-- ledger now carries on from. Never deleted except by a full reset.
CREATE TABLE IF NOT EXISTS ledger_archives (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    archived_at TEXT NOT NULL,
    cutoff TEXT NOT NULL,
    through_event_id INTEGER NOT NULL,
    events INTEGER NOT NULL,
    alerts INTEGER NOT NULL,
    start_count INTEGER NOT NULL,
    start_hash TEXT NOT NULL,
    end_count INTEGER NOT NULL,
    end_hash TEXT NOT NULL,
    file_name TEXT NOT NULL,
    file_sha256 TEXT NOT NULL
);
-- Suppression rules (v0.42): alerts that match an active rule are hidden from
-- the queue, counts, incidents and forwarding, never deleted. Rules are kept
-- after they end or expire. See suppress.py.
CREATE TABLE IF NOT EXISTS suppressions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category TEXT NOT NULL,
    actor TEXT NOT NULL,
    target TEXT NOT NULL,
    actor_like TEXT NOT NULL,
    target_like TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    ended_at TEXT,
    ended_by TEXT,
    end_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_suppressions_category ON suppressions(category);
CREATE INDEX IF NOT EXISTS idx_events_actor ON events(actor_id);
-- v0.41: an actor's events after a given id, and how many it has up to one,
-- which is what resuming a scan asks for on every ingest.
CREATE INDEX IF NOT EXISTS idx_events_actor_id ON events(actor_id, id);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
-- v1.1: every hand-off, for the agent map, without reading every event.
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type, timestamp);

CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    actor_id TEXT NOT NULL,
    actor_type TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    message TEXT NOT NULL,
    target TEXT NOT NULL,
    attack TEXT NOT NULL DEFAULT '[]',
    -- Provenance for alerts that came from an ingested findings envelope
    -- (v0.11). NULL for Shadowfax's own detectors, which is the honest
    -- representation: "no external emitter claimed this, we found it".
    -- `validated` is the emitter's own statement about whether it verified the
    -- claim or is repeating what the subject said about itself.
    source_tool TEXT,
    validated INTEGER,
    evidence TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_alerts_actor ON alerts(actor_id);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);

-- Per-alert analyst state (acknowledgement, assignment, notes).
--
-- Keyed on the deterministic alert id and deliberately NOT foreign-keyed to
-- alerts: a rescan deletes and reinserts alert rows, and this state must
-- survive that. Because the alert id is a pure function of its content, the
-- state re-attaches to the same alert when it is recomputed. Rows here may
-- outlive an alert that a policy change removed; that is harmless and the
-- state reconnects if the alert reappears.
CREATE TABLE IF NOT EXISTS alert_state (
    alert_id TEXT PRIMARY KEY,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    acknowledged_by TEXT,
    assigned_to TEXT,
    note TEXT,
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS policy (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    data TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Which version of the detection engine the stored alerts came from (v1.4),
-- so a new version rescans everything once at start-up.
CREATE TABLE IF NOT EXISTS engine_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    version TEXT NOT NULL
);

-- Authentication (v0.3). Analysts sign in; agents and services use API keys.

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    role TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Opaque bearer tokens. Only the token's SHA-256 fingerprint is stored, so the
-- database never holds a usable session token. Since v0.33 a session is a
-- `family` of tokens: each refresh adds a new one and marks the old one
-- superseded. `expires_at` is when the whole session ends; `token_expires_at`
-- is when this token dies unless refreshed.
CREATE TABLE IF NOT EXISTS sessions (
    token_fp TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    expires_at TEXT NOT NULL,
    family TEXT,
    token_expires_at TEXT,
    superseded_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

-- API keys for programmatic ingest. Same rule: only the fingerprint is stored.
CREATE TABLE IF NOT EXISTS api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_fp TEXT UNIQUE NOT NULL,
    prefix TEXT NOT NULL,
    label TEXT,
    role TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    last_used_at TEXT
);

-- Sign-in attempts against Shadowfax's own front door (v0.10). This is
-- operational state for the throttle, not evidence: it is pruned freely and is
-- deliberately NOT part of the hash-chained ledger. What belongs in the ledger
-- is the security-relevant outcome (a failed sign-in, a lockout), and app.py
-- writes those there separately.
--
-- Only `outcome = 'failure'` rows drive the throttle; successes are recorded so
-- an admin can see who got in, and they clear the failure history for the scope.
CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    source TEXT NOT NULL,
    at TEXT NOT NULL,
    outcome TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_attempts_scope
    ON login_attempts(username, source, at);

-- v0.31: alert forwarding outbox. One row per (alert, destination): an alert
-- already here is never queued for that destination again, which is what makes
-- forwarding exactly-once across rescans, restarts and resets.
CREATE TABLE IF NOT EXISTS forward_outbox (
    alert_id TEXT NOT NULL,
    destination TEXT NOT NULL,
    status TEXT NOT NULL,          -- pending | sent | failed | baseline | dropped
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT,
    last_error TEXT,
    queued_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (alert_id, destination)
);
CREATE INDEX IF NOT EXISTS idx_forward_due ON forward_outbox(status, next_attempt_at);

-- v0.39: threat intelligence feeds and the indicators they list. Indicators
-- are retired, never deleted, while their feed exists, so an alert raised for
-- an address that was listed at the time survives the feed dropping it.
CREATE TABLE IF NOT EXISTS intel_feeds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,            -- remote | manual
    url TEXT,                      -- may hold {env:SHADOWFAX_INTEL_*}; never a key
    format TEXT NOT NULL,
    field TEXT,
    severity TEXT NOT NULL,
    attack TEXT NOT NULL DEFAULT '[]',
    description TEXT,
    refresh_minutes INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    created_by TEXT,
    last_attempt_at TEXT,
    last_success_at TEXT,
    last_error TEXT,
    last_dropped INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS intel_indicators (
    feed_id INTEGER NOT NULL,
    value TEXT NOT NULL,
    kind TEXT NOT NULL,            -- ip | cidr | domain | url
    first_listed TEXT NOT NULL,
    last_listed TEXT NOT NULL,
    retired_at TEXT,
    PRIMARY KEY (feed_id, value)
);
CREATE INDEX IF NOT EXISTS idx_intel_value ON intel_indicators(value);

-- v0.25: two-factor recovery codes. Fingerprints only; each works once.
CREATE TABLE IF NOT EXISTS recovery_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    code_fp TEXT NOT NULL,
    used_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_recovery_codes_user ON recovery_codes(user_id);
"""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat()


def init_db(path: Path | None = None) -> None:
    with get_conn(path) as conn:
        _migrate_legacy_alerts(conn)
        conn.executescript(SCHEMA)
        _migrate_ledger(conn)
        _migrate_users(conn)
        _migrate_sessions(conn)
        conn.commit()


def _migrate_users(conn: sqlite3.Connection) -> None:
    """v0.19: password lifecycle columns, added to databases created earlier.

    `must_change_password` is set when an admin resets someone's password -- a
    password another person has seen is not a secret -- and cleared when the
    owner chooses their own. `password_changed_at` is when that last happened.
    """
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
    if "must_change_password" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0")
    if "password_changed_at" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN password_changed_at TEXT")
    # v0.24: an account can be switched off without deleting it, so the
    # history of what it did keeps a name attached.
    if "disabled" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0")
    if "disabled_at" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN disabled_at TEXT")
    # v0.25: two-factor. The secret has to be readable to check a code, so it
    # is stored as is -- like the database's other contents, it is protected by
    # whoever can read the file (see recover.py for the same reasoning).
    # `totp_pending_secret` holds an enrolment until a first code confirms it.
    for col, decl in (("totp_enabled", "INTEGER NOT NULL DEFAULT 0"),
                      ("totp_secret", "TEXT"), ("totp_pending_secret", "TEXT"),
                      ("totp_last_step", "INTEGER"), ("totp_enabled_at", "TEXT")):
        if col not in cols:
            conn.execute(f"ALTER TABLE users ADD COLUMN {col} {decl}")


def _migrate_sessions(conn: sqlite3.Connection) -> None:
    """v0.33: sessions became families of rotating tokens.

    A token issued before then has no family and no short expiry, so it can't
    take part in rotation. Those sessions are ended: everyone signs in once
    after the upgrade, and no long-lived token is left behind.
    """
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(sessions)").fetchall()}
    if "family" not in cols:
        conn.execute("ALTER TABLE sessions ADD COLUMN family TEXT")
        conn.execute("ALTER TABLE sessions ADD COLUMN token_expires_at TEXT")
        conn.execute("ALTER TABLE sessions ADD COLUMN superseded_at TEXT")
    conn.execute("DELETE FROM sessions WHERE family IS NULL OR token_expires_at IS NULL")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_family ON sessions(family)")


def _migrate_legacy_alerts(conn: sqlite3.Connection) -> None:
    """Drop a pre-v0.3 alerts table that used an autoincrement integer id.

    Alerts are derived data -- a pure function of events and policy -- so
    dropping the old table is lossless: startup rescans and rebuilds every
    alert with its new deterministic id. Analyst state in alert_state is keyed
    by that deterministic id and is untouched here.
    """
    exists = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'alerts'"
    ).fetchone()
    if not exists:
        return
    cols = conn.execute("PRAGMA table_info(alerts)").fetchall()
    id_col = next((c for c in cols if c["name"] == "id"), None)
    names = {c["name"] for c in cols}
    # Any missing column means the table predates a version that added one.
    # Alerts are derived data, so dropping and rebuilding is lossless.
    has_columns = {"attack", "source_tool", "validated", "evidence"} <= names
    outdated = (id_col is not None and (id_col["type"] or "").upper() == "INTEGER") or not has_columns
    if outdated:
        # Old schema (integer id, or pre-v0.4 without the attack column). Alerts
        # are derived, so dropping is lossless: startup rescans and rebuilds them
        # with the current shape. alert_state (keyed by deterministic id) stays.
        conn.execute("DROP TABLE alerts")


def backend() -> str:
    return "postgresql" if DATABASE_URL else "sqlite"


@contextmanager
def get_conn(path: Path | None = None) -> Iterator[sqlite3.Connection]:
    if path is None and DATABASE_URL:
        import pgcompat
        conn = pgcompat.Connection(DATABASE_URL, pgcompat.serial_tables(SCHEMA),
                                   password=DATABASE_PASSWORD)
        try:
            yield conn
        finally:
            conn.close()
        return
    # A generous busy timeout: writers now queue for the ledger head (v0.21)
    # rather than racing past each other.
    conn = sqlite3.connect(path or DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
    finally:
        conn.close()


# Event storage

def _migrate_ledger(conn: sqlite3.Connection) -> None:
    """Bring an existing database onto the hash chain.

    Adds the hash columns if they predate v0.9 and backfills the chain over
    whatever is already stored, in insertion order. Backfilling cannot prove
    anything about edits made *before* the ledger existed -- it establishes the
    baseline from which tampering becomes detectable, which is the honest thing
    it can offer.
    """
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(events)")}
    if "prev_hash" not in cols:
        conn.execute("ALTER TABLE events ADD COLUMN prev_hash TEXT")
    if "entry_hash" not in cols:
        conn.execute("ALTER TABLE events ADD COLUMN entry_hash TEXT")

    unchained = conn.execute(
        "SELECT COUNT(*) AS n FROM events WHERE entry_hash IS NULL"
    ).fetchone()["n"]
    head_row = conn.execute("SELECT * FROM ledger_head WHERE id = 1").fetchone()

    if unchained == 0 and head_row is not None:
        return  # already chained

    rows = conn.execute("SELECT * FROM events ORDER BY id ASC").fetchall()
    events = [_row_to_event(r) for r in rows]
    chain = ledger.compute_chain(events)
    for row, (prev, entry) in zip(rows, chain):
        conn.execute("UPDATE events SET prev_hash = ?, entry_hash = ? WHERE id = ?",
                     (prev, entry, row["id"]))
    head = chain[-1][1] if chain else ledger.GENESIS_HASH
    _write_ledger_head(conn, len(chain), head)


def _write_ledger_head(conn: sqlite3.Connection, count: int, head: str) -> None:
    conn.execute(
        """INSERT INTO ledger_head (id, entry_count, head_hash, updated_at)
           VALUES (1, ?, ?, datetime('now'))
           ON CONFLICT(id) DO UPDATE SET
             entry_count = excluded.entry_count,
             head_hash   = excluded.head_hash,
             updated_at  = excluded.updated_at""",
        (count, head),
    )


def get_ledger_head(conn: sqlite3.Connection) -> dict[str, Any]:
    """The recorded head: what the ledger should end on. Export this somewhere
    the database's owner does not control and truncation stops being deniable."""
    row = conn.execute("SELECT * FROM ledger_head WHERE id = 1").fetchone()
    if row is None:
        return {"entry_count": 0, "head_hash": ledger.GENESIS_HASH, "updated_at": None}
    return {"entry_count": row["entry_count"], "head_hash": row["head_hash"],
            "updated_at": row["updated_at"]}


def ledger_entries(conn: sqlite3.Connection, through_id: int | None = None) -> list[dict[str, Any]]:
    """Every entry in insertion order (up to `through_id`, if given), with its
    stored chain hashes, ready for `ledger.verify_chain`."""
    if through_id is None:
        rows = conn.execute("SELECT * FROM events ORDER BY id ASC").fetchall()
    else:
        rows = conn.execute("SELECT * FROM events WHERE id <= ? ORDER BY id ASC", (through_id,)).fetchall()
    out = []
    for r in rows:
        e = _row_to_event(r)
        e["prev_hash"] = r["prev_hash"]
        e["entry_hash"] = r["entry_hash"]
        out.append(e)
    return out


class ArchivedPosition(LookupError):
    """A ledger position whose entry has been moved into an archive file."""


def ledger_archives(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Every archive taken, oldest first (v0.41)."""
    return [dict(r) for r in conn.execute("SELECT * FROM ledger_archives ORDER BY id ASC")]


def ledger_checkpoint(conn: sqlite3.Connection) -> tuple[int, str]:
    """(entries archived so far, the hash the first stored entry chains from)."""
    row = conn.execute("SELECT end_count, end_hash FROM ledger_archives ORDER BY id DESC LIMIT 1").fetchone()
    return (int(row["end_count"]), row["end_hash"]) if row else (0, ledger.GENESIS_HASH)


def ledger_hash_at(conn: sqlite3.Connection, position: int) -> str | None:
    """The stored entry hash at a position (1 is the first entry), i.e. what
    the head was when the ledger had that many entries (v0.34). None past the
    end. A position inside an archive (v0.41) is answered where an archive
    starts or ends, and otherwise raises ArchivedPosition naming the file."""
    if position <= 0:
        return ledger.GENESIS_HASH
    archived, start = ledger_checkpoint(conn)
    if position <= archived:
        for a in ledger_archives(conn):
            if position == a["end_count"]:
                return a["end_hash"]
            if a["start_count"] < position < a["end_count"]:
                raise ArchivedPosition(a["file_name"])
        raise ArchivedPosition("an archive")
    row = conn.execute("SELECT entry_hash FROM events ORDER BY id ASC LIMIT 1 OFFSET ?",
                       (position - archived - 1,)).fetchone()
    return row["entry_hash"] if row is not None else None


def insert_event(conn: sqlite3.Connection, event: dict[str, Any]) -> int:
    # Chain this event to the current head before storing it, so the ledger is
    # append-only by construction rather than by convention.
    #
    # The head must be read inside the write lock (v0.21). sqlite3 only begins
    # a transaction at the first INSERT, so the SELECT below used to run with no
    # lock held: two concurrent requests read the same head, both chained to
    # it, and the ledger forked -- verification then reported tampering that
    # never happened, and hid any real tampering after the fork. BEGIN
    # IMMEDIATE takes the write lock first, so heads are read one at a time.
    #
    # v0.35: on PostgreSQL the lock is taken even inside a transaction. There a
    # plain SELECT already opens one (SQLite's does not), so a request that read
    # something before writing an event skipped the lock entirely. The advisory
    # lock can be taken again inside the transaction that holds it; SQLite's
    # BEGIN can't, and there a transaction that has already written holds the
    # write lock anyway.
    if not conn.in_transaction or getattr(conn, "relock_in_transaction", False):
        conn.execute("BEGIN IMMEDIATE")
    head = get_ledger_head(conn)
    prev = head["head_hash"]
    entry = ledger.entry_hash(prev, event)

    cur = conn.execute(
        """INSERT INTO events (timestamp, actor_id, actor_type, task, event_type,
                               target, metadata, prev_hash, entry_hash)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            event["timestamp"],
            event["actor_id"],
            event.get("actor_type", "unknown"),
            event.get("task"),
            event["event_type"],
            event["target"],
            json.dumps(event.get("metadata", {})),
            prev,
            entry,
        ),
    )
    _write_ledger_head(conn, head["entry_count"] + 1, entry)
    return cur.lastrowid


def known_finding_ids(conn: sqlite3.Connection, tool: str,
                      finding_ids: list[str], actor_id: str | None = None) -> set[str]:
    """Which of these finding ids this store has already ingested from `tool`.

    The envelope's id is a function of the finding's content, so re-running an
    emitter over unchanged input yields the same ids. Without this check every
    nightly scan would deposit another copy of the same findings and the counts
    would climb for no reason -- the id rule exists precisely so a consumer can
    tell "again" from "new".

    Scoped to one tool, because the envelope is explicit that two tools may
    legitimately produce the same id about the same subject -- and, since
    v0.21, to one subject. Scoped to the tool alone, a client could post a
    finding about a decoy with the id a real scanner would later compute for a
    production host, and the real finding was then skipped as "already known".
    """
    if not finding_ids:
        return set()
    out: set[str] = set()
    # Chunked to stay well under SQLite's parameter limit on a large envelope.
    for start in range(0, len(finding_ids), 400):
        chunk = finding_ids[start:start + 400]
        placeholders = ",".join("?" * len(chunk))
        rows = conn.execute(
            f"""SELECT json_extract(metadata, '$.finding.id') AS fid
                FROM events
                WHERE event_type = 'finding'
                  AND json_extract(metadata, '$.source.tool') = ?
                  AND (CAST(? AS TEXT) IS NULL OR actor_id = ?)
                  AND json_extract(metadata, '$.finding.id') IN ({placeholders})""",
            (tool, actor_id, actor_id, *chunk),
        ).fetchall()
        out.update(r["fid"] for r in rows if r["fid"])
    return out


# Timestamps go down to the second, so events often share one. `id` breaks the
# tie in the order they arrived (v0.34.1). SQLite happened to return ties that
# way anyway; PostgreSQL returns them in whatever order they sit on disk, which
# changes when a row is updated, so the detectors and the timeline could see
# same-second events out of order.
def get_events_for_actor(conn: sqlite3.Connection, actor_id: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM events WHERE actor_id = ? ORDER BY timestamp ASC, id ASC", (actor_id,)
    ).fetchall()
    return [_row_to_event(r) for r in rows]


def latest_events_for_actor(conn: sqlite3.Connection, actor_id: str, limit: int) -> list[dict[str, Any]]:
    """An actor's newest `limit` events, oldest first (v1.64)."""
    rows = conn.execute("SELECT * FROM events WHERE actor_id = ? ORDER BY timestamp DESC, id DESC LIMIT ?",
                        (actor_id, limit)).fetchall()
    return [_row_to_event(r) for r in reversed(rows)]


def activity(conn: sqlite3.Connection, since: str, before: str) -> list[dict[str, Any]]:
    """Every event from `since` up to `before`, as little of each as a report needs (v1.65)."""
    return [dict(r) for r in conn.execute("SELECT id, timestamp, actor_id, actor_type, event_type, target FROM events "
                                          "WHERE timestamp >= ? AND timestamp < ? ORDER BY timestamp, id", (since, before))]


def tool_calls(conn: sqlite3.Connection, since: str, before: str) -> list[dict[str, Any]]:
    """The tool calls in a period: who, when, which tool and on what (v1.65)."""
    out = []
    for r in conn.execute("SELECT id, timestamp, actor_id, event_type, target, metadata FROM events WHERE event_type = 'tool_call' "
                          "AND timestamp >= ? AND timestamp < ? ORDER BY timestamp, id", (since, before)):
        try:
            tool = json.loads(r["metadata"] or "{}").get("tool")
        except (ValueError, AttributeError):
            tool = None
        out.append({**{k: r[k] for k in ("id", "timestamp", "actor_id", "event_type", "target")}, "tool": tool})
    return out


def session_rows(conn: sqlite3.Connection, since: str, limit: int = 60_000) -> list[dict[str, Any]]:
    """What AI agents did from `since` on, oldest first, without what came
    back to them unless it raised an alert: that's most of the bytes (v1.68)."""
    rows = conn.execute("SELECT * FROM events WHERE timestamp >= ? AND actor_type = 'ai_agent' "
                        "AND (event_type != 'tool_result' OR id IN (SELECT event_id FROM alerts)) "
                        "ORDER BY timestamp DESC, id DESC LIMIT ?", (since, limit)).fetchall()
    return [_row_to_event(r) for r in reversed(rows)]


def event_by_id(conn: sqlite3.Connection, event_id: int) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
    return _row_to_event(row) if row else None


def agent_events_between(conn: sqlite3.Connection, agent: str, since: str, before: str, limit: int = 20_000) -> list[dict[str, Any]]:
    """An agent's events and its subagents' (`agent:reviewer`), oldest first (v1.68)."""
    rows = conn.execute("SELECT * FROM events WHERE (actor_id = ? OR substr(actor_id, 1, ?) = ?) AND timestamp >= ? AND timestamp <= ? "
                        "ORDER BY timestamp, id LIMIT ?", (agent, len(agent) + 1, agent + ":", since, before, limit)).fetchall()
    return [_row_to_event(r) for r in rows]


def first_event_at(conn: sqlite3.Connection, skip: int = 0) -> list[dict[str, Any]]:
    """The oldest events by time, enough of them to look past the sample data (v1.65)."""
    return [dict(r) for r in conn.execute("SELECT timestamp, actor_id, event_type, target FROM events ORDER BY timestamp, id LIMIT ?", (skip + 1,))]


def events_of_types(conn: sqlite3.Connection, types: list[str], since: str | None = None,
                    limit: int = 20_000) -> list[dict[str, Any]]:
    """The newest `limit` events of these types (from `since` on, when given),
    oldest first (v1.1)."""
    marks = ", ".join("?" for _ in types)
    where = f"event_type IN ({marks})" + (" AND timestamp >= ?" if since else "")
    params: list[Any] = list(types) + ([since] if since else [])
    rows = conn.execute(f"SELECT * FROM events WHERE {where} ORDER BY timestamp DESC, id DESC LIMIT ?",
                        (*params, limit)).fetchall()
    return [_row_to_event(r) for r in reversed(rows)]


def get_events_for_actor_after(conn: sqlite3.Connection, actor_id: str,
                               after_id: int) -> list[dict[str, Any]]:
    """An actor's events stored after `after_id`, in the usual order (v0.41)."""
    rows = conn.execute(
        "SELECT * FROM events WHERE actor_id = ? AND id > ? ORDER BY timestamp ASC, id ASC",
        (actor_id, after_id)).fetchall()
    return [_row_to_event(r) for r in rows]


def get_events_for_actor_since(conn: sqlite3.Connection, actor_id: str,
                               since: str) -> list[dict[str, Any]]:
    """An actor's events from `since` on, in the usual order (v0.46)."""
    rows = conn.execute(
        "SELECT * FROM events WHERE actor_id = ? AND timestamp >= ? ORDER BY timestamp ASC, id ASC",
        (actor_id, since)).fetchall()
    return [_row_to_event(r) for r in rows]


def actor_mark(conn: sqlite3.Connection, actor_id: str, through_id: int) -> tuple[int, str | None]:
    """(how many of an actor's events have ids up to `through_id`, the ledger
    hash of event `through_id`) (v0.41).

    A resumed scan compares this with what it saw. The hash commits to every
    event stored before that one, so a rolled-back write whose id SQLite later
    hands to a different event, an archive or a reset all change the mark.
    """
    n = conn.execute("SELECT COUNT(*) FROM events WHERE actor_id = ? AND id <= ?",
                     (actor_id, through_id)).fetchone()[0]
    row = conn.execute("SELECT entry_hash FROM events WHERE id = ?", (through_id,)).fetchone()
    return int(n), (row[0] if row else None)


def get_all_events(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT * FROM events ORDER BY timestamp ASC, id ASC").fetchall()
    return [_row_to_event(r) for r in rows]


def distinct_actors(conn: sqlite3.Connection) -> list[tuple[str, str]]:
    rows = conn.execute(
        "SELECT DISTINCT actor_id, actor_type FROM events ORDER BY actor_id, actor_type"
    ).fetchall()
    return [(r["actor_id"], r["actor_type"]) for r in rows]


def distinct_alert_categories(conn: sqlite3.Connection) -> list[str]:
    """The set of alert categories currently present, used to validate a
    natural-language query's proposed category filters."""
    rows = conn.execute(
        "SELECT DISTINCT category FROM alerts ORDER BY category"
    ).fetchall()
    return [r["category"] for r in rows]


def _row_to_event(r: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": r["id"],
        "timestamp": r["timestamp"],
        "actor_id": r["actor_id"],
        "actor_type": r["actor_type"],
        "task": r["task"],
        "event_type": r["event_type"],
        "target": r["target"],
        "metadata": json.loads(r["metadata"]),
    }


#Alert storage

_ALERT_COLUMNS = ("id", "event_id", "actor_id", "actor_type", "timestamp", "severity", "category",
                  "message", "target", "attack", "source_tool", "validated", "evidence")


def _alert_row(a: dict[str, Any]) -> tuple:
    return (a["id"], a["event_id"], a["actor_id"], a["actor_type"], a["timestamp"],
            a["severity"], a["category"], a["message"], a["target"],
            json.dumps(a.get("attack", [])),
            a.get("source_tool"),
            None if a.get("validated") is None else int(bool(a["validated"])),
            a.get("evidence"))


def replace_alerts_for_actor(conn: sqlite3.Connection, actor_id: str, alerts: list[dict[str, Any]]) -> None:
    """Make the stored alerts for one actor exactly `alerts`.

    Alert ids are deterministic (see detectors.alert_identity), so an unchanged
    alert keeps its id. Analyst state in alert_state is keyed on that id and is
    not touched here, so it survives.

    Until v0.41 this deleted every alert the actor had and inserted them all
    again, which for a noisy agent meant rewriting thousands of rows to add
    one. Now only rows that are new, gone or different are written; the result
    is the same table.
    """
    cols = ", ".join(_ALERT_COLUMNS)
    have: dict[str, tuple] = {}
    for r in conn.execute(f"SELECT {cols} FROM alerts WHERE actor_id = ?", (actor_id,)):
        row = tuple(r[c] for c in _ALERT_COLUMNS)   # by name: PostgreSQL rows are dicts
        have[row[0]] = row
    want: dict[str, tuple] = {}
    for a in alerts:
        row = _alert_row(a)
        if row[0] in want:
            raise sqlite3.IntegrityError(f"alert id {row[0]} appears twice")
        want[row[0]] = row
    stale = [(i,) for i, row in have.items() if want.get(i) != row]
    fresh = [row for i, row in want.items() if have.get(i) != row]
    if stale:
        conn.executemany("DELETE FROM alerts WHERE id = ?", stale)
    if fresh:
        conn.executemany(f"INSERT INTO alerts ({cols}) VALUES ({', '.join('?' * len(_ALERT_COLUMNS))})", fresh)


def add_alerts(conn: sqlite3.Connection, alerts: list[dict[str, Any]]) -> None:
    """Store alerts that a resumed scan has just added (v0.41).

    The scan only ever appends, so the actor's earlier alerts are already in
    the table. One that is there already (another server process stored it
    first, from the same events) is left as it is: same events, same alert.
    """
    if alerts:
        cols = ", ".join(_ALERT_COLUMNS)
        conn.executemany(f"INSERT INTO alerts ({cols}) VALUES ({', '.join('?' * len(_ALERT_COLUMNS))}) "
                         "ON CONFLICT (id) DO NOTHING", [_alert_row(a) for a in alerts])


# The test for "an active rule hides this alert" (v0.42), shared by every query
# that needs it so they can't disagree. `?` is the current time. Shadowfax's
# own accounts are never hidden, whatever a rule says.
_SUPPRESSED_BY = """(SELECT MIN(x.id) FROM suppressions x
       WHERE x.category = a.category AND x.ended_at IS NULL AND x.expires_at > ?
         AND a.actor_id LIKE x.actor_like ESCAPE '\\' AND a.target LIKE x.target_like ESCAPE '\\'
         AND a.actor_id NOT LIKE 'shadowfax-%')"""
SUPPRESSION_MODES = ("hide", "include", "only")


def _now_iso() -> str:
    return _naive_now().isoformat()


def _visible(mode: str, now: str) -> tuple[str, list[Any]]:
    """A WHERE clause (or "") for which alerts to return, given a mode."""
    if mode == "hide":
        return f"{_SUPPRESSED_BY} IS NULL", [now]
    if mode == "only":
        return f"{_SUPPRESSED_BY} IS NOT NULL", [now]
    if mode == "include":
        return "", []
    raise ValueError(f"suppressed must be one of {', '.join(SUPPRESSION_MODES)}")


def query_alerts(
    conn: sqlite3.Connection,
    severity: list[str] | None = None,
    actor_type: list[str] | None = None,
    actor_id: str | None = None,
    category: list[str] | None = None,
    search: str | None = None,
    since: str | None = None,
    until: str | None = None,
    limit: int = 500,
    suppressed: str = "hide",
) -> list[dict[str, Any]]:
    """Alerts, newest first. `suppressed` (v0.42): "hide" leaves out alerts an
    active rule mutes (the default, everywhere), "include" returns them too
    and "only" returns just them. Each row says which rule, if any, mutes it."""
    now = _now_iso()
    clauses, params = [], []
    vis, vis_params = _visible(suppressed, now)
    if vis:
        clauses.append(vis)
        params += vis_params
    if severity:
        clauses.append(f"a.severity IN ({','.join('?' * len(severity))})")
        params += severity
    if actor_type:
        clauses.append(f"a.actor_type IN ({','.join('?' * len(actor_type))})")
        params += actor_type
    if actor_id:
        clauses.append("a.actor_id = ?")
        params.append(actor_id)
    if category:
        clauses.append(f"a.category IN ({','.join('?' * len(category))})")
        params += category
    if search and search.strip().upper() in agent_risks.RISKS:
        # v1.69: `ASI04` finds everything under that risk.
        under = [c for c, ids in agent_risks.BY_CATEGORY.items() if search.strip().upper() in ids]
        clauses.append(f"(a.actor_type = 'ai_agent' AND a.category IN ({','.join('?' * len(under))}))")
        params += under
    elif search:
        clauses.append("(a.actor_id LIKE ? OR a.target LIKE ? OR a.message LIKE ? OR a.category LIKE ?)")
        like = f"%{search}%"
        params += [like, like, like, like]
    # Time bounds. Timestamps are stored as ISO-8601 strings, so a lexicographic
    # comparison is also chronological. Bound values are parameterised.
    if since:
        clauses.append("a.timestamp >= ?")
        params.append(since)
    if until:
        clauses.append("a.timestamp <= ?")
        params.append(until)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    # Left join analyst state so acknowledgement and assignment ride along with
    # each alert. State lives in its own table keyed by the deterministic id.
    rows = conn.execute(
        f"""SELECT a.*,
                   COALESCE(s.acknowledged, 0) AS acknowledged,
                   s.acknowledged_by AS acknowledged_by,
                   s.assigned_to     AS assigned_to,
                   s.note            AS note,
                   {_SUPPRESSED_BY} AS suppressed_by
            FROM alerts a
            LEFT JOIN alert_state s ON s.alert_id = a.id
            {where} ORDER BY a.timestamp DESC, a.event_id DESC, a.id ASC LIMIT ?""",
        (now, *params, limit),
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["acknowledged"] = bool(d["acknowledged"])
        d["attack"] = json.loads(d.get("attack") or "[]")
        d["owasp"] = agent_risks.describe(agent_risks.of(d))
        _hydrate_validated(d)
        out.append(d)
    return out


def _hydrate_validated(alert: dict[str, Any]) -> None:
    """SQLite has no boolean, so `validated` comes back 0/1 -- or None for an
    alert Shadowfax raised itself, where "did the emitter verify it" has no
    meaning. None is preserved rather than coerced to False: "nobody claimed
    this" and "somebody claimed it without checking" are different statements."""
    if alert.get("validated") is not None:
        alert["validated"] = bool(alert["validated"])


def set_alert_state(
    conn: sqlite3.Connection,
    alert_id: str,
    acknowledged: bool | None = None,
    acknowledged_by: str | None = None,
    assigned_to: str | None = None,
    note: str | None = None,
) -> dict[str, Any]:
    """Create or update analyst state for one alert, keyed by its stable id.

    Only the provided fields change; the rest keep their stored value. The
    alert row need not exist -- state is allowed to outlive or precede its
    alert, and reconnects by id when the alert is (re)computed.
    """
    existing = conn.execute(
        "SELECT acknowledged, acknowledged_by, assigned_to, note FROM alert_state WHERE alert_id = ?",
        (alert_id,),
    ).fetchone()
    current = dict(existing) if existing else {
        "acknowledged": 0, "acknowledged_by": None, "assigned_to": None, "note": None,
    }
    if acknowledged is not None:
        current["acknowledged"] = 1 if acknowledged else 0
    if acknowledged_by is not None:
        current["acknowledged_by"] = acknowledged_by
    if assigned_to is not None:
        current["assigned_to"] = assigned_to
    if note is not None:
        current["note"] = note
    conn.execute(
        """INSERT INTO alert_state (alert_id, acknowledged, acknowledged_by, assigned_to, note, updated_at)
           VALUES (?, ?, ?, ?, ?, datetime('now'))
           ON CONFLICT(alert_id) DO UPDATE SET
               acknowledged    = excluded.acknowledged,
               acknowledged_by = excluded.acknowledged_by,
               assigned_to     = excluded.assigned_to,
               note            = excluded.note,
               updated_at      = excluded.updated_at""",
        (alert_id, current["acknowledged"], current["acknowledged_by"],
         current["assigned_to"], current["note"]),
    )
    return {
        "alert_id": alert_id,
        "acknowledged": bool(current["acknowledged"]),
        "acknowledged_by": current["acknowledged_by"],
        "assigned_to": current["assigned_to"],
        "note": current["note"],
    }


def alert_counts(conn: sqlite3.Connection) -> dict[str, int]:
    """Alerts by severity, leaving out muted ones (v0.42)."""
    rows = conn.execute(f"SELECT severity, COUNT(*) as n FROM alerts a WHERE {_SUPPRESSED_BY} IS NULL "
                        "GROUP BY severity", (_now_iso(),)).fetchall()
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for r in rows:
        # An unrecognised severity should never reach the table -- ingest
        # validates the ladder -- but counting it would be better than crashing
        # the stats endpoint over a row nobody can explain.
        counts[r["severity"]] = r["n"]
    return counts


def alert_origin_counts(conn: sqlite3.Connection) -> dict[str, int]:
    """Alerts about machines (AI agents and service accounts) and about
    people, leaving out muted ones (v1.32): the two kinds of actor Shadowfax
    watches, for the top bar."""
    rows = conn.execute(f"SELECT actor_type, COUNT(*) as n FROM alerts a WHERE {_SUPPRESSED_BY} IS NULL "
                        "GROUP BY actor_type", (_now_iso(),)).fetchall()
    counts = {"machine": 0, "human": 0, "other": 0}
    for r in rows:
        kind = ("machine" if r["actor_type"] in ("ai_agent", "service_account")
                else "human" if r["actor_type"] == "human" else "other")
        counts[kind] += r["n"]
    return counts


def actor_risk_scores(conn: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    # `info` weighs nothing. The shared severity ladder carries five levels and
    # an informational finding is context, not risk -- a hundred of them must not
    # out-score one critical. This is the only change the ladder forces on
    # Shadowfax's scoring, and it is spelled out in findings-envelope.md.
    weight = {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}
    # Muted alerts (v0.42) carry no risk: a rule says someone looked and
    # decided they weren't worth anyone's time.
    rows = conn.execute("SELECT actor_id, MIN(actor_type) AS actor_type, severity, COUNT(*) AS n "
                        f"FROM alerts a WHERE {_SUPPRESSED_BY} IS NULL GROUP BY actor_id, severity",
                        (_now_iso(),)).fetchall()
    out: dict[str, dict[str, Any]] = {}
    for r in rows:
        d = out.setdefault(r["actor_id"], {"actor_type": r["actor_type"], "score": 0,
                                            "critical": 0, "high": 0, "medium": 0,
                                            "low": 0, "info": 0})
        d[r["severity"]] = r["n"]
        d["score"] += weight.get(r["severity"], 0) * r["n"]
    return out


def muted_count(conn: sqlite3.Connection) -> int:
    """How many stored alerts an active rule mutes right now (v0.42)."""
    return int(conn.execute(f"SELECT COUNT(*) AS n FROM alerts a WHERE {_SUPPRESSED_BY} IS NOT NULL",
                            (_now_iso(),)).fetchone()["n"])


def suppressed_ids(conn: sqlite3.Connection, alert_ids: list[str]) -> set[str]:
    """Which of these alerts an active rule mutes right now (v0.42)."""
    out: set[str] = set()
    now = _now_iso()
    for i in range(0, len(alert_ids), 500):
        chunk = alert_ids[i:i + 500]
        out |= {r["id"] for r in conn.execute(
            f"SELECT a.id FROM alerts a WHERE a.id IN ({','.join('?' * len(chunk))}) "
            f"AND {_SUPPRESSED_BY} IS NOT NULL", (*chunk, now))}
    return out


def _rule(r) -> dict[str, Any]:
    d = dict(r)
    d.pop("actor_like", None)
    d.pop("target_like", None)
    return d


def create_suppression(conn: sqlite3.Connection, *, category: str, actor: str, target: str,
                       reason: str, created_by: str, created_at: str, expires_at: str) -> dict[str, Any]:
    import suppress
    cur = conn.execute(
        """INSERT INTO suppressions (category, actor, target, actor_like, target_like, reason,
                                     created_by, created_at, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (category, actor, target, suppress.like(actor), suppress.like(target), reason,
         created_by, created_at, expires_at))
    return get_suppression(conn, int(cur.lastrowid))


def get_suppression(conn: sqlite3.Connection, rule_id: int) -> dict[str, Any] | None:
    r = conn.execute("SELECT * FROM suppressions WHERE id = ?", (rule_id,)).fetchone()
    return _rule(r) if r else None


def active_suppressions(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """The rules that mute something right now (v1.64)."""
    return [_rule(r) for r in conn.execute("SELECT * FROM suppressions WHERE ended_at IS NULL AND expires_at > ?", (_now_iso(),))]


def list_suppressions(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Every rule, newest first, with how many alerts each mutes right now
    (counted by the first active rule that matches, as the queue does)."""
    now = _now_iso()
    rules = [_rule(r) for r in conn.execute("SELECT * FROM suppressions ORDER BY id DESC")]
    hidden: dict[int, dict[str, int]] = {}
    for r in conn.execute(f"SELECT {_SUPPRESSED_BY} AS rule_id, a.severity, COUNT(*) AS n FROM alerts a "
                          f"WHERE {_SUPPRESSED_BY} IS NOT NULL GROUP BY 1, a.severity", (now, now)):
        hidden.setdefault(int(r["rule_id"]), {})[r["severity"]] = int(r["n"])
    for rule in rules:
        rule["state"] = ("ended" if rule["ended_at"] else "expired" if rule["expires_at"] <= now else "active")
        rule["muting"] = hidden.get(rule["id"], {})
        rule["muting_total"] = sum(rule["muting"].values())
    return rules


def preview_suppression(conn: sqlite3.Connection, category: str, actor: str, target: str,
                        sample: int = 5) -> dict[str, Any]:
    """What a rule would mute if it were active now: counts by severity and a
    few examples. Alerts already muted by another rule are counted too."""
    import suppress
    sql = ("FROM alerts a WHERE a.category = ? AND a.actor_id LIKE ? ESCAPE '\\' "
           "AND a.target LIKE ? ESCAPE '\\' AND a.actor_id NOT LIKE 'shadowfax-%'")
    args = (category, suppress.like(actor), suppress.like(target))
    by_sev = {r["severity"]: int(r["n"]) for r in conn.execute(
        f"SELECT a.severity, COUNT(*) AS n {sql} GROUP BY a.severity", args)}
    examples = [dict(r) for r in conn.execute(
        f"SELECT a.id, a.actor_id, a.target, a.severity, a.timestamp, a.message {sql} "
        "ORDER BY a.timestamp DESC LIMIT ?", (*args, sample))]
    actors = int(conn.execute(f"SELECT COUNT(DISTINCT a.actor_id) AS n {sql}", args).fetchone()["n"])
    return {"by_severity": by_sev, "total": sum(by_sev.values()), "agents": actors, "examples": examples}


def end_suppression(conn: sqlite3.Connection, rule_id: int, ended_by: str, reason: str | None) -> None:
    conn.execute("UPDATE suppressions SET ended_at = ?, ended_by = ?, end_reason = ? "
                 "WHERE id = ? AND ended_at IS NULL", (_now_iso(), ended_by, reason, rule_id))


def known_categories(conn: sqlite3.Connection) -> set[str]:
    return {r["category"] for r in conn.execute("SELECT DISTINCT category FROM alerts")}


def event_count(conn: sqlite3.Connection) -> int:
    return int(conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()["n"])


#Policy

def get_policy(conn: sqlite3.Connection) -> dict[str, Any] | None:
    row = conn.execute("SELECT data FROM policy WHERE id = 1").fetchone()
    return json.loads(row["data"]) if row else None


def set_policy(conn: sqlite3.Connection, policy: dict[str, Any]) -> None:
    conn.execute(
        """INSERT INTO policy (id, data, updated_at) VALUES (1, ?, datetime('now'))
           ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated_at = datetime('now')""",
        (json.dumps(policy),),
    )


def get_engine_version(conn: sqlite3.Connection) -> str | None:
    row = conn.execute("SELECT version FROM engine_state WHERE id = 1").fetchone()
    return row["version"] if row else None


def set_engine_version(conn: sqlite3.Connection, version: str) -> None:
    conn.execute(
        """INSERT INTO engine_state (id, version) VALUES (1, ?)
           ON CONFLICT(id) DO UPDATE SET version = excluded.version""", (version,))


def alert_row_count(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COUNT(*) AS n FROM alerts").fetchone()["n"]


def case_events(conn: sqlite3.Connection, actor_id: str, targets: list[str]) -> list[dict[str, Any]]:
    """Case notes and updates (v0.35) about the given subjects, in the order
    they were written."""
    if not targets:
        return []
    marks = ",".join("?" * len(targets))
    rows = conn.execute(
        f"SELECT * FROM events WHERE actor_id = ? AND target IN ({marks}) ORDER BY id ASC",
        (actor_id, *targets)).fetchall()
    return [_row_to_event(r) for r in rows]


def case_note_counts(conn: sqlite3.Connection, actor_id: str, note_type: str) -> dict[str, int]:
    """How many notes each subject has, keyed `alert:<id>` / `incident:<id>`."""
    rows = conn.execute(
        "SELECT target, COUNT(*) AS n FROM events WHERE actor_id = ? AND event_type = ? "
        "GROUP BY target", (actor_id, note_type)).fetchall()
    return {r["target"]: r["n"] for r in rows}


def get_alert(conn: sqlite3.Connection, alert_id: str) -> dict[str, Any] | None:
    """One alert with its analyst state merged in, or None if it doesn't exist."""
    row = conn.execute(
        f"""SELECT a.*,
                  COALESCE(s.acknowledged, 0) AS acknowledged,
                  s.acknowledged_by AS acknowledged_by,
                  s.assigned_to     AS assigned_to,
                  s.note            AS note,
                  {_SUPPRESSED_BY} AS suppressed_by
           FROM alerts a
           LEFT JOIN alert_state s ON s.alert_id = a.id
           WHERE a.id = ?""",
        (_now_iso(), alert_id),
    ).fetchone()
    if row is None:
        return None
    d = dict(row)
    d["acknowledged"] = bool(d["acknowledged"])
    d["attack"] = json.loads(d.get("attack") or "[]")
    d["owasp"] = agent_risks.describe(agent_risks.of(d))
    _hydrate_validated(d)
    return d


def wipe_all(conn: sqlite3.Connection) -> None:
    # Reset clears activity data only. Users, sessions, API keys and recorded
    # sign-in attempts are left alone -- a data reset should not log you out,
    # delete your admin account, or quietly lift an active lockout. Clearing a
    # lockout is its own explicit, audited action (see the unlock endpoint).
    conn.execute("DELETE FROM alerts")
    conn.execute("DELETE FROM alert_state")
    conn.execute("DELETE FROM events")
    conn.execute("DELETE FROM policy")
    # The ledger restarts from genesis along with the events it describes. A
    # reset is an explicit, authorised wipe -- not a silent edit -- so the head
    # is reset openly rather than left claiming entries that no longer exist.
    conn.execute("DELETE FROM ledger_archives")
    conn.execute("DELETE FROM suppressions")
    _write_ledger_head(conn, 0, ledger.GENESIS_HASH)


# Authentication: users

def count_users(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]


def create_user(conn: sqlite3.Connection, username: str, password_hash: str,
                salt: str, role: str, must_change: bool = False) -> dict[str, Any]:
    cur = conn.execute(
        "INSERT INTO users (username, password_hash, salt, role, must_change_password) "
        "VALUES (?, ?, ?, ?, ?)",
        (username, password_hash, salt, role, 1 if must_change else 0),
    )
    return {"id": cur.lastrowid, "username": username, "role": role,
            "must_change_password": bool(must_change)}


def get_user_by_username(conn: sqlite3.Connection, username: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    return dict(row) if row else None


def list_users(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT id, username, role, created_at, must_change_password, password_changed_at, "
        "disabled, disabled_at, totp_enabled FROM users ORDER BY username"
    ).fetchall()
    return [dict(r) for r in rows]


# Authentication: sessions

# How long a token keeps working after a refresh replaced it (v0.33), so a
# request already on its way with the old one doesn't fail.
SESSION_GRACE_SECONDS = 30


def _parse_utc(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def create_session(conn: sqlite3.Connection, token_fp: str, user_id: int, expires_at: str,
                   token_expires_at: str, family: str | None = None) -> str:
    """Store a token. A new sign-in starts a new family; a refresh passes the
    family it belongs to. Returns the family."""
    family = family or secrets.token_hex(16)
    conn.execute(
        "INSERT INTO sessions (token_fp, user_id, expires_at, family, token_expires_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (token_fp, user_id, expires_at, family, token_expires_at),
    )
    return family


def get_session_row(conn: sqlite3.Connection, token_fp: str) -> dict[str, Any] | None:
    """One token's row with its user, whatever state it is in. For refresh,
    which has to tell a replaced token from an unknown one."""
    row = conn.execute(
        """SELECT s.token_fp, s.family, s.expires_at, s.token_expires_at, s.superseded_at,
                  u.id, u.username, u.role, u.must_change_password, u.totp_enabled, u.disabled
           FROM sessions s JOIN users u ON u.id = s.user_id
           WHERE s.token_fp = ?""",
        (token_fp,),
    ).fetchone()
    return dict(row) if row is not None else None


def token_state(row: dict[str, Any], now: datetime | None = None) -> str:
    """What a token row is worth right now: 'live', 'grace' (replaced moments
    ago, still accepted), 'replaced' (replaced longer ago), 'idle' (never
    refreshed in time) or 'ended' (the session's absolute end has passed)."""
    now = now or _utc_now()
    ends = _parse_utc(row.get("expires_at"))
    if ends is None or ends <= now:
        return "ended"
    superseded = _parse_utc(row.get("superseded_at"))
    if superseded is not None:
        age = (now - superseded).total_seconds()
        return "grace" if age <= SESSION_GRACE_SECONDS else "replaced"
    token_ends = _parse_utc(row.get("token_expires_at"))
    if token_ends is None or token_ends <= now:
        return "idle"
    return "live"


def _session_user(row: dict[str, Any]) -> dict[str, Any]:
    return {"id": row["id"], "username": row["username"], "role": row["role"],
            "must_change_password": bool(row["must_change_password"]),
            "totp_enabled": bool(row["totp_enabled"]), "family": row["family"]}


def get_session_user(conn: sqlite3.Connection, token_fp: str) -> dict[str, Any] | None:
    """The user behind a token that may be used right now, or None.

    A session whose time is up, or whose current token was not refreshed in
    time, is deleted as it is found, so dead tokens don't pile up. A replaced
    token is kept (until the session ends) so that presenting it to refresh
    again can be recognised as reuse.
    """
    row = get_session_row(conn, token_fp)
    if row is None or row["disabled"]:
        return None
    state = token_state(row)
    if state in ("ended", "idle"):
        delete_session_family(conn, row["family"])
        conn.commit()
        return None
    if state == "replaced":
        return None
    return _session_user(row)


def session_family_alive(conn: sqlite3.Connection, token_fp: str) -> dict[str, Any] | None:
    """The user, if the session this token belongs to is still going, through
    any number of refreshes. The live stream uses this: it outlives the token
    it was opened with."""
    row = get_session_row(conn, token_fp)
    if row is None or row["disabled"]:
        return None
    for r in conn.execute("SELECT token_fp FROM sessions WHERE family = ? AND superseded_at IS NULL",
                          (row["family"],)).fetchall():
        current = get_session_row(conn, r["token_fp"])
        if current is not None and token_state(current) == "live":
            return _session_user(current)
    return None


def rotate_session(conn: sqlite3.Connection, old: dict[str, Any], new_fp: str,
                   token_expires_at: str) -> None:
    """Replace a token with a new one in the same session. The caller holds the
    write lock, so two refreshes of one token cannot both succeed."""
    create_session(conn, new_fp, old["id"], old["expires_at"], token_expires_at,
                   family=old["family"])
    conn.execute("UPDATE sessions SET superseded_at = ? WHERE token_fp = ?",
                 (_iso(_utc_now()), old["token_fp"]))


def delete_session_family(conn: sqlite3.Connection, family: str | None) -> None:
    if family:
        conn.execute("DELETE FROM sessions WHERE family = ?", (family,))


def delete_session(conn: sqlite3.Connection, token_fp: str) -> None:
    """Sign out: end the whole session this token belongs to, including tokens
    it replaced, not only the one presented."""
    row = conn.execute("SELECT family FROM sessions WHERE token_fp = ?", (token_fp,)).fetchone()
    if row is not None:
        delete_session_family(conn, row["family"])


def trim_sessions(conn: sqlite3.Connection, user_id: int, keep: int) -> int:
    """Keep only a user's newest `keep` sessions (v0.44: the shared demo
    visitor, so anyone pressing the button repeatedly can't grow the table)."""
    rows = conn.execute("SELECT token_fp FROM sessions WHERE user_id = ? ORDER BY expires_at DESC, token_fp",
                        (user_id,)).fetchall()
    stale = [(r["token_fp"],) for r in rows[keep:]]
    if stale:
        conn.executemany("DELETE FROM sessions WHERE token_fp = ?", stale)
    return len(stale)


def delete_sessions_for_user(conn: sqlite3.Connection, user_id: int,
                             keep_fp: str | None = None) -> int:
    """End every session a user has -- except, optionally, the one asking.
    Returns how many sessions were ended."""
    keep_family = None
    if keep_fp is not None:
        row = conn.execute("SELECT family FROM sessions WHERE token_fp = ?", (keep_fp,)).fetchone()
        keep_family = row["family"] if row is not None else None
    families = {r["family"] for r in conn.execute(
        "SELECT family FROM sessions WHERE user_id = ?", (user_id,)).fetchall()}
    families.discard(keep_family)
    for fam in families:
        delete_session_family(conn, fam)
    return len(families)


def set_role(conn: sqlite3.Connection, user_id: int, role: str) -> None:
    conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))


def set_disabled(conn: sqlite3.Connection, user_id: int, disabled: bool) -> None:
    conn.execute("UPDATE users SET disabled = ?, disabled_at = ? WHERE id = ?",
                 (1 if disabled else 0, _iso(_utc_now()) if disabled else None, user_id))


# Two-factor (v0.25)

def set_totp_pending(conn: sqlite3.Connection, user_id: int, secret: str | None) -> None:
    conn.execute("UPDATE users SET totp_pending_secret = ? WHERE id = ?", (secret, user_id))


def enable_totp(conn: sqlite3.Connection, user_id: int, secret: str, step: int,
                recovery_fps: list[str]) -> None:
    conn.execute(
        """UPDATE users SET totp_enabled = 1, totp_secret = ?, totp_pending_secret = NULL,
                            totp_last_step = ?, totp_enabled_at = ? WHERE id = ?""",
        (secret, step, _iso(_utc_now()), user_id))
    conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))
    conn.executemany("INSERT INTO recovery_codes (user_id, code_fp) VALUES (?, ?)",
                     [(user_id, fp) for fp in recovery_fps])


def replace_recovery_codes(conn: sqlite3.Connection, user_id: int,
                           recovery_fps: list[str]) -> None:
    conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))
    conn.executemany("INSERT INTO recovery_codes (user_id, code_fp) VALUES (?, ?)",
                     [(user_id, fp) for fp in recovery_fps])


def disable_totp(conn: sqlite3.Connection, user_id: int) -> None:
    conn.execute(
        """UPDATE users SET totp_enabled = 0, totp_secret = NULL, totp_pending_secret = NULL,
                            totp_last_step = NULL, totp_enabled_at = NULL WHERE id = ?""",
        (user_id,))
    conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))


def set_totp_last_step(conn: sqlite3.Connection, user_id: int, step: int) -> None:
    conn.execute("UPDATE users SET totp_last_step = ? WHERE id = ?", (step, user_id))


def use_recovery_code(conn: sqlite3.Connection, user_id: int, code_fp: str) -> int | None:
    """Spend a recovery code. Returns how many remain, or None if it was not a
    live code for this user."""
    cur = conn.execute(
        "UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_fp = ? AND used_at IS NULL",
        (_iso(_utc_now()), user_id, code_fp))
    if cur.rowcount != 1:
        return None
    return conn.execute(
        "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
        (user_id,)).fetchone()[0]


def recovery_codes_left(conn: sqlite3.Connection, user_id: int) -> int:
    return conn.execute(
        "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
        (user_id,)).fetchone()[0]


def actors_with_findings(conn: sqlite3.Connection) -> list[str]:
    """Every actor at least one ingested finding is about (v0.26)."""
    return [r[0] for r in conn.execute(
        "SELECT DISTINCT actor_id FROM events WHERE event_type = 'finding' ORDER BY actor_id")]


# Alert forwarding outbox (v0.31). Times are naive UTC ISO strings throughout,
# so the 'due' comparison is a plain string comparison that is also correct.

def _naive_now() -> datetime:
    return _utc_now().replace(tzinfo=None)



def forward_knows(conn: sqlite3.Connection, destination: str) -> bool:
    return conn.execute("SELECT 1 FROM forward_outbox WHERE destination = ? LIMIT 1",
                        (destination,)).fetchone() is not None


def forward_enqueue(conn: sqlite3.Connection, alert_ids: list[str], destination: str,
                    status: str = "pending") -> int:
    """Queue alerts not already in the outbox for this destination. Returns how
    many were new."""
    now = _iso(_naive_now())
    before = conn.total_changes
    conn.executemany(
        """INSERT OR IGNORE INTO forward_outbox
               (alert_id, destination, status, attempts, next_attempt_at, queued_at, updated_at)
           VALUES (?, ?, ?, 0, ?, ?, ?)""",
        [(a, destination, status, now if status == "pending" else None, now, now)
         for a in alert_ids])
    return conn.total_changes - before


def forward_due(conn: sqlite3.Connection, now: datetime, limit: int) -> list[dict[str, Any]]:
    rows = conn.execute(
        """SELECT * FROM forward_outbox WHERE status = 'pending' AND next_attempt_at <= ?
           ORDER BY queued_at, alert_id LIMIT ?""",
        (_iso(now), limit)).fetchall()
    return [dict(r) for r in rows]


def forward_mark(conn: sqlite3.Connection, alert_id: str, destination: str, status: str,
                 attempts: int, next_attempt_at: datetime | None, error: str | None) -> None:
    conn.execute(
        """UPDATE forward_outbox SET status = ?, attempts = ?, next_attempt_at = ?,
                                     last_error = ?, updated_at = ?
           WHERE alert_id = ? AND destination = ?""",
        (status, attempts, _iso(next_attempt_at) if next_attempt_at else None, error,
         _iso(_naive_now()), alert_id, destination))


def forward_status(conn: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for r in conn.execute("""SELECT destination, status, COUNT(*) AS n FROM forward_outbox
                             GROUP BY destination, status"""):
        out.setdefault(r["destination"], {})[r["status"]] = r["n"]
    for dest, info in out.items():
        last = conn.execute(
            """SELECT last_error, updated_at FROM forward_outbox
               WHERE destination = ? AND last_error IS NOT NULL
               ORDER BY updated_at DESC LIMIT 1""", (dest,)).fetchone()
        sent = conn.execute(
            """SELECT MAX(updated_at) FROM forward_outbox WHERE destination = ? AND status = 'sent'""",
            (dest,)).fetchone()[0]
        info["last_error"] = dict(last) if last else None
        info["last_sent_at"] = sent
    return out


def count_active_admins(conn: sqlite3.Connection) -> int:
    return conn.execute(
        "SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0").fetchone()[0]


def upgrade_password_hash(conn: sqlite3.Connection, user_id: int, password_hash: str,
                          salt: str) -> None:
    """The same password, stored under a stronger hash (v0.33). Unlike
    set_password, nothing about the password's history changes."""
    conn.execute("UPDATE users SET password_hash = ?, salt = ? WHERE id = ?",
                 (password_hash, salt, user_id))


def set_password(conn: sqlite3.Connection, user_id: int, password_hash: str, salt: str,
                 must_change: bool) -> None:
    conn.execute(
        """UPDATE users SET password_hash = ?, salt = ?, must_change_password = ?,
                            password_changed_at = ? WHERE id = ?""",
        (password_hash, salt, 1 if must_change else 0, _iso(_utc_now()), user_id),
    )


# Authentication: API keys

def create_api_key(conn: sqlite3.Connection, key_fp: str, prefix: str,
                   label: str | None, role: str) -> dict[str, Any]:
    cur = conn.execute(
        "INSERT INTO api_keys (key_fp, prefix, label, role) VALUES (?, ?, ?, ?)",
        (key_fp, prefix, label, role),
    )
    return {"id": cur.lastrowid, "prefix": prefix, "label": label, "role": role}


def get_api_key(conn: sqlite3.Connection, key_fp: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM api_keys WHERE key_fp = ?", (key_fp,)).fetchone()
    return dict(row) if row else None


def touch_api_key(conn: sqlite3.Connection, key_id: int) -> None:
    conn.execute("UPDATE api_keys SET last_used_at = ? WHERE id = ?", (_iso(_utc_now()), key_id))


def list_api_keys(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT id, prefix, label, role, created_at, last_used_at FROM api_keys ORDER BY id"
    ).fetchall()
    return [dict(r) for r in rows]


def delete_api_key(conn: sqlite3.Connection, key_id: int) -> bool:
    cur = conn.execute("DELETE FROM api_keys WHERE id = ?", (key_id,))
    return cur.rowcount > 0


# Authentication: sign-in attempts (v0.10)
#
# The throttle in throttle.py is a pure function; these are the only functions
# that give it something to be pure about. Timestamps are stored as UTC ISO
# strings, consistent with the rest of the schema, and parsed back to aware
# datetimes on the way out so the throttle never has to guess a timezone.

def record_login_attempt(conn: sqlite3.Connection, username: str, source: str,
                         outcome: str, at: datetime | None = None) -> None:
    """Record one sign-in attempt. `outcome` is 'failure', 'success' or 'locked'.

    Called for unknown usernames too -- the throttle must behave identically
    whether or not the account exists, or the endpoint becomes a way to discover
    which usernames are real.
    """
    cur = conn.execute(
        "INSERT INTO login_attempts (username, source, at, outcome) VALUES (?, ?, ?, ?)",
        (username, source, _iso(at or _utc_now()), outcome),
    )
    return cur.lastrowid


def withdraw_login_attempt(conn: sqlite3.Connection, attempt_id: int) -> None:
    """Remove one reserved attempt (v0.25) -- a sign-in whose password was right
    and which is only waiting for its second factor has not failed. Only that
    row: clearing the scope would let anyone holding the password reset the
    count between guesses at the code."""
    conn.execute("DELETE FROM login_attempts WHERE id = ?", (attempt_id,))


def recent_login_failures(conn: sqlite3.Connection, username: str, source: str,
                          since: datetime) -> list[datetime]:
    """Failure timestamps for one (username, source) scope since `since`.

    Scoped to the pair rather than the account on purpose: locking the account
    would let anyone who knows a username lock its owner out. See throttle.py.
    """
    rows = conn.execute(
        """SELECT at FROM login_attempts
           WHERE username = ? AND source = ? AND outcome = 'failure' AND at >= ?
           ORDER BY at ASC""",
        (username, source, _iso(since)),
    ).fetchall()
    return [ts for ts in (_parse_ts(r["at"]) for r in rows) if ts is not None]


def recent_source_failures(conn: sqlite3.Connection, source: str,
                           since: datetime) -> list[datetime]:
    """Failure timestamps for one source address, across every username tried.

    This is what catches spraying -- one attempt each at many accounts, where no
    single (username, source) scope ever reaches its own threshold.
    """
    rows = conn.execute(
        """SELECT at FROM login_attempts
           WHERE source = ? AND outcome = 'failure' AND at >= ?
           ORDER BY at ASC""",
        (source, _iso(since)),
    ).fetchall()
    return [ts for ts in (_parse_ts(r["at"]) for r in rows) if ts is not None]


def clear_login_failures(conn: sqlite3.Connection, username: str,
                         source: str | None = None) -> int:
    """Forget the failures for a username, optionally only from one source.

    Called on a successful sign-in, so an occasional typo never accumulates
    toward a lockout across weeks, and by the admin unlock endpoint.
    """
    if source is None:
        cur = conn.execute(
            "DELETE FROM login_attempts WHERE username = ? AND outcome = 'failure'",
            (username,),
        )
    else:
        cur = conn.execute(
            """DELETE FROM login_attempts
               WHERE username = ? AND source = ? AND outcome = 'failure'""",
            (username, source),
        )
    return cur.rowcount


def login_failure_scopes(conn: sqlite3.Connection,
                         since: datetime) -> list[dict[str, Any]]:
    """Every (username, source) with failures since `since`, and their times.

    Feeds the admin lockout view. The throttle decides what is *locked*; this
    only supplies the raw history, so there is one implementation of the rule.
    """
    rows = conn.execute(
        """SELECT username, source, at FROM login_attempts
           WHERE outcome = 'failure' AND at >= ?
           ORDER BY username, source, at ASC""",
        (_iso(since),),
    ).fetchall()
    scopes: dict[tuple[str, str], list[datetime]] = {}
    for r in rows:
        ts = _parse_ts(r["at"])
        if ts is not None:
            scopes.setdefault((r["username"], r["source"]), []).append(ts)
    return [{"username": u, "source": s, "failures": times}
            for (u, s), times in scopes.items()]


def prune_login_attempts(conn: sqlite3.Connection, before: datetime) -> int:
    """Drop attempts older than `before`. This table is operational state, not
    evidence -- the ledger holds what actually matters -- so it is safe to
    discard and would otherwise grow without bound under a sustained attack."""
    cur = conn.execute("DELETE FROM login_attempts WHERE at < ?", (_iso(before),))
    return cur.rowcount


def _parse_ts(value: str) -> datetime | None:
    """Parse a stored timestamp as naive UTC.

    Everything in this store is naive-UTC ISO text, and the throttle compares
    these against a clock in the same shape. Normalising an offset-carrying
    value here rather than at the call site means a mixed-format row cannot
    surface as a TypeError deep inside the sign-in path.

    Returns None rather than raising: one unparseable row should not be able to
    take down the sign-in endpoint. A dropped row can only ever make the
    throttle more permissive by one attempt, never less.
    """
    try:
        parsed = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


# -- threat intelligence (v0.39) ----------------------------------------------------

INTEL_FEED_COLUMNS = ("name", "kind", "url", "format", "field", "severity", "attack",
                      "description", "refresh_minutes", "enabled")


def intel_feeds(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Every feed, with how many indicators it lists now and has retired."""
    rows = conn.execute("SELECT * FROM intel_feeds ORDER BY id").fetchall()
    counts: dict[int, tuple[int, int]] = {}
    for r in conn.execute(
            """SELECT feed_id,
                      SUM(CASE WHEN retired_at IS NULL THEN 1 ELSE 0 END) AS active,
                      SUM(CASE WHEN retired_at IS NULL THEN 0 ELSE 1 END) AS retired
               FROM intel_indicators GROUP BY feed_id"""):
        counts[int(r["feed_id"])] = (int(r["active"] or 0), int(r["retired"] or 0))
    out = []
    for r in rows:
        d = dict(r)
        d["enabled"] = bool(d["enabled"])
        try:
            d["attack"] = json.loads(d.get("attack") or "[]")
        except (ValueError, RecursionError):
            d["attack"] = []
        d["listed"], d["retired"] = counts.get(int(d["id"]), (0, 0))
        out.append(d)
    return out


def intel_feed(conn: sqlite3.Connection, feed_id: int) -> dict[str, Any] | None:
    return next((f for f in intel_feeds(conn) if f["id"] == feed_id), None)


def intel_feed_create(conn: sqlite3.Connection, rec: dict[str, Any], by: str) -> int:
    cols = [c for c in INTEL_FEED_COLUMNS if c in rec]
    values = [json.dumps(rec[c]) if c == "attack" else (int(rec[c]) if c == "enabled" else rec[c])
              for c in cols]
    cur = conn.execute(
        f"INSERT INTO intel_feeds ({', '.join(cols)}, created_at, created_by) "
        f"VALUES ({', '.join('?' for _ in cols)}, ?, ?)",
        values + [_iso(_naive_now()), by])
    return int(cur.lastrowid)


def intel_feed_update(conn: sqlite3.Connection, feed_id: int, changes: dict[str, Any]) -> None:
    """Change a feed's settings and bump its version, so cached indexes are rebuilt."""
    sets, values = [], []
    for c, v in changes.items():
        if c not in INTEL_FEED_COLUMNS:
            continue
        sets.append(f"{c} = ?")
        values.append(json.dumps(v) if c == "attack" else (int(v) if c == "enabled" else v))
    sets.append("version = version + 1")
    conn.execute(f"UPDATE intel_feeds SET {', '.join(sets)} WHERE id = ?", values + [feed_id])


def intel_feed_delete(conn: sqlite3.Connection, feed_id: int) -> None:
    conn.execute("DELETE FROM intel_indicators WHERE feed_id = ?", (feed_id,))
    conn.execute("DELETE FROM intel_feeds WHERE id = ?", (feed_id,))


def intel_feed_status(conn: sqlite3.Connection, feed_id: int, attempted: str,
                      succeeded: str | None, error: str | None, dropped: int | None) -> None:
    if succeeded:
        conn.execute("""UPDATE intel_feeds SET last_attempt_at = ?, last_success_at = ?,
                            last_error = NULL, last_dropped = ? WHERE id = ?""",
                     (attempted, succeeded, int(dropped or 0), feed_id))
    else:
        conn.execute("UPDATE intel_feeds SET last_attempt_at = ?, last_error = ? WHERE id = ?",
                     (attempted, error, feed_id))


def intel_replace(conn: sqlite3.Connection, feed_id: int, listed: dict[str, str],
                  now: str) -> dict[str, int]:
    """Make a feed's indicators what it lists now: new ones added, ones it no
    longer lists retired (kept, with the time they left), returning ones
    re-listed. Returns the counts; bumps the feed's version if anything changed."""
    current = {r["value"]: r["retired_at"] for r in conn.execute(
        "SELECT value, retired_at FROM intel_indicators WHERE feed_id = ?", (feed_id,))}
    added = [v for v in listed if v not in current]
    revived = [v for v in listed if v in current and current[v] is not None]
    gone = [v for v, retired in current.items() if retired is None and v not in listed]
    conn.executemany(
        """INSERT INTO intel_indicators (feed_id, value, kind, first_listed, last_listed, retired_at)
           VALUES (?, ?, ?, ?, ?, NULL)
           ON CONFLICT (feed_id, value) DO UPDATE SET last_listed = excluded.last_listed,
                                                      retired_at = NULL, kind = excluded.kind""",
        [(feed_id, v, k, now, now) for v, k in listed.items()])
    conn.executemany(
        "UPDATE intel_indicators SET retired_at = ? WHERE feed_id = ? AND value = ? AND retired_at IS NULL",
        [(now, feed_id, v) for v in gone])
    if added or revived or gone:
        conn.execute("UPDATE intel_feeds SET version = version + 1 WHERE id = ?", (feed_id,))
    return {"added": len(added), "relisted": len(revived), "retired": len(gone),
            "listed": len(listed)}


def intel_version(conn: sqlite3.Connection) -> tuple:
    """Changes whenever anything that matching depends on changes."""
    return tuple((int(r["id"]), int(r["enabled"]), int(r["version"]), r["severity"])
                 for r in conn.execute("SELECT id, enabled, version, severity FROM intel_feeds ORDER BY id"))


def intel_listings(conn: sqlite3.Connection) -> list[Any]:
    """Every indicator of every enabled feed, with its feed's name and severity."""
    return conn.execute(
        """SELECT i.feed_id, f.name AS feed_name, f.severity, f.attack, i.kind, i.value,
                  i.first_listed, i.retired_at
           FROM intel_indicators i JOIN intel_feeds f ON f.id = i.feed_id
           WHERE f.enabled = 1
           ORDER BY i.feed_id, i.value""").fetchall()


def intel_lookup(conn: sqlite3.Connection, values: list[str]) -> list[dict[str, Any]]:
    if not values:
        return []
    marks = ", ".join("?" for _ in values)
    return [dict(r) for r in conn.execute(
        f"""SELECT f.id AS feed_id, f.name AS feed, f.enabled, i.kind, i.value, i.first_listed,
                   i.last_listed, i.retired_at
            FROM intel_indicators i JOIN intel_feeds f ON f.id = i.feed_id
            WHERE i.value IN ({marks}) ORDER BY f.id, i.value""", values)]


def intel_indicators(conn: sqlite3.Connection, feed_id: int, limit: int = 200,
                     include_retired: bool = False) -> list[dict[str, Any]]:
    where = "" if include_retired else " AND retired_at IS NULL"
    return [dict(r) for r in conn.execute(
        f"""SELECT value, kind, first_listed, last_listed, retired_at FROM intel_indicators
            WHERE feed_id = ?{where} ORDER BY value LIMIT ?""", (feed_id, limit))]

