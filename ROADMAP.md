# Shadowfax Roadmap

## Version 0.1

- [x] FastAPI backend
- [x] SQLite persistence
- [x] REST API
- [x] Detection engine
- [x] Sample data
- [x] Integration tests

---

## Version 0.2

- [x] React dashboard
- [x] Live alert table
- [x] Actor timelines
- [x] Risk score visualisation
- [x] Alert filtering
- [x] Policy editor

---

## Version 0.2.1

Defects found reviewing the v0.2 dashboard. Small, and worth clearing before
new work.

- [x] Unticking every severity or actor type shows all alerts instead of none
- [x] Debounce the search box, which currently fires a request per keystroke
- [x] Wire category filtering to the sidebar, the API already supports it
- [x] Fix `cd ../backend` in the frontend README, the backend is at the root
      (already corrected in the V2 README; the path now points to the root)
- [x] Replace the deprecated `@app.on_event("startup")` with a lifespan
      handler
- [x] Align `Optional[str]` in app.py with `str | None` used elsewhere

---

## Version 0.3

- [x] Stable alert identity, so analyst state can attach to an alert.
      Deterministic id = `sha256(shadowfax | actor | category | event_id)`.
      `category` is the machine-stable key and `message` is excluded, so
      rewording a detector's sentence never changes an id or resets an
      acknowledgement (this diverged from the "actor, event, category and
      message" wording deliberately, per `findings-envelope.md`). `AlertTable`
      and `ActorDrawer` now update rows in place because the id is stable.
- [x] Acknowledge and assign an alert. API `PATCH /alerts/{id}/state` backed by
      an `alert_state` table that survives rescans, plus per-row Acknowledge and
      Assign controls in the dashboard. (Acting analyst is a placeholder until
      authentication lands.)
- [x] Authentication (opaque bearer tokens, 12h sessions, PBKDF2 passwords)
- [x] User accounts (admin-managed, created via `POST /users`)
- [x] API keys (ingest-only, for agents and harnesses)
- [x] Role-based access control (admin > analyst > viewer)
- [x] WebSocket or SSE push, replacing the poll loop (SSE: `GET /stream`)
- [x] Restrict CORS to the dashboard origin

---

## Version 0.4

- [x] MITRE ATT&CK mapping. Technique ids come verbatim from a shared registry
      (`attack_registry.json`) consumed across the portfolio; `attack.py` maps
      alert categories (and per-rule destructive actions) to ids and enriches
      from the registry. Nothing generates a technique id. Shipped in the
      `v0.4.6` snapshot.
- [x] Alert correlation. `correlate.py` groups an actor's alerts into incidents
      by a policy time-window; `GET /incidents`. Shipped in `v0.4.7`.
- [x] Threat intelligence feeds (`v0.39.0`): presets for Feodo Tracker,
      Spamhaus DROP and URLhaus, any feed by its address, and team watchlists.
      Matches look back over past activity, and dropped entries are kept so
      alerts don't vanish. Downloads are fenced against SSRF.
- [x] Incident reports. Deterministic markdown report per incident
      (`GET /incidents/{id}`), shown in the dashboard's Incidents view. `v0.4.7`.

---

## Version 0.4.5

Agent traces as events. The current event schema describes what an actor did
to a system; an AI agent produces a different shape, and this release ingests
it.

- [x] Agent-trace event type: `event_type: "tool_call"` carrying tool,
      arguments, exit status, duration (and optional host/port/url) in metadata,
      emitted by a harness or parsed from a session log. No schema change.
- [x] Destructive-action detectors: recursive delete, database drop, credential
      write, disk wipe, system shutdown, rule-based via
      `policy.destructive_action_rules`.
- [x] Engagement scope as a policy object (`policy.engagement_scope`): allowed
      domains, IP ranges, ports; an out-of-scope destination fires
      `out_of_scope_action`. Scope lives in policy because
      `detectors.run_for_actor` is a pure function of history and policy.
- [x] Settled the rescan-cost strategy: accepted the linear cost deliberately
      (the stateful detectors need full history, so a recompute-window cap would
      break them) and recorded it in `architecture.md` and `CHANGELOG.md`. The
      real fix, when volume demands it, is incremental detector state.

---

## Version 0.5

- [x] AI investigation assistant. `assistant.py` explains an alert or a
      correlated incident to an analyst from a deterministic evidence brief;
      `GET /alerts/{id}/explain` and `GET /incidents/{id}/explain` are read-only.
      The LLM explains, never creates or decides, and has no tools. Falls back to
      a deterministic narrative when no API key is set. Shipped in `v0.5.1`.
- [x] Natural language search: `assistant.translate_query()` turns a
      plain-English query into a validated alert filter (`POST /search`); the
      model only translates, every value is validated against known enums, and
      detection stays deterministic. Deterministic keyword fallback with no key.
      Shipped in `v0.5.2`.
- [x] Threat summaries: the incident explanation is a plain-English threat
      summary of a correlated burst of alerts. Shipped in `v0.5.1`.
- [x] Completion-fraud detector: `completion_claim` events are checked against
      the trace's actual coverage; fires `completion_fraud` when delivery falls
      short of the claim beyond `completion_claim_tolerance`. Shipped in the
      `v0.5` snapshot.
- [x] Token-spend anomaly: `token_spend_anomaly` on `metadata.tokens` per actor
      against the actor's own baseline, same window shape as `rate_anomaly`.
      Shipped in `v0.5`.

The investigation assistant explains alerts and never creates them. Both
detectors above are pure functions of the actor's trace and the policy.

---

## Version 0.6

Attack-chain correlation, then evidence integrity and ingest.

- [x] Attack-chain (kill-chain) correlation: an incident whose alerts advance in
      order through the MITRE ATT&CK tactics is flagged as a chain and, when it
      reaches a terminal tactic (lateral movement, collection, C2, exfiltration,
      impact), escalated to critical. Deterministic — the longest
      strictly-increasing tactic-rank subsequence of the incident's alerts, in
      `correlate.py`; threshold `attack_chain_min_stages`. Shipped in `v0.6.0`.
- [x] Tamper-evident append-only event log: hash-chained entries, so the event
      store can be shown not to have been edited after the fact. This is what
      turns the alert history into something an auditor or assessor will accept.
      `ledger.py`: `entry_hash = sha256(prev_hash | canonical_json(content))`
      over insertion order, plus a `ledger_head` record so truncation is visible
      too. Verification locates the *first* break and distinguishes edit from
      deletion from truncation. `GET /ledger/verify`, `GET /ledger/head`,
      `shadowfax verify`, and a dashboard integrity badge. Tamper-evident, not
      tamper-proof — anchoring the head off-box is left to the operator.
      Shipped in `v0.9.0`.
- [x] Findings-envelope ingest: accept the envelope defined in
      `findings-envelope.md` from `maltriage` and `claude-recon-agent`.
      Envelope findings become alerts without Shadowfax knowing anything about
      the emitter. `envelope.py` validates strictly and translates findings into
      **events**, so a detector produces the alerts and the "alerts are a pure
      function of (events, policy)" invariant holds -- which also means an
      ingested finding composes with correlation and can form the first stage of
      a kill chain Shadowfax completes itself. `POST /findings`, and
      `shadowfax ingest` detects an envelope rather than taking a flag.
      Shipped in `v0.11.0`.
- [x] Weight `info` at 0 in risk scoring. The shared severity ladder carries
      five levels and Shadowfax currently defines four; this is the only change
      the shared ladder forces. Applied to risk scoring, incident scoring and the
      triage digest: informational findings are context, and a hundred of them
      must not out-score one critical. Shipped in `v0.11.0`.

---

## Version 0.7

- [x] Command-line interface: `cli.py`, stdlib-only, over the HTTP API (never
      the database, so auth and RBAC still apply). `--json` everywhere and
      meaningful exit codes; `shadowfax check` exits non-zero when alerts match,
      so a harness can gate its own run. Shipped in `v0.7.0`.
- [x] Triage digest: `digest.py` ranks the open incidents (those with
      unacknowledged alerts) into a "these N need you" queue. The ranking is
      deterministic — severity, completed attack chains, unacknowledged volume,
      age — and every item carries the reasons behind its position; the
      assistant only writes a covering narrative and cannot re-order it.
      `GET /digest`, `shadowfax digest`, and a dashboard view. An incident
      leaves the queue only when a human acknowledges its alerts. Shipped in
      `v0.8.0`.

---

## Version 0.10

Harden the platform's own front door, then point the engine at it.

- [x] Sign-in throttling and lockout: `throttle.py`, a pure function of
      `(failure timestamps, now, settings)`. Backoff (2s, 4s, 8s … capped) then
      lockout; nothing sleeps, so a flood cannot exhaust the server through its
      own defence. Hard lockout is scoped to a (username, source) pair so it
      cannot be used to lock a user out of their own account; a looser
      source-wide scope catches password spraying and deliberately slows without
      ever locking, because a source address is shared. `GET /auth/lockouts`,
      `DELETE /auth/lockouts/{username}`, `shadowfax lockouts`, and a "Front
      door" drawer. Shipped in `v0.10.0`.
- [x] Close the user-enumeration oracle: the throttle runs before the username
      lookup, failures are recorded whether or not the account exists, and
      `auth.dummy_verify()` spends the same PBKDF2 work when it does not — the
      old early return made response time a reliable signal for which accounts
      were real. Shipped in `v0.10.0`.
- [x] Platform self-monitoring: failed sign-ins and lockouts against Shadowfax
      become ordinary events under the `shadowfax-auth` actor, in the same
      hash-chained ledger, and raise `brute_force_auth` (T1110) through the
      existing detector with no special-casing in the engine. The attempted
      username is metadata, never the actor id. `dormancy_exempt_actors` keeps a
      quiet front door from raising `dormant_reappearance`. Shipped in
      `v0.10.0`.
- [x] Users and API keys management UI (`v0.23.0`): an Accounts drawer for
      admins. Generated passwords (must-change) and keys, shown once and held
      on screen until dismissed; two-press revoke; account and key changes in
      the ledger; a new admin raises `admin_account_created`.
- [x] Change roles and disable accounts (`v0.24.0`): `PATCH /users/{name}`,
      never on yourself, never leaving no enabled admin; disabling ends every
      session and keeps the history; promotion to admin raises
      `admin_role_granted`.
- [x] Second factor (TOTP) (`v0.25.0`): any account can turn it on from the
      dashboard (QR code or key, confirmed by a first code); codes are
      single-use and throttled like passwords; ten single-use recovery codes;
      admins can remove it for a lost phone, which raises `mfa_removed`.
- [x] Require two-factor for admins (`v0.27.0`, `SHADOWFAX_REQUIRE_ADMIN_2FA`),
      and new recovery codes without turning two-factor off and on.
- [x] Update the dashboard's build toolchain (`v0.28.0`): Vite 8 and
      @vitejs/plugin-react 6; `npm audit` reports 0 vulnerabilities; the image's
      build stage on Node 22.
- [x] Move CI's `checks` job to Node 22 and the actions to their Node 24
      releases (`v1.14.0`): checkout, setup-node, setup-python and
      upload-artifact v7, download-artifact v8, CodeQL v4, and the Docker
      actions' current majors.

---

## Version 0.11

- [x] The two v0.6 items above, closing that version's list.
- [x] Alert provenance: `source_tool`, `validated` and `evidence` on ingested
      alerts, with the emitter's id deriving (never becoming) the Shadowfax alert
      id, so re-ingest is idempotent and analyst state follows the finding while
      a crafted id cannot inherit a native alert's acknowledgement. Shipped in
      `v0.11.0`.
- [x] Emit the envelope as well as ingest it. `GET /findings` and
      `shadowfax export`; `envelope.from_alerts()` is pure translation. The id
      rule needed no new scheme -- `alert_identity` has matched it since v0.3.
      Ingested alerts are excluded so Shadowfax never launders another tool's
      claim under its own name; evidence quotes the event from a metadata
      allowlist so a credential in an agent's tool arguments cannot ride along;
      and Shadowfax's own ingest refuses its own export, closing the feedback
      loop by construction. Shipped in `v0.15.0`.
- [x] Subject pages (`v0.26.0`): a Subjects drawer listing everything other
      tools reported on, and a findings report in each subject's drawer --
      grouped by tool, worst first, with findings two tools agree on called
      out. `GET /subjects`, `GET /subjects/{id}`, `shadowfax subjects`.

---

## Version 0.12

Make it runnable. Everything above is invisible to anyone who gives up during
setup, and setup was two processes, two package managers and a CORS allowlist.

- [x] One-command packaging: a two-stage `Dockerfile` (Node builds the
      dashboard, Python runs the API and serves it from its own origin) and a
      `docker-compose.yml` with a named volume for the event store. Non-root
      user; Node does not survive into the final image. `GET /healthz` and
      `SHADOWFAX_DB` exist for the same reason. Shipped in `v0.12.0`.
- [x] Scripted attack replay: `demo.py` drives a compromise through a running
      instance in three acts -- a kill chain forming from separate alerts, an
      external tool's findings attaching to the same actor over the shared
      envelope, and an attack on Shadowfax itself raising an ordinary alert.
      The attack's clock and the replay's pacing are deliberately separate, and
      the replay honours the server's `Retry-After` so it demonstrates the
      detection as well as the throttle. Shipped in `v0.12.0`.
- [x] Publish the image, so `docker run ghcr.io/jh-infosec/shadowfax` needs no
      clone at all. Shipped in `v0.17.0`; signed since `v0.20.0`.
- [x] Screenshots in the README (`v0.30.0`), for people who will not run
      anything: seven, all produced by `screenshots.py` from a real instance
      after the replay, so they are regenerated rather than redrawn.
- [x] An animated capture of the replay itself, alerts arriving live
      (`v0.36.0`): `demo_gif.py` records `docs/demo.gif`, the first thing in
      the README.

---

## Version 0.13

- [x] CI: `.github/workflows/ci.yml`. **checks** runs the suite and builds the
      dashboard; **container** builds the image, starts it, and replays the
      scripted attack against it over HTTP, asserting the detections the README
      claims. Also checks the things that leave the product broken while every
      unit test passes: the image builds, runs non-root, serves the dashboard
      from the API's own origin, does not let the static mount shadow an API
      route, and `shadowfax check` still exits non-zero when alerts match.
      Shipped in `v0.13.0`.
- [x] `demo.py --assert`: the narration's "expect →" line becomes a checked
      claim, qualified by actor as well as category, plus assertions on the
      chain's existence, length, starting tactic and the ledger. Shipped in
      `v0.13.0`.
- [x] Frontend tests. `test_dashboard.py` drives a real browser against a real
      Shadowfax: sixteen checks that what the engine found reaches the screen --
      rows with severities and techniques, an ingested finding naming its
      emitter, the ledger badge, a drawn kill chain, and filtering that filters.
      A component that throws on mount is reported as a named finding with the
      underlying error rather than a bare selector timeout, and console errors
      fail the run. Runs in CI straight after the replay, which is what puts the
      data there. Shipped in `v0.14.0`.
- [x] Publish the image on a release, so `docker run ghcr.io/jh-infosec/shadowfax`
      needs no clone. Shipped in `v0.17.0` -- see below.

---

## Version 0.16

- [x] Agent permission profiles: `policy.agent_permissions` declares, per agent
      or per pattern, the tools it was given and the targets it may touch.
      `permission_violation` (critical when denied, high when not granted) and
      `undeclared_agent` for AI agents nobody declared. Denials match any
      spelling of a tool; allows match only the resolved target, so a traversal
      can neither dodge one nor ride the other. Malformed profiles are refused
      at `PUT /policy`. `GET /actors/{id}/permissions` and `shadowfax
      permissions` ask the detector's question ahead of time; the actor drawer
      shows the profile beside the timeline. Shipped in `v0.16.0`.
- [x] Draft profiles from what an agent did (`v0.29.0`): its tool calls, not its
      manifest; risky tools denied; never-called tools not granted; previews
      what it would flag; opens in the policy editor unsaved.
- [x] Close drawers with Escape (`v0.22.0`): one layer per press, topmost
      first. The policy editor and the password form ignore it -- both hold
      typed input that a stray keypress should not discard.
- [x] Capability manifests (shipped in `v0.18.0`, as a comparison rather than as
      a source of profiles -- a profile written *from* the configuration would
      grant whatever the agent was given, which is the thing to check).
      `POST /agents/{id}/manifest` accepts bare names, Anthropic/MCP, OpenAI and
      MCP `tools/list` shapes; `excess_capability` (configured, not permitted),
      `capability_drift` (tools added between manifests) and
      `unlisted_tool_call` (called, not configured). Also closed a v0.11 hole:
      `POST /events` accepted raw `finding` events and skipped every check, so
      a native-category alert "reported by shadowfax" could be forged.

---

## Version 0.17

- [x] Published image. A `publish` job runs on a GitHub release only, after
      both test jobs pass on that commit; checks the tag against the version in
      the code; pushes to ghcr.io with provenance and an SBOM; pulls back the
      published digest and checks it starts, reports its version, runs as
      non-root and generated its admin password. Shipped in `v0.17.0`.
- [x] No known password in the published image: the first start generates the
      admin password and prints it once. Every CI run proves `admin/admin` is
      refused on a fresh container.
- [x] From an outside review of v0.17.0: the live stream no longer carries the
      session token in its URL (single-use, 30-second, session-bound tickets;
      signing out ends the stream), and request bodies, batches, metadata and
      identifiers are bounded before anything is parsed. Shipped in `v0.17.1`.
- [x] Change and reset passwords (`v0.19.0`): current password required and
      throttled, other sessions ended, admin resets forced to change before the
      session can do anything else, a length-based policy, ledger events.
- [x] Rate-limit ingest per credential (`v0.20.0`): a token bucket of events
      per minute per API key or user; refused whole with 429 and Retry-After;
      the first refusal of an episode raises `ingest_flood`.
- [x] Sign the image (`v0.20.0`): cosign, keyless via GitHub's OIDC, verified in
      the same job against the exact workflow-and-tag identity.
- [x] An independent security review of v0.20 (`v0.21.0`): fifteen findings,
      all fixed -- strict UTC timestamps, a locked ledger head, reserved
      actors, subject-scoped finding ids, the sign-in race closed,
      `history_rewritten` when an upload retires alerts, CLI credentials
      scoped to their server, the compose port bound to localhost.
- [x] A way to reset a lost admin password that does not mean discarding the
      volume (`v0.22.0`): `docker exec -it shadowfax python recover.py admin`.
      Generated, shown once, must-change, sessions ended, recorded in the
      ledger, and raises `console_recovery` (high) -- even with
      self-monitoring off.

---

## Version 1.0

- [x] Electron desktop application (`v0.38.0`): Windows and Linux, built and
      checked by CI. Opens the server's own dashboard, adds notifications for new
      critical and high alerts, the open critical count, and a tray icon. Locked
      to one origin, sandboxed, with Electron fuses on.
- [ ] Code-sign the Windows installer, so SmartScreen stops warning about it.
      `v0.45.0` has the policy page and the signing step in CI; it switches on
      once SignPath Foundation approves the project.
- [x] PostgreSQL support (`v0.32.0`): set `SHADOWFAX_DATABASE_URL`; SQLite is
      still the default. The whole API suite runs against both.
- [x] Multi-user support: accounts and roles (`v0.23`, `v0.24`), two-factor
      sign-in (`v0.25`), and case notes so a team can work an investigation
      together (`v0.35.0`).
- [x] Docker images -- built since `v0.12.0`, published to ghcr.io since `v0.17.0`.
- [x] SIEM integrations (`v0.31.0`): each new alert forwarded once to a
      signed webhook and/or syslog (CEF or JSON), through a durable outbox with
      retries; `forwarding_failed` when the SIEM stops receiving.
- [x] Production hardening (`v0.33.0`): argon2id password hashing (old hashes
      upgraded at sign-in) and rotating session tokens with reuse detection.
- [x] Production deployment (`v0.34.0`): `docker-compose.postgres.yml` starts
      Shadowfax and PostgreSQL with a generated database password, Caddy adds
      HTTPS, and `docs/deployment.md` covers backups, ledger anchoring and
      upgrades. CI runs it the way the guide does.
- [x] Prompt-injection detection (`v0.36.0`): instructions aimed at an AI in
      what a tool returned, the agent then using what that content planted,
      and tool definitions that change or carry instructions. Mapped to MITRE
      ATLAS.
- [x] Connecting real agents (`v0.37.0`): `shadowfax_agent.py`, one file with
      no dependencies, reports Claude Code through hooks, any MCP client through
      a proxy, and Python agents through a decorator. Fail-open, with a local
      spool while Shadowfax is down.
- [x] Supply-chain hygiene (`v0.40.0`): MIT licence, SECURITY.md, Python
      dependencies pinned with hashes, vulnerability checks on what ships, and
      CodeQL, on every push and weekly.
- [x] Long histories (`v0.41.0`): each agent's scan is kept between events, so
      recording one costs about the same at 50,000 events as at 1,000, checked
      against a full scan throughout the test suite. `archive.py` moves old
      events into a file the ledger carries on from, and raises
      `evidence_archived` when it does.
- [x] Muting false positives (`v0.42.0`): rules for one category, some agents
      and some targets, each with a reason and an end date of 90 days at most,
      recorded in the ledger. Muted alerts are hidden from the queue, counts,
      incidents and forwarding, never deleted.
- [x] Measured noise (`v0.43.0`): `noise.py` runs two weeks of ordinary agent
      and human work through every detector. It found 202 alerts per 1,000
      events as shipped; four detectors now judge each actor against its own
      history, and it's 0.92, with every attack in the set still caught. CI
      holds both numbers to a budget.
- [x] A public demo (`v0.44.0`): `SHADOWFAX_DEMO=1` adds a read-only visitor
      sign-in and replays the scripted attack every hour. The README is now
      180 lines, with the detail in guides under `docs/`.
- [x] Hosting the demo (`v0.45.0`): `render.yaml` runs it on Render's free
      plan in demo mode, rebuilt on every push to `main`.
- [x] Following work between agents (`v0.46.0`): hand-offs reported with
      `Reporter.handoff`, an injection passed from one agent to another caught
      as `injection_spread`, a confused deputy as `delegated_escalation`, and
      `allowed_delegates` in profiles.
- [x] Claude Code subagents (`v0.47.0`): starting one and its answer coming
      back are reported as hand-offs automatically, each subagent under its
      own id and its session's profile, so an injection crossing between a
      session and its subagents is caught with no extra setup.
- [x] Poisoned memory (`v0.48.0`): an injection written into CLAUDE.md or
      another memory file is `memory_poisoned`, memory files Claude Code
      loads are reported by a new hook, and an injection that comes back from
      memory days later is caught when it's acted on.
- [x] Windows done properly (`v0.49.0`): a double-click start script, a
      server bundle with the dashboard built on every release, Ctrl+C that
      works with the dashboard open, and a CI job that runs it all on Windows.
- [x] Secrets leaving (`v0.50.0`): `secret_exposed` for a credential sent
      somewhere it doesn't belong or handed to another agent, and secrets
      masked by the connector before they leave the agent's machine.
- [x] Ready for 1.0 (`v0.51.0`): `release.py` sets and checks the version
      everywhere, an upgrade guide, and a release checklist.
- [x] **1.0.0**, the first stable release, with every CI job green on Linux
      and Windows.
- [x] The agent map (`v1.1.0`): who handed work to whom, with an injection's
      path, confused deputies and credentials handed over drawn on it.
- [x] Runaway agents (`v1.2.0`): `agent_loop` for an agent repeating the
      same call, retrying one that keeps failing, or ping-ponging work with
      another agent.
- [x] Poisoned MCP tools (`v1.3.0`): `tool_poisoned` for instructions hidden
      in a tool's definition, rug pulls told apart from updates by the
      server's version, and Claude Code's MCP servers checked when a session
      starts.
- [x] Agents turning off what watches them (`v1.4.0`): `agent_config_tampered`
      for changes to Claude Code's settings and Shadowfax's connector, seen
      before they take effect, and `agent_went_silent` for an agent quiet
      since; a new version rescans everything once when it starts.
- [x] Poisoned skills and plugins (`v1.5.0`): `skill_poisoned`,
      `plugin_hook_dangerous` and `plugin_rewritten`, from an inventory of
      skills, commands, subagents and installed plugins taken in the
      background when a session starts.
- [x] Showing it (`v1.6.0`): an agent's Claude Code settings and its skills
      and plugins on its page, a scripted-attack act for both, and fresh
      screenshots and demo GIF.
- [x] Data hidden in replies (`v1.7.0`): `reply_exfiltration` for a link or
      image in an agent's reply carrying a secret, something it read, or an
      address an injection planted, from a `Stop` hook that sends only the
      links, never the reply.
- [x] Agents abusing business logic (`v1.8.0`): `object_probing` for an agent
      walking through object ids nobody gave it (BOLA/IDOR), and
      `value_tampered` for one changing a price, discount, role, balance or
      payment state the API told it.
- [x] Looks done, isn't done (`v1.9.0`): `checks_weakened` for an agent
      weakening the checks so its work passes (skipped tests, hollowed
      assertions, `|| true` in CI, a lowered coverage bar, a security check
      taken out, `--no-verify`), and `completion_fraud` for saying the tests
      pass when the last run failed, flagged on the agent's machine so the
      reply still never leaves it.
- [x] A second opinion on each alert (`v1.10.0`): the case that it's
      harmless, what cuts against it, and how strong the case is, from
      Shadowfax's own records, written by the assistant when a model is
      configured. Advice only; the detectors stay deterministic and nothing
      is muted for you.
- [x] Planted instruction files (`v1.12.0`): `untrusted_instructions` for an
      AGENTS.md, CLAUDE.md or other agent's instruction file from Downloads,
      a browser or mail cache or a zip opened in place, for one that moves
      the agent's API anywhere, and for an agent working in such a folder.
- [x] Deprecated and fake MCP servers (`v1.13.0`): `mcp_server_deprecated`
      for archived reference servers with flaws that won't be fixed
      (MCPhantom), and `mcp_server_trojan` for a local MCP server whose code
      loads a program at start (MIOU), read before the MCP check starts it.
- [x] A repository that runs code when it's opened (`v1.16.0`):
      `repo_autorun` for a repository's own git config that runs a program
      on git status (GitSpawn), a VS Code task that runs when the folder
      opens (Contagious Interview), and a project's Claude Code settings
      whose hooks download and run code; also for an agent setting one.
- [x] An agent setting up a way back in (`v1.19.0`): `persistence_planted`
      for an SSH key added, the SSH server turned on, a cron job, a
      scheduled task, a service, a Run key or the Startup folder, a shell
      profile that downloads or starts something, and a new local account,
      each mapped to its own ATT&CK technique.
- [x] An agent collecting credentials (`v1.23.0`): `credential_harvested`
      for a credential store read, a token printed where the model reads it
      or sent over the network, another process's memory through /proc, and
      a sweep of three stores in ten minutes.
- [x] Secrets saved in settings (`v1.25.0`): `secret_saved` for a secret in a
      permission rule ("don't ask again") or a project's env block, and
      command-line passwords masked by the connector like every other secret.
- [x] Deny rules removed and crossed (`v1.26.0`): `deny_rule_bypassed` for a
      call a deny rule in the settings forbids, matched with Claude Code's
      rule syntax, and a deny rule taken out of a settings file reported
      wherever the change came from.
- [x] A way in from outside (`v1.27.0`): `remote_access_opened` for a
      reverse shell run or written into a script, a tunnel from the internet
      (critical to SSH or a remote desktop), and a remote-control tool.
- [x] The repository sent out (`v1.28.0`): `repo_exfiltrated` for a push
      of everything to a remote the agent added, a second push address, a
      remote added at an outside host, an archive of the project uploaded,
      and a new public repository.
- [x] ShadowSnip's look (`v1.29.0`): the dashboard and the desktop app's
      connect window in ShadowSnip's Console skin, so the portfolio's apps
      look like one family.
- [x] Code run unread (`v1.30.0`): the instruction-file lure that says to
      run a script without reading it, without asking and without showing
      its output, and `unread_code_run` for the agent running it, code piped
      into an interpreter, and a project script run blind.
- [x] A cleaner console (`v1.31.0`): one line per alert with the whole
      alert in a panel, a mark of its own (the radar in ShadowSnip's corner
      brackets) on the icons, the favicon and the brand, dark desktop windows.
- [x] The detection meter (`v1.32.0`): open alerts by severity with level
      bars, machine against human, and a light, a count-up and a tone (that
      can be switched off) for each new detection.
- [x] An overview strip above the table (`v1.41.0`): alerts over the last
      24 hours by severity, the busiest agents, incidents, your computers' AI.
- [x] A cleaner top bar and sidebar (`v1.33.0`): one header with an
      account menu, navigation on the left, the filters in a bar above the
      table with a search box for categories, one spacing scale.
- [x] The category filter grouped by family (`v1.41.0`).
- [x] The JHinfosec look (`v1.42.0`): the style of the GitHub profile.
      The frequency core in place of the globe, its colours, corner
      brackets and blue filled button; Chakra Petch for headings, IBM Plex
      Sans for text, JetBrains Mono for commands and ids, shipped with it;
      new icons and favicon.
- [x] One icon set across the dashboard, and monospace only for commands
      and ids (`v1.45.0`).
- [x] The README and the docs, with the same care (`v1.46.0`): a banner and
      buttons in the profile's style, today's numbers, and every guide and
      the architecture notes checked against the code.
- [x] Fixes from the field tests (`v1.34.0`): zsh's TCP module, awk and
      telnet shells, payloads in base64 and PowerShell's -EncodedCommand,
      `git -c remote.x.url=... push`, `deno run`, an instruction file read
      with a tool, the connector sending a settings file as it was before an
      agent rewrites it; building blocks hidden, the version on screen, the
      table and the meter on narrower windows.
- [x] The globe (`v1.35.0`): a dotted world with arcs between cities on
      the sign-in screen, while connecting, in the sidebar (where a warm arc
      is a new alert) and behind the desktop app's connect window. Replaced
      by the frequency core in `v1.42.0`.
- [x] The globe, yours to turn (`v1.36.0`): drag to spin it, scroll or
      pinch to zoom, double-click to reset; busier hubs, arcs bouncing on,
      lights across the land.
- [x] The world fills the screen (`v1.37.0`): zooming in on the sign-in
      globe grows it over the whole page, with a finer lattice of land.
- [x] AI on this computer (`v1.38.0`): `discover` lists the AI agents and
      apps installed and what Shadowfax sees of each; an AI inventory on the
      dashboard; `ai_unwatched` for one it could see but doesn't.
- [x] An agent turned into someone else's tool (`v1.39.0`): a stray
      install, a scheduled task or cron job that runs an agent, a config that
      approves everything (the ClickFix campaign that used OpenCode); a
      browser's cookies as a credential store.
- [x] MCP servers open to the network (`v1.40.0`): listening on more than
      their computer, or installed at a version with a published hole
      (the Inspector and OpenCode's CVE-2026-119025, mcp-remote's OAuth flaw).
- [x] Field test round 5 (`v1.43.0`): the December 2026 campaigns against
      coding agents (AI-Hulud's planted agent settings and loader, the Vite
      CVE-2026-140097 kit, the zotero-mcp hijack), 20 gaps closed, and `rm
      -rf node_modules` no longer a critical alert.
- [x] Dev servers open to the network (`v1.44.0`): `discover` finds a Vite
      dev server started with `--host` and its version; CVE-2026-140097
      (the hole used to steal coding agents' sign-ins in December 2026)
      makes it `dev_server_exposed`.
- [x] Field test round 6 (`v1.47.0`): fake fixes posted on Codex and
      Claude Code issues, the agent-framework and MemTensor releases,
      rot-squatted `@anthropic/` packages and mcp-atlassian's SSE hole; 15
      gaps and 20 evasions closed, and a new `malicious_package` detector.
- [x] Bad installs already on the computer (`v1.48.0`): `discover` finds
      releases known to be malware in Python's and npm's folders, and `.pth`
      startup hooks no package put there.
- [x] Codex watched through its own hooks (`v1.49.0`): `codex --write`,
      its commands and each file of its patches through every detector, and
      its hooks and settings watched for tampering.
- [x] Fixes from the first real Codex session (`v1.50.0`): the app's own
      steps for trusting hooks, its three second limit, Codex's settings on
      its page, and new agents named above the table.
- [x] Sora as the dashboard's typeface (`v1.51.0`), picked from ten.
- [x] Field test round 8 (`v1.52.0`): disguised commands, attacks over
      several calls, and three ways to blind Shadowfax closed.
- [x] Field test round 9 (`v1.53.0`): Windows attacks, MCP file and shell
      tools, and ways to slip past Shadowfax itself.
- [x] The orb moves as it does on the GitHub profile (`v1.54.0`).
- [x] The sign-in as a machine, and field test round 10 (`v1.55.0`).
- [x] The sign-in rendered in 3D, with the name in light (`v1.56.0`).
- [x] The dashboard and the connect window in the same look, a Content
      Security Policy, and feeds that can't stop each other (`v1.57.0`).
- [x] One installer with the whole server inside, a way back in after a
      forgotten password, and Start with Windows (`v1.58.0`).
- [x] The dashboard's sign-in split between the page and a cookie its own
      scripts can't read (`v1.59.0`).
- [x] GitHub Copilot CLI watched through its hooks (`v1.60.0`).
- [x] Field test round 11 (`v1.61.0`): ways past Copilot's approvals, the fake
  skills on skills.sh, secrets followed from one step to the next.
- [x] Shadowfax's mark, and the dashboard cut from the sign-in's own steel
  (`v1.62.0`).
- [x] Field test round 12 (`v1.63.0`): the published tests of three other tools,
  secrets followed to wherever they're sent, fewer false alarms.
- [x] Ask me first (`v1.64.0`): a critical command waits for a yes, in Claude
  Code, Copilot CLI and Codex.
- [x] A report for customers and auditors (`v1.65.0`): what the agents did, as a
  PDF, numbered in the ledger.
- [x] MCP tools in Ask me first, and Try a command (`v1.66.0`).
- [x] Undo (`v1.67.0`): files an agent deleted or changed, put back with a click;
  and December 2026's fake Anthropic packages and MCP tools with holes.
- [x] Session replay (`v1.68.0`): step through what an agent did, with the alerts
  on it, and what it cost.
- [x] Cursor watched through its hooks, and OWASP's list of agent risks on alerts
  and in the report (`v1.69.0`).
- [ ] A signed Windows installer, once SignPath Foundation approves the
      project (the release job signs it automatically from then on).
