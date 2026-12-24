# Shadowfax Dashboard

React frontend for Shadowfax. See the repository root for the project
README, the roadmap and `architecture.md`, which is the source of truth for
how this fits together.

## Running it

The backend has to be running first, from the repository root:

```bash
uvicorn app:app --reload --port 8000
```

Then, from this directory:

```bash
npm install
npm run dev
```

Open `http://localhost:5173`.

`VITE_API_BASE` sets the backend URL. The dev server defaults to
`http://127.0.0.1:8000`, a build to the server it's opened from.
Put it in `.env` here if the backend runs elsewhere.

## Layout

```
index.html
vite.config.js
package.json
src/
  main.jsx              entry point
  App.jsx               top-level state, auth gate, poll loop, wiring
  api.js                the only file that calls fetch; holds the auth token
  constants.js          severity colours and ordering
  styles.css            all styling, palette defined as CSS variables
  components/
    Login.jsx           sign-in screen
    TopBar.jsx          branding, connection status, severity counts, user
    Sidebar.jsx         filters and the policy button
    AlertTable.jsx      sortable alert table with acknowledge/assign
    ActorDrawer.jsx     actor timeline and risk composition
    PolicyEditor.jsx    JSON policy editor
```

## Two rules worth keeping

**`api.js` is the only file that calls `fetch`.** That is what makes the
dashboard-talks-only-to-the-API rule checkable by reading one file. A
component that fetches directly breaks it quietly.

**No detection logic lives here.** The dashboard decides how an alert looks,
never whether it exists. Severity colours and sort order in `constants.js`
are presentation. Anything that decides whether something is worth alerting
on belongs in `detectors.py`, where the policy governs it and tests reach it.

## Live updates

`App.jsx` opens one `EventSource` to `GET /stream` (via `api.streamUrl()`) and
refreshes `/stats` and `/alerts` whenever the server pushes a `change` event,
rather than polling. The refetch is debounced so a burst of changes collapses
into one, and `EventSource` reconnects on its own if the stream drops. The
connection indicator reflects the stream's open/error state.

The v0.2 five-second poll this replaced was a deliberate first step; push
arrived in v0.3 once per-alert state and multiple analysts made sub-second,
shared updates worth a live connection.

## Known issues

The v0.2.1 filter and search defects are fixed, and the v0.3 stable-alert-
identity work is done (see the root `CHANGELOG.md`). Alert ids are now
deterministic, so rows update in place instead of rebuilding on each poll, and
the alert table carries per-alert acknowledge and assign controls backed by
`PATCH /alerts/{id}/state`. No known dashboard defects are open.

Sign-in is required: the dashboard gates the console behind `Login.jsx`, keeps
the bearer token in `localStorage`, and hides actions the signed-in role
cannot perform. A 401 returns to the login screen.

## Not built yet

- No UI for managing users or API keys (created via the API by an admin)
- No UI for ingesting events, though `api.ingestEvents` is already wired up
- No automated tests
- Electron wrapper is v1.0. This is a standard Vite app, so it amounts to
  pointing Electron at the built `dist/` output
