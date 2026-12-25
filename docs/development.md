# Developing and testing

Running the tests, what CI checks, releasing, and regenerating the screenshots. Back to the [README](../README.md).

## Testing

```bash
pip install -r requirements-dev.txt
python test_api.py
```

That runs 1,739 checks against the API, with every resumed scan checked against
a full one as it goes. To run the same checks on PostgreSQL, set
`SHADOWFAX_DATABASE_URL` to an empty test database first. **The suite wipes the
database it's pointed at**, so never point it at real data.

The dashboard has its own tests that drive a real browser with Playwright,
because a build that compiles can still render nothing:

```bash
python demo.py --fast          # put some data on the dashboard first
python test_dashboard.py
```

There are 126 checks (and 9 more for a server in demo mode, run with
`--public-demo`), covering things like the alert rows rendering with severity
and ATT&CK technique, filters actually filtering, the kill chain being drawn, the
ledger badge reading verified, the session token never appearing in a URL, and
the Accounts drawer creating a user whose password really works. They refuse to
run against an empty instance. Add `--headed` to watch the browser.

The desktop app has tests of its own: unit tests for its rules, end-to-end
tests that drive the real app against a running server, the server it carries
(on its own, and inside the app), and checks on the packaged build.

```bash
cd desktop
npm test                                   # the rules, no Electron needed
SHADOWFAX_URL=http://127.0.0.1:8000 npm run e2e
npm run server                             # builds desktop/server/
node test/own-server.js server             # that server, started as the app does
node test/own-server-app.js server         # the app with nothing else installed
```

`make-server.js` names the exact Python it puts in the installer, with its
SHA-256, near the top. Move it to a newer one when Python publishes a security
fix. The packages are the ones in `requirements.lock`.

The end-to-end tests check things like a `file:` link never reaching the
system, a page that tries to navigate away staying put, a new critical alert
arriving as a notification while the app is open, and the settings file never
holding a password.

The demo doubles as an end-to-end test. With `--assert`, every expectation it
prints is checked and the run fails if any detection didn't happen:

```bash
python demo.py --fast --assert
```

```
━━ ASSERTIONS FAILED

  ✗ step 8: expected shadowfax-auth / brute_force_auth (401s, then 429s, and Shadowfax alerting on the attempt), not raised
```

### Continuous integration

Every push runs two jobs. **checks** runs the API suite on SQLite and again on
PostgreSQL, then builds the dashboard. **container** builds the Docker image,
starts it and replays the attack against it. That proves the image builds, runs
as a non-root user, serves the dashboard, raises the detections these docs
describes, and refuses `admin/admin` when started without credentials. It then
starts the PostgreSQL compose setup exactly as the deployment guide does,
replays the attack against that too, restarts it to check nothing is lost, and
takes a backup. In between, it archives the oldest events inside the image and
checks the archive file, the server's ledger and the dashboard's badge, and it
starts the image again in demo mode and checks it the way a visitor would see
it.

Two more jobs cover the desktop app. **desktop** starts a server from the same
commit, runs the app's tests against it under a virtual screen, then builds the
Linux package and checks it. **desktop-windows** builds the Windows installer
on Windows, installs it silently, checks what landed, and starts the server
inside it.

**windows** (v0.49) runs the server and the Claude Code connector the way
someone on Windows does: `start-shadowfax.ps1` in Windows PowerShell 5.1
sets everything up and starts the server, then `smoke_local.py` runs the
connector as Claude Code would, as a separate process fed UTF-8 on stdin with
Windows' own default text encoding, and checks text outside ASCII arrives
intact. That's the case v0.48.1 fixed, which no Linux test could see. It then
replays the scripted attack, runs the noise check, and makes the server bundle
releases carry.

Two more look at the code itself, on every push and once a week even when
nothing has changed. **supply-chain** runs `supply_chain.py`, which checks the
pinned Python packages, the dashboard's JavaScript and the Electron inside the
desktop app against the public vulnerability databases, and fails if anything
that ships has a known high or critical one. **codeql** runs GitHub's static
analysis on the Python and JavaScript; its findings are under the Security tab.
The test suite also lints the code with `ruff`, and runs on exactly the package
versions pinned in `requirements.lock`, which is what the image installs.

### Releasing

`release.py` keeps the version the same in the six files that carry it
(`app.py`, `shadowfax_agent.py`, and the `package.json` and
`package-lock.json` of the dashboard and the desktop app). CI runs
`python release.py --check` on every push, so they can't drift apart.

The checklist, for a release `X.Y.Z`:

1. **`main` is green** on the Actions page: every job, the Windows ones
   included.
2. **Set the version:** `python release.py X.Y.Z`.
3. **Write the changelog entry** at the top of `CHANGELOG.md`, headed
   `## Version X.Y.Z`. `python release.py --check` says when it's missing.
4. **Add the version to the README's roadmap table**, and to `ROADMAP.md`.
5. **Upload it to `main`** and wait for it to go green again.
6. **Publish the release** on GitHub: **Releases → Draft a new release**, a
   new tag `vX.Y.Z` on `main`, the changelog entry as the description,
   **Publish release**.
7. **Watch the release's own run** on the Actions page: **publish** and
   **Attach the desktop installers and the server bundle to the release**.
   If the code signing is set up, that second one waits for you to approve
   the signing request in SignPath.
8. **Check what it made:**
   - the release has `Shadowfax-Desktop-X.Y.Z-win-x64.exe`, the Linux
     `.AppImage` and `Shadowfax-Server-X.Y.Z.zip` attached
   - `docker pull ghcr.io/jh-infosec/shadowfax:X.Y.Z` works without signing
     in
   - the release is marked **Latest**

What the jobs check: **publish** runs once the others have passed. It checks
the tag matches the version in `app.py`, `frontend/package.json` and the
changelog, pushes the image to `ghcr.io/jh-infosec/shadowfax`, signs it with
Sigstore cosign (no stored key, it uses the job's GitHub identity), then pulls
it back and checks it starts properly. Pushing to `main` never publishes
anything. A release marked as a pre-release never becomes `:latest`. The
release job attaches the desktop installers and the server bundle (the code
with the dashboard already built, from `bundle_server.py`) once every job has
passed and the tag matches the desktop app's version too.

The first time, GitHub makes the package private. Make it public once under
**your profile → Packages → shadowfax → Package settings → Change visibility**.

### Updating the screenshots

```bash
python demo.py --fast        # against a throwaway instance
python screenshots.py        # rewrites docs/screenshots/*.png
python demo_gif.py           # records docs/demo.gif (needs ffmpeg)
```

The README's banner and its three buttons are drawn by `python
make_banner.py` (it needs Playwright's Chromium, and Pillow): the banner is
the sign-in's room with the live core and the name in it, the buttons SVG
files with the font inside them. Run it when the number of detectors changes,
since the banner says it.

The faint network behind the dashboard is `backdrop.svg`, drawn by
`python make_backdrop.py`. It writes the same file every time, so it only
needs running if you change how it's drawn.

The sign-in's machine, its room and the name are rendered pictures in
`frontend/src/scene/`. To change them, edit `scene/model.py` (the shapes, the
materials and the lights) or `scene/name.py`, and render again:

```bash
pip install bpy pillow numpy fonttools brotli scipy shapely   # in a venv of its own
python scene/render.py --quick                  # rough, to judge a change by
python scene/render.py                          # the real thing, about 45 minutes
python scene/render.py console icon             # only the dashboard's parts and the app's icon
```

Every layer shares the same lights, so change a light and render them all.
The dashboard's housings, keys and lamps are `scene/console.py`, the bar is
`scene/bar.py`, Shadowfax's mark is `scene/mark.py` and the wall behind them is
`scene/room.py`, put to size by `frontend/src/console.css`; the light inside the
cables is `scene/inside.py`. The connect window has copies of the ones it
uses in `desktop/scene/`, so copy those over too.

The frequency core (on the sign-in screen, while the console connects, in
the sidebar and behind the desktop app's connect window) is `core.js`, a
plain script with no library, drawn fresh each frame. Its rows of dots move
by `ROW_DATA`, the keyframes of the GitHub profile's own drawing. The same
file lives in `frontend/src/` and `desktop/`, and the tests check the two
match, so change one and copy it over. What doesn't move is drawn once onto a second
canvas behind it, and each frame draws only what moves, at most 30 times a
second, so keep anything new that doesn't move in `build()`. The fonts are in
`frontend/src/fonts/` (and the few the desktop app's connect window needs
in `desktop/fonts/`), from the Fontsource packages, under the SIL Open Font
License in `LICENSE.txt` beside them. The desktop icons are drawn by
`python desktop/make_icons.py`, from two pictures `scene/icon.py` renders.

The script adds a bit of data of its own (two scanners reporting on one host, a
few accounts and a user with two-factor on) so every screen has something on
it, so use an instance you don't mind adding to. The GIF script runs the demo
itself and resets the data first, so run it last. The desktop app's connect
window is taken by its own end-to-end test: set `SFX_SCREENSHOT` to
`docs/screenshots/desktop-connect.png` when running `npm run e2e`. The tests
check that every image in the README and these docs exists and is a real PNG or GIF.
