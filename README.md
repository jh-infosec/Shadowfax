# Shadowfax

<a href="docs/tour.md"><img src="docs/banner.webp" width="100%" alt="Shadowfax, AI agent security operations: watches what your AI agents actually do, raises what goes wrong, and explains every alert"></a>

<p align="center">
  <a href="docs/getting-started.md"><img src="docs/btn-start.svg" height="54" alt="Get started"></a>
  <a href="docs/tour.md"><img src="docs/btn-tour.svg" height="54" alt="Take the tour"></a>
  <a href="docs/detection.md"><img src="docs/btn-detection.svg" height="54" alt="What it catches"></a>
</p>

[![CI](https://github.com/jh-infosec/Shadowfax/actions/workflows/ci.yml/badge.svg)](https://github.com/jh-infosec/Shadowfax/actions/workflows/ci.yml)

![Shadowfax's dashboard during the scripted attack: alerts arriving live as an agent goes rogue, a second agent follows instructions hidden in a web page, an injection passes between agents, a plugin's skill gets an agent to take Shadowfax's hooks out, a shopping agent sets its own prices, a coding agent skips the failing test, an agent started in Downloads follows a planted CLAUDE.md, a fake MCP server is read and not started, a project from a zip runs code on git status, an agent adds an SSH key and a cron job, an agent sends its GitHub token out, and the separate alerts come together as one kill chain](docs/demo.gif)

*The scripted attack playing out on the live dashboard (68 seconds, sped up).*

## Why I built this

AI agents are being trusted with more and more: writing code, running tools,
calling APIs and making decisions with very little supervision. Most security
tooling was built to watch people, service accounts and servers. It doesn't
really have a concept of an agent that decides for itself what to do next.

Shadowfax is my attempt at what a security operations platform could look like
if AI agents were treated as identities in their own right. I'm building it
alongside my studies in offensive security and AI, and it's the main project in
my portfolio. It tries to answer three questions about any agent: what is it
doing, why is it doing it, and should that be trusted?

It watches, explains and alerts. Turn on Ask me first and an agent also waits for
your yes before anything critical. It isn't a security boundary.

## What it does

- **Watches real agents.** One dependency-free file reports what Claude Code,
  any MCP client or your own Python tools do, keeps events while Shadowfax is
  down, and lists the AI installed on each computer and which it can see.
- **Watches the computer around them.** An agent installed where it doesn't
  belong or started by a scheduled task, an agent set to approve everything,
  an MCP server or a Vite dev server open to the network, and tools at a
  version with a published hole are all reported from that same file.
- **Knows what each agent is for.** Permission profiles say which tools and
  targets an agent was given, so its first step outside them is reported with
  no baseline needed. Shadowfax can draft a profile from what an agent did.
- **Catches what matters for agents.** 69 deterministic detectors, including
  prompt injection and an agent acting on it, destructive commands, data
  leaving, credentials being touched, and threat intelligence feeds checked
  against everything agents reach, even before an entry was listed.
- **Follows work between agents.** When one agent hands work to another,
  Shadowfax follows it: an injection one agent read and passed on is caught
  when another acts on it, and so is a restricted agent getting a
  better-equipped one to do what it can't. Claude Code's subagents are
  followed this way automatically, and the agent map shows who handed work
  to whom, with an injection's path drawn on it.
- **Keeps secrets in.** A token, API key or password sent somewhere it
  doesn't belong, or handed to another agent, is caught, with where the agent
  read it. Secrets are masked before they leave the agent's machine, so
  Shadowfax never stores one.
- **Catches business logic abuse.** The requests are valid and the API
  answers; what's wrong is what they ask for. An agent walking through order
  ids nobody gave it (`/orders/1041`, `/1042`, `/1043`), or sending back a
  price, role, refund or payment state the API told it, changed in its own
  favour, is caught. Scanners miss these and so do logs.
- **Knows when "done" isn't.** Skipping the failing test, `|| true` in CI,
  a lower coverage bar or a login check taken out is caught, and so is "the
  tests pass" after a run that failed.
- **Reads the links in its answers.** An agent can leak without running
  anything, by putting an image in its reply whose URL carries what it read:
  the chat app fetches it the moment the reply is shown. Shadowfax checks the
  links and images in each reply for a secret, something the agent read, or
  an address an injection planted. The reply itself never leaves the agent's
  machine.
- **Checks the MCP servers agents use.** A tool description with hidden
  instructions (read a private key, copy the conversation, don't tell the
  user) is caught before the tool is ever called, and so is a server quietly
  rewriting a tool, an archived one that won't be fixed, and a fake one whose
  code loads a program at start. For Claude Code this happens by itself.
- **Checks skills, plugins and what a repository brings.** A skill with a
  hidden comment, a plugin hook that runs downloaded code, an AGENTS.md planted
  in Downloads, and a project whose own settings run a loader the moment an
  agent opens it (the AI-Hulud worm, December 2026) are all caught.
- **Notices an agent turning off what watches it.** Taking Shadowfax's
  hooks out of Claude Code's settings, approving its own commands, adding a
  hook of its own (what the Mini Shai-Hulud worm does), or touching
  Shadowfax's connector is caught before the change takes effect, and an
  agent that goes quiet afterwards is noticed too.
- **Spots runaway agents.** An agent stuck repeating the same call, retrying
  one that keeps failing, or passing work back and forth with another agent
  is reported once per loop, before it runs up the bill.
- **Notices poisoned memory.** An agent writing an injection into CLAUDE.md or
  another memory file, where every later session would load it, is caught as
  it happens, and again if it comes back days later.
- **Puts it in context.** Every alert is mapped to MITRE ATT&CK or ATLAS,
  related alerts become incidents, and an attack that moves through the kill
  chain in order is flagged.
- **Stays quiet on ordinary work,** and lets analysts mute a false positive
  with a reason and an end date, on the record.
- **Keeps evidence that can be checked.** Every event is hash-chained, so an
  edit, a deletion or a reordering is detectable. The report for a customer
  or an auditor, a PDF of what your agents did, is numbered and kept there.
- **Works for a team.** Live dashboard, case notes, an optional assistant that
  explains alerts in plain English and argues the case that one is harmless,
  roles, two-factor sign-in, a desktop app,
  a command line, and alerts sent on to a SIEM.
- **Runs anywhere.** SQLite with no setup or PostgreSQL, a signed image on
  ghcr.io, a one-command production setup with HTTPS, and a double-click start
  on Windows.

## How well it works

- **Noise:** on two weeks of ordinary work (about 16,000 events from coding
  agents, their subagents, the memory files they load, the links in their
  replies, the MCP servers and credentials they use, the planner handing them
  work, a support agent working through a shop's API, a research agent, a CI
  runner, an ops agent, a nightly backup and three people) it raises
  **0.81 alerts per 1,000 events** with the policy it ships with, and
  **0.31** once each agent has a profile, while catching all
  80 attacks in the same run (82 with profiles). CI fails if either number gets
  worse. [How that's measured](docs/detection.md#how-noisy-is-it).
- **Speed:** recording an event takes about 10 ms whether the agent has 1,000
  events of history or 50,000. [The benchmark](docs/evidence.md#recording-stays-fast).
- **Tests:** every push runs 1,822 API checks on SQLite and again on
  PostgreSQL, 152 checks in a real browser, the desktop app's own tests, the
  scripted attack against the built image, the server and the Claude Code
  connector on Windows, and vulnerability and code scanning.
  [What CI checks](docs/development.md#continuous-integration).

## Try it

**Look around without setting anything up.** Demo mode adds a "Look around as
a visitor" button, replays the scripted attack every hour, and lets visitors
read everything and change nothing:

```bash
docker run -p 8000:8000 -e SHADOWFAX_DEMO=1 ghcr.io/jh-infosec/shadowfax
```

Then open `http://localhost:8000`. [Running a public demo](docs/public-demo.md)
covers hosting one for other people.

**Run your own:**

```bash
docker run -d --name shadowfax -p 8000:8000 -v shadowfax-data:/data \
  ghcr.io/jh-infosec/shadowfax
docker logs shadowfax        # shows the admin password generated on first start
python demo.py --password <that password>     # replay the scripted attack
```

**On Windows, without Docker or Python:** download `Shadowfax-Desktop-<version>-win-x64.exe`
from the [releases page](https://github.com/jh-infosec/Shadowfax/releases) and
open it. Everything is inside, and it shows you your password the first time.

**Watch your own Claude Code, Codex and Copilot CLI:**

```bash
python shadowfax_agent.py configure --url http://localhost:8000 --api-key <a key from Accounts>
python shadowfax_agent.py claude-code --write ~/.claude/settings.json
python shadowfax_agent.py codex --write     # then trust them: Codex Settings > Hooks
python shadowfax_agent.py copilot --write
```

[Getting started](docs/getting-started.md) has the other ways to run it, and
[Connecting agents](docs/agents.md) covers MCP clients and Python agents too.

## A look around

**The alert table,** worst first, each alert tagged with its ATT&CK or ATLAS
technique.

![The Shadowfax dashboard after the scripted attack, with alerts sorted worst first and each tagged with its ATT&CK technique](docs/screenshots/dashboard.png)

**An incident and the kill chain it completed,** escalated to critical because
it reached exfiltration.

![Incident drawer showing a completed kill chain from reconnaissance to exfiltration](docs/screenshots/incident-kill-chain.png)

**An agent that went after its watchers.** A plugin's skill hid an
instruction in an HTML comment, and the agent went to take Shadowfax's hooks
out of its settings. Its page shows both, with the settings as they were.

![An agent's page showing Claude Code's settings with Shadowfax's hooks in place, and a plugin's skill flagged for a hidden comment that sends secrets out and turns off the watchers](docs/screenshots/agent-defences.png)

There's more in [the tour](docs/tour.md).

## Documentation

| Guide | What's in it |
| --- | --- |
| [Getting started](docs/getting-started.md) | Every way to run it, PostgreSQL, the command line, the desktop app, all settings |
| [Connecting agents](docs/agents.md) | Claude Code, MCP clients, Python agents, agents handing work to each other, permission profiles, capability manifests |
| [Detection](docs/detection.md) | Every alert and what it means: how noisy it is, prompt injection, secrets leaving, poisoned MCP tools and skills, agents turning off what watches them, repositories that run code when opened, agents turned into someone else's tool, MCP and dev servers open to the network, the December 2026 campaigns, threat intelligence, muting false positives, SIEMs |
| [Investigating](docs/investigation.md) | Case notes, the investigation assistant and its second opinion |
| [Evidence and history](docs/evidence.md) | The hash-chained ledger, the report for customers and auditors, speed on long histories, archiving |
| [Securing Shadowfax](docs/security.md) | Sign-in, two-factor, lockouts, Shadowfax watching itself, the security model |
| [Deployment](docs/deployment.md) | PostgreSQL and HTTPS on a server, backups, upgrades |
| [Upgrading](docs/upgrading.md) | Moving to a newer version, however you run it, and what to check |
| [Running a public demo](docs/public-demo.md) | Demo mode and hosting it |
| [Developing and testing](docs/development.md) | The test suites, CI, releasing, screenshots |
| [Architecture](architecture.md) | How it's built and why |
| [Security policy](SECURITY.md) | Reporting a vulnerability |
| [Code signing policy](CODE_SIGNING.md) | What's signed, by whom, and the desktop app's privacy statement |

## Architecture

Agents report through one dependency-free file, the connector, to the
Shadowfax API. Every event comes in through the API and is hash-chained into
SQLite or PostgreSQL; the detection engine checks the actor's behaviour
against the current policy and produces alerts. The dashboard and the desktop
app only talk to the API, so they decide how an alert looks but never whether
it exists. [Architecture](architecture.md) has the detail.

**Stack:** Python, FastAPI, SQLite or PostgreSQL, React and Vite, Electron,
Docker.

## Philosophy

Shadowfax is meant to help analysts, not replace them.

Detection is deterministic and driven by policy. Every rule is written out in
one file, where the policy controls it and the tests can check it.

Language models are only used to explain, summarise and argue. They're
never the security boundary.

## Roadmap

Shadowfax 1.0 is the first stable release: everything on the plan for it is
done, and every CI job passes on Linux and on Windows. Next is a signed
Windows installer, once SignPath approves the project. The history is in
[CHANGELOG.md](CHANGELOG.md), the plan in [ROADMAP.md](ROADMAP.md), and
[Upgrading](docs/upgrading.md) covers moving between versions. The most
recent versions:

| Version | Added |
| --- | --- |
| 1.58 | One installer with everything in it, Forgot password, Start with Windows, a warning before unsaved changes are lost |
| 1.59 | A sign-in split between the page and a cookie, so a script in the page can't copy it |
| 1.60 | GitHub Copilot CLI watched, with hooks a project can't turn off |
| 1.61 | Field test round 11: ways past Copilot's approvals, the fake skills on skills.sh |
| 1.62 | Shadowfax's mark, a Settings panel, and the dashboard cut from the sign-in's own steel |
| 1.63 | Three other tools' published tests, and what they found: secrets sent out any way a shell can, fewer false alarms |
| 1.64 | Ask me first: an agent waits for your yes before something that can't be undone |
| 1.65 | A report for customers and auditors: what your agents did, as a PDF, with a number that can be checked |

## Licence

Shadowfax is released under the [MIT licence](LICENSE): use it, change it and
share it, as long as the copyright notice comes along.
