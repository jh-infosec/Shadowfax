# Upgrading

How to move to a newer Shadowfax, whichever way you run it, and what to check afterwards. Back to the [README](../README.md).

## Before you start

**Take a backup.** Database changes are applied automatically when the new
version starts, and they only go forward: an older version may not open a
database a newer one has changed. The way back is the backup.
[Backing up](deployment.md#5-back-up-the-database) covers the PostgreSQL
setup; with SQLite, stop Shadowfax and copy the database file.

**Read the changelog** from your version up to the new one. Anything you have
to do yourself is listed below too, but the [changelog](../CHANGELOG.md) says
why.

**Upgrading to 1.59 from anything older:** everyone signs in to the dashboard
once more, because the way the browser holds a sign-in changed. Scripts, the
command line and connectors aren't affected.

## The published image

```bash
docker pull ghcr.io/jh-infosec/shadowfax
docker stop shadowfax && docker rm shadowfax
docker run -d --name shadowfax -p 8000:8000 -v shadowfax-data:/data ghcr.io/jh-infosec/shadowfax
```

The data is in the `shadowfax-data` volume, so it comes with you. To stay on
one version, use a tag like `ghcr.io/jh-infosec/shadowfax:1.0.0` instead of
the latest.

## The PostgreSQL setup

From the folder you set it up in:

```bash
git pull
docker compose -f docker-compose.postgres.yml up -d --build
```

[Upgrading](deployment.md#8-upgrading) in the deployment guide has the
details.

## On Windows, with the start script

1. Download the new `Shadowfax-Server-<version>.zip` from the
   [releases page](https://github.com/jh-infosec/Shadowfax/releases) and unzip
   it next to the old folder.
2. Stop the old one (Ctrl+C), and double-click `start-shadowfax.bat` in the
   new one. Its first run sets up Python again, which takes a minute.
3. Delete the old folder once you're happy.

Your data is in `%LOCALAPPDATA%\Shadowfax\shadowfax.db`, outside both
folders, so the new version finds it. If you set Shadowfax up before v0.49,
your database may be `shadowfax.db` inside the old folder instead. Copy it to
`%LOCALAPPDATA%\Shadowfax\shadowfax.db` before step 2 (with the old one
stopped), or the new one starts empty.

## From source

```bash
git pull
pip install -r requirements.txt
cd frontend && npm ci && npm run build && cd ..
```

Then restart the server.

## The desktop app

Install the new installer over the old one. Your server address, settings and
data are kept.

From 1.58 the app has the server inside it, so upgrading the app upgrades both.
If you've been running `start-shadowfax.bat`, run it once at 1.58 so it can
leave a note of where your data is, then close its window and open the app. From
then on the app is all you need.

## The connector on each agent's machine

Copy the new `shadowfax_agent.py` over the old one. An older connector keeps
working with a newer server, but misses what's new on its side.

If a version added hooks, run this again to pick them up (your other settings
are kept, and the old file is saved as `settings.json.bak`):

```bash
python shadowfax_agent.py claude-code --write ~/.claude/settings.json
```

| Version | Why run it again |
| --- | --- |
| 0.47 | Subagents: the `PreToolUse` hook for the Agent tool, and `SubagentStop` |
| 0.48 | Memory files: the `InstructionsLoaded` hook |
| 1.3 | MCP servers' tool lists: the `SessionStart` hook |
| 1.4 | Agents changing their own settings: `PreToolUse` for edits and commands, `ConfigChange`, `SessionEnd` |
| 1.7 | Links and images in replies: the `Stop` hook |

## Your policy

Upgrades never change a policy you've saved, so a better default in a new
version is yours to take or leave. Open **Edit policy** to change it.

| Version | Setting | The new default | What it does |
| --- | --- | --- | --- |
| 0.43 | `dormancy_threshold_minutes` | `4320` | a weekend away isn't a dormant account coming back |
| 0.43 | `engagement_scope` | add `"tasks": ["engagement_*"]` | the engagement scope applies to engagement work only |
| 0.48 | `memory_files`, `memory_tools` | leave out | the built-in lists of memory files and tools apply |
| 0.50 | `secret_destinations` | leave out | each credential's own service is where it belongs |
| 1.2 | `loop_*` | leave out | the thresholds in [Runaway agents](detection.md#runaway-agents) apply |
| 1.4 | `silence_after_tamper_minutes` | leave out | 30 minutes of quiet after an agent turns its hooks off is [`agent_went_silent`](detection.md#agents-turning-off-what-watches-them) |
| 1.18 | `repo_autorun_allow` | leave out | add the names or paths of your own tools that git settings run, so they aren't [`repo_autorun`](detection.md#a-repository-that-runs-code-when-its-opened) |
| 1.20 | `destructive_action_rules`, the `credential write` rule | add `"writes_only": true` | only writing to `authorized_keys`, `.aws/credentials`, `/etc/shadow` or a private key counts; reading one doesn't |
| 1.43 | `destructive_action_rules`, the `recursive delete` rule | leave out, or `"except_throwaway": true` | a delete of only build output, caches or a temp folder (`rm -rf node_modules dist`) doesn't count; set `false` to have every `rm -rf` count again |
| 1.28 | `git_remote_allow` | leave out | add the hosts of your own git servers (`git.example.com`, or `example.com` for every host under it), so a push there counts like one to GitHub in [`repo_exfiltrated`](detection.md#an-agent-sending-the-repository-out) |

Settings a newer version added and your policy doesn't mention use their
defaults automatically. The two from v0.43 are the exception, because they
change settings your policy already has. [How noisy is it?](detection.md#how-noisy-is-it)
explains them.

## Things that happen once

- **0.33:** everyone is signed out once, because sessions from before it
  can't be refreshed.
- **0.49:** on Windows, the start script keeps data in `%LOCALAPPDATA%`. See
  above if your database was next to the code.
- **1.3:** a tool definition with instructions for the model was a
  `prompt_injection` alert; from 1.3 it's `tool_poisoned`. A tool's own
  "note to the LLM" no longer counts, since tool descriptions are written for
  the model.
- **1.4 and later:** the first time a new version starts, it checks every
  agent again with its own detectors (the log says "rescanning every agent").
  Anything the new version sees differently, like 1.3's `tool_poisoned`,
  changes then. Before 1.4 that happened at each agent's next event instead,
  and could raise a `history_rewritten` that wasn't one.

## Checking it worked

- `GET /healthz` reports the new version.
- **The ledger badge** on the dashboard says verified.
- `python shadowfax_agent.py check` on an agent's machine connects.
