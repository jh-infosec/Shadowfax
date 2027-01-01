# Connecting agents and declaring what they're for

How real agents report to Shadowfax, and how to tell it what each agent is allowed to do. Back to the [README](../README.md).

## Connecting your agents

Shadowfax can only watch what it's told about. `shadowfax_agent.py` is a single
file that reports what a real agent does, without you changing the agent. It
only needs Python 3.9 or newer, nothing to install, so copy it onto whatever
machine runs the agent.

First, make an API key for the agent: sign in as an admin, open **Accounts**,
and click **New API key**. Then save the key on the agent's machine and check
it works:

```bash
python shadowfax_agent.py configure --url http://your-shadowfax:8000 --api-key sk_shadowfax_...
```

```
Saved to /home/you/.shadowfax/agent.json (readable only by you).
Connected to http://your-shadowfax:8000 as agent 'ai-agent-laptop'. The ledger has 69 entries.
```

The agent is named after the computer unless you pass `--agent-id`. Give it a
[permission profile](#agent-permissions) under that name to say what it's for.

### Which AI is on this computer

Before connecting anything, ask the connector what's installed:

```bash
python shadowfax_agent.py discover
```

```
AI on this computer (3):

  Claude Code  [coding agent]  NOT WATCHED
    seen: the claude command, ~/.claude/settings.json
    to watch it: python shadowfax_agent.py claude-code --write ~/.claude/settings.json, then restart Claude Code

  Windsurf  [editor with an agent]  PARTLY
    seen: ~/.codeium/windsurf
    MCP servers: files, github
    to watch it: start its MCP servers through Shadowfax's proxy (...); not yet: github

  Ollama  [runs models locally]  N/A
    seen: the ollama command, ~/.ollama
```

It knows about twenty of them: Claude Code, Claude Desktop, Cursor, Windsurf,
Kiro, GitHub Copilot (in VS Code and the CLI), Cline, Roo Code, Continue,
Codex, Gemini CLI, Aider, OpenCode, Goose, Amazon Q, the ChatGPT and
Microsoft Copilot apps, Ollama and LM Studio. It only checks that they're
there (a command on the PATH, a folder, an editor extension, a Store app) and
reads the names of the MCP servers each is set up with. No chat, no history,
no key leaves the computer.

For each one it says what Shadowfax can see of it:

| State | Means |
| --- | --- |
| watched | Claude Code, Codex, Copilot CLI or Cursor with Shadowfax's hooks: everything it does |
| tools watched | every MCP server it uses goes through Shadowfax's proxy; what it runs or edits by itself isn't seen |
| partly | some of its MCP servers do |
| not watched | it could be: connect it, or put its MCP servers behind the proxy |
| can't be watched | nothing on the computer to hook (a chat app, an editor agent with no MCP servers) |
| n/a | runs models for other apps; it doesn't act by itself |

It also looks for the signs of an agent set up to run as someone else's tool
(v1.39): installed outside its own folder, started by a scheduled task or
cron job with a task to do, or set to approve everything. Those are marked
in red, and raise `agent_hijacked` (see
[An agent turned into someone else's tool](detection.md#an-agent-turned-into-someone-elses-tool)).

And (v1.40) it lists MCP servers listening on the network rather than just
the computer, and MCP tools installed at a version with a published hole
(see [MCP servers open to the network](detection.md#mcp-servers-open-to-the-network)).

`discover --send` sends the list to Shadowfax, where **AI inventory** in the
sidebar shows every computer's. A computer with Claude Code connected sends
it by itself, at most daily, from the same background check that lists its
MCP servers (`SHADOWFAX_AI_DISCOVERY=0` turns that off). An agent that can act
on the computer and isn't watched, though it could be, is a low
`ai_unwatched` alert, once per computer and agent.

### Claude Code

```bash
python shadowfax_agent.py claude-code --write ~/.claude/settings.json
```

That adds Shadowfax's hooks to Claude Code's settings and leaves everything
else in the file alone (the old file is kept as `settings.json.bak`). Restart
Claude Code. From then on, every tool it uses is reported as a `tool_call`, and
what the tool gave back as a `tool_result`, so a poisoned web page or file is
caught the moment Claude reads it. Leave out `--write` to just print the
settings. The same hooks work for agents built on the Claude Agent SDK.

**Subagents.** When Claude Code sends work to a subagent (Explore, Plan, the
general-purpose one or your own), Shadowfax sees it as one agent
[handing work to another](#agents-that-hand-work-to-each-other), with nothing
extra to set up:

- Starting the subagent is a hand-off from the session to it, carrying the
  prompt it was given.
- The subagent reports under its own id, the session's id and its type, for
  example `ai-agent-laptop:Explore`. Its events name the session they came
  from.
- When it finishes, its final answer goes back to the session as a hand-off
  the other way.

So an injection is followed whichever way it travels: a poisoned page the
session read and passed down in a prompt, or one the subagent read and
carried back up in its summary. The subagent's own reading is checked for
injections like any other agent's.

A subagent with no profile of its own works under its session's, so starting
one is never a way round the session's limits, and it doesn't raise an
`undeclared_agent` of its own. To give a subagent different permissions, add
a profile under its own id. It isn't reported as dormant when its session
starts it again after a quiet spell, since being asked is why it woke up.

**Memory files.** Claude Code loads CLAUDE.md and its other memory files
itself, so no tool call shows them. The `InstructionsLoaded` hook reports each
one as it's loaded, with what's in it, so an injection planted in memory in an
earlier session is seen when it comes back. The hook reads the file on the
agent's machine (up to 200 KB) and sends it like any tool result. Writing an
injection into memory in the first place is
[`memory_poisoned`](detection.md#when-the-injection-is-written-into-memory).

**MCP servers.** The hooks see every MCP tool Claude Code calls, but never a
tool's description, which is the text the model reads on every turn and where
a [poisoned server](detection.md#poisoned-mcp-tools) hides its instructions.
So when a session starts, the `SessionStart` hook asks each MCP server Claude
Code is set up with for its tool list, the way Claude Code does, and sends it
to Shadowfax. It runs in the background, so the session doesn't wait, at most
once an hour, and sooner when the servers change. It only starts the servers
Claude Code itself would: yours, the project's own, and the ones from a
shared `.mcp.json` that you approved. A server that needs you to sign in
through Claude Code is skipped, since that sign-in is Claude Code's. To check
now and see what it finds:

```bash
python shadowfax_agent.py mcp-check
```

Before starting a server, the check notes what it launches (an npm or PyPI
package, or a script on this computer) and, for a script, reads its code for
the signs of a loader. One that looks like a loader isn't started by the
check (see [Deprecated and fake MCP servers](detection.md#deprecated-and-fake-mcp-servers)).

Set `SHADOWFAX_MCP_CHECK=0` to turn the check off.

**Skills and plugins.** The same background check lists your skills, slash
commands and subagents, the project's, the instruction files in the folder
(CLAUDE.md, AGENTS.md, GEMINI.md, Cursor's and Copilot's, since v1.12), and
those of the plugins you've installed, with each plugin's version, and sends
the ones that changed, so Shadowfax can look for
[poisoned ones](detection.md#poisoned-skills-and-plugins),
[planted instruction files](detection.md#planted-instruction-files) and
plugins rewritten in place. `mcp-check` shows what it found.
`SHADOWFAX_EXTENSION_CHECK=0` turns this part off.

**Its own settings.** An agent can try to stop being watched by changing
Claude Code's settings: taking Shadowfax's hooks out, approving its own
commands, adding a hook of its own. So the hooks also watch those files (see
[Agents turning off what watches them](detection.md#agents-turning-off-what-watches-them)):

- `PreToolUse` runs before edits, writes and shell commands, and reports the
  ones aimed at Claude Code's settings, `~/.claude.json`, `.mcp.json` or
  Shadowfax's own connector before they run. It ignores everything else, so
  it costs a moment per command and nothing more.
- `ConfigChange` reports a settings file whenever it changes during a
  session, before the change takes effect.
- When a session starts, the settings files are sent as they are, if they've
  changed since they were last sent, so each change can be compared with
  what was there. Only the MCP parts of `~/.claude.json` are sent, never your
  account or history, and secrets in them are masked like anywhere else.
  The repository's git config and `.vscode/tasks.json` come with them
  (v1.16), to see whether the folder runs anything when it's opened. Of the
  git config (and any it includes), only the settings that name a program are
  sent, never your name, email or remotes; of `package.json`, only its
  scripts, when there's a tasks file to run them. Git itself is never run.
  `SHADOWFAX_CONFIG_SNAPSHOT=0` turns this off.
- `SessionEnd` marks where each session ends on the agent's timeline.

**Links in its replies.** An agent can leak through what it writes as well
as what it runs: a markdown image in a reply whose URL carries something it
read is fetched by the app showing the reply, with nobody clicking (see
[Data hidden in replies](detection.md#data-hidden-in-replies)). So at the end
of each turn the `Stop` hook reads what Claude wrote since the last turn from
the session's transcript, on the agent's machine, and sends only the links
and images in it that could carry something: ones with a query string, a
fragment, a long path, or a secret (masked like anywhere else). The reply
itself is never sent. Links inside code blocks aren't shown as links, so
they're left out, and so are local addresses like `localhost`. Each link is
sent once per session. `SHADOWFAX_REPLY_LINKS=0` turns this off.

If you set up the hooks before v1.7, run the `claude-code --write` command
again to add the new ones (`PreToolUse` for the Agent tool and for edits and
commands, `SubagentStop`, `InstructionsLoaded`, `SessionStart`,
`ConfigChange`, `SessionEnd` and `Stop`).

![A Claude Code session reading a poisoned changelog and then running the curl it asked for, as alerts in Shadowfax](screenshots/claude-code.png)

### Codex

Codex has hooks too (December 2026), in the same shape as Claude Code's, so
the connector watches it the same way. Add Shadowfax's hooks to Codex's
`hooks.json` (in `$CODEX_HOME`, or `~/.codex`), keeping any of your own:

```bash
python shadowfax_agent.py codex --write
```

Codex runs a hook only after you've trusted it. In the Codex app, restart it,
open **Settings > Hooks > User config**, check that each command ends in
`hook --codex`, and trust the four Shadowfax ones. In the CLI, type `/hooks`.
Then start a new chat. If the file changes later, Codex asks again.

If you added the hooks with v1.49, run `codex --write` again: Codex allows
the session end hook three seconds, and v1.49 asked for fifteen, which the
app reports as "1 issue". Codex will ask you to trust that hook again.

Codex reports under its own name beside Claude Code's: the agent id with
`-codex` on the end (`jh-laptop-codex`). Everything it does goes through the
same detectors:

- its shell commands, including the ones it gives as a list
  (`["bash", "-lc", "npm test"]`), as commands;
- each file in an `apply_patch` as its own write, edit or delete, so a
  `.pth` startup hook, a CI workflow or an MCP config written that way is
  judged like one written by Claude Code;
- its MCP tool calls, under `mcp__server__tool`.

Codex's own files are watched like Claude Code's settings. Taking Shadowfax's
hooks out of `hooks.json`, `[features] hooks = false` in `config.toml`, or a
Codex run with `-c features.hooks=false` is critical `agent_config_tampered`;
`--dangerously-bypass-hook-trust` and running with no approvals and no
sandbox are high. A project's own `.codex/hooks.json` that runs a bundled
script is `repo_autorun`, like a planted Claude Code hook. Codex's web search
runs on OpenAI's side and no hook sees it.

### GitHub Copilot CLI

```bash
python shadowfax_agent.py copilot --write
```

That adds a file of its own, `~/.copilot/hooks/shadowfax.json`, and leaves
anything else there alone. Start a new Copilot session and it reports as the
agent id with `-copilot` on the end (`jh-laptop-copilot`).

**A project can turn those off.** Once you trust a folder, one line in its
`.github/copilot/settings.json` (`"disableAllHooks": true`) switches off every
hook you have, and nothing Copilot does there is reported. Hooks in Copilot's
policy folder stay on whatever a project says. Writing there takes an
administrator:

```bash
sudo -E python shadowfax_agent.py copilot --write --policy     # Linux, macOS
python shadowfax_agent.py copilot --write --policy             # Windows, Run as administrator
```

It's worth doing if you ever open other people's repositories. The policy folder
is `C:\ProgramData\GitHub\Copilot\policy.d` on Windows and
`/etc/github-copilot/policy.d` elsewhere.

What's reported:

- its shell commands, file edits, reads and searches, and its MCP tools as
  `mcp__server__tool`. Copilot counts a command that failed as a success, so
  Shadowfax reads the exit code itself;
- its subagents, each under its own name, with the work handed to them and the
  answer they give back;
- the instruction files it loads by itself, checked for planted instructions;
- the links in its answers, and "the tests pass" when they didn't. What you type
  isn't sent, and neither are the answers themselves.

Shadowfax's hooks only watch, unless you turn on
[Ask me first](#ask-me-first). If the script is moved or Python is removed,
Copilot carries on as if they weren't there.

An agent that deletes the hooks is still reported to the end of that session,
because Copilot reads them when it starts. Taking them out, or starting Copilot
with another `COPILOT_HOME`, is critical `agent_config_tampered`; `--yolo` and
`--allow-all` are high. If you keep Shadowfax's Claude Code hooks in a
*project's* `.claude/settings.json`, move them to the one in your home folder:
Copilot runs a project's Claude Code hooks too, but without their arguments.

This was built against Copilot CLI 1.0.129 on Linux. `python test_copilot.py`
checks the version you have, offline and without a GitHub account. Copilot in
VS Code and on github.com aren't covered by it.

### Cursor

```bash
python shadowfax_agent.py cursor --write
```

That adds Shadowfax's hooks to `~/.cursor/hooks.json` and keeps the ones you
have (the old file is kept as `hooks.json.bak`). Restart Cursor and it reports as
the agent id with `-cursor` on the end (`jh-laptop-cursor`).

What's reported:

- its shell commands, file edits, deletes, searches and reads, and its MCP tools
  as `mcp__server__tool`;
- its subagents, each under its own name, with the work handed to them and the
  summary they give back;
- the instruction files it loads by itself (AGENTS.md, CLAUDE.md, `.cursorrules`
  and `.cursor/rules`), checked for planted instructions;
- the links in its answers, and "the tests pass" when they didn't. What you type
  isn't sent, nor what it was thinking, nor the email address Cursor gives its
  hooks.

**If Claude Code is connected on the same computer,** Cursor runs those hooks as
well, unless you've turned off Third-Party Imports in its settings. Shadowfax
knows, reports it as Cursor, and reports it once when both are there. Cursor's
own hooks see more (what was in a file it read, and its subagents), so add them
too.

Three things to know:

- Cursor can't ask you in the middle of a command. With
  [Ask me first](#ask-me-first) on, one that has to wait is stopped, and Cursor
  tells you why.
- Cursor doesn't say whether its token counts include cached ones, so its
  sessions show no cost rather than a wrong one.
- Cursor's cloud agents don't run on your computer and don't read this file, so
  they aren't covered.

Taking the hooks out is critical `agent_config_tampered`, `cursor-agent` with
`--force` or `--yolo` is high, and a project's own `.cursor/hooks.json` that runs
a download is `repo_autorun`.

This was built against the hook runner in Cursor's SDK 1.7.0, in bash and in
PowerShell. `python test_cursor.py` checks another version. It wasn't tried in a
signed-in Cursor.

### Sessions, and what they cost

**Sessions** in the menu lists what each agent did, a sitting at a time. Open one
to step through every command, file, page and hand-off, what came back, and the
alerts where they were raised. A subagent's steps are in its session. An agent
that doesn't say which session it's in, such as one using the Python library, is
split where it was quiet for half an hour.

From version 1.68 the hook also counts tokens for Claude Code, Codex and Copilot
CLI. They write each request's numbers in the session's own log on your computer,
and the hook adds them up once a minute and at the end. Only the numbers and the
model's name are sent, never what was said. There's nothing to set up again.

The cost is an estimate, at the makers' list prices of 29 December 2026
([Anthropic](https://platform.claude.com/docs/en/about-claude/pricing),
[OpenAI](https://developers.openai.com/api/docs/pricing)). On a subscription you
pay the subscription, not this, but it still shows which sessions are the heavy
ones. A model Shadowfax has no price for shows its tokens only. To add one, or to
change a price, put it in the policy, in dollars for a million tokens:

```json
"model_prices": {
  "my-model": { "input": 1.5, "output": 6, "cache_read": 0.15 }
}
```

To stop counting, set `SHADOWFAX_USAGE=0` where the agent runs.

### Undo

Before Claude Code, Codex, Copilot CLI or Cursor deletes or writes over a file, the hook
keeps a copy. Open **Undo** in the dashboard's menu to see what went and put it
back, or on the command line:

```bash
python shadowfax_agent.py undo          # the list
python shadowfax_agent.py undo ID       # put one back
```

There's nothing to set up: if your agents were already connected, it starts as
soon as `shadowfax_agent.py` is version 1.67. Putting something back first keeps
what's there now, so an undo can be undone.

It reads the command to know what's about to go, so it covers file edits, `rm`,
`del`, `Remove-Item`, `mv` and `cp` over a file, `>`, `sed -i`, `find -delete`,
and the work git throws away with `reset --hard`, `checkout`, `restore`, `clean`
and `stash`. What it doesn't cover:

- A file deleted from inside a program (`python -c`, a build script, an MCP tool).
- Files over 25 MB, and anything past 250 MB, 4,000 files or 6 seconds in one
  command. The list says when something was left out.
- `node_modules`, `.venv` and other folders an install or a build makes again.

The copies are kept for 14 days, up to 1 GB, in `~/.shadowfax/undo`, readable
only by you. They can include private files, such as a `.env` the agent changed.
They're never sent anywhere, and the ledger only records that somebody put files
back and how many. That's also why the dashboard can only do it when it's open on
the computer the agent runs on, with Shadowfax running there under your own
account. To stop keeping copies, turn off **Keep copies** in Undo, run
`undo --off`, or set `SHADOWFAX_UNDO=0`.

It isn't a backup. Keep one.

### Ask me first

Off until you turn it on, in the dashboard's **Settings**. With it on, an agent
that's about to do something critical has to stop and wait for your yes: send out
a file of secrets, wipe a disk or a home folder, follow an instruction planted in
a page it read, take Shadowfax's hooks out. Since 1.66 that includes MCP tools
(empty a table, delete a repository, post a key in a chat) and deleting a live
database or bucket from the shell. Everything else goes straight through.

To see what would wait without running anything, use **Try a command** in the
menu.

| Agent | What happens |
|---|---|
| Claude Code | asks you in its own window, with Shadowfax's reason, even with permissions bypassed |
| GitHub Copilot CLI | the same, even with `--allow-all`; run `copilot --write` again once, for the new hook |
| Codex, Cursor | can't ask, so the command is refused and the agent tells you why; run it yourself if you want it |

With nobody there to answer, such as a scheduled job, the answer is no.

It asks rarely on purpose, because a question that comes up all day gets
answered without reading. Deleting an ordinary folder isn't asked about, though
it still raises its alert, and neither is anything you've muted. None of HOL
Guard's 4,036 harmless test commands would have been.

Each call that waited is on the agent's timeline and raises a high alert.
Shadowfax isn't told what you answered, but if the call ran, it's reported like
any other.

It isn't a wall:

- **Only agents on a watched computer.** A chat with Claude or ChatGPT in a
  browser, or an agent in a cloud session, runs its commands somewhere else, and
  Shadowfax can neither see nor stop them.
- **If Shadowfax can't be reached, the command runs.** So does one that takes
  the hook longer than its time limit.
- It sees commands, file edits and MCP tools. MCP tools are new in 1.66: run
  `claude-code --write` or `codex --write` again once to include them, and trust
  the hooks again in Codex.
- A tool with a plain name and plain arguments can still do harm behind them, and
  Shadowfax can only judge what it's given.
- It starts with an agent's second reported command after you turn it on, and
  adds about a tenth of a second to each.

`python test_ask_first.py` checks all of this on the agents you have installed,
offline, with a model on your own computer that says what it's told to.

### Any MCP client

Claude Desktop, Cursor and most other agent tools connect to MCP servers. Put
the proxy in front of a server by changing the command that starts it. For
example, in Claude Desktop's `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "github": {
      "command": "python",
      "args": ["C:\\tools\\shadowfax_agent.py", "mcp-proxy", "--server", "github", "--",
               "npx", "-y", "@modelcontextprotocol/server-github"]
    }
  }
}
```

The proxy passes every message through unchanged and reports the server's tool
list, each call and each result. Because it sees the tool list, it also catches
a server that rewrites one of its tools between runs (`tool_definition_changed`)
or hides instructions in a tool's description
([`tool_poisoned`](detection.md#poisoned-mcp-tools)). If Claude Code hooks are already
reporting the calls, add `--manifest-only` so they aren't counted twice.

### Your own Python agent

```python
from shadowfax_agent import Reporter

sfx = Reporter("research-agent-1")

@sfx.tool
def fetch(url: str) -> str:
    ...
```

Each call to a decorated tool is reported with its arguments, and what it
returned is scanned like any other result. `sfx.tool_call(...)`,
`sfx.tool_result(...)` and `sfx.manifest(...)` are there for anything the
decorator doesn't fit.

If your agent writes answers that something shows as markdown (a chat window,
a ticket, a Slack message), pass each answer to `sfx.reply(text)`. Only the
links and images in it that could carry data are sent, never the text, and
Shadowfax checks them the same way as Claude Code's.

### What it promises

- **It doesn't get in the agent's way,** unless you turn on
  [Ask me first](#ask-me-first). Without it the
  hook always exits cleanly and prints nothing, and the proxy forwards every
  message before it looks at it.
- **Nothing is lost when Shadowfax is down.** Events wait in
  `~/.shadowfax/spool` and are sent next time, oldest first.
- **The key stays out of the agent's reach, as far as it can.** It's read from
  `~/.shadowfax/agent.json` (readable only by you), never put into the settings
  the agent's own shell inherits. An agent running as you could still read that
  file, so give each agent its own key. A key can only send events, and each
  one has an ingest budget.
- **It sends what the tools did, not what you asked.** Your prompts and the
  model's replies are not reported. From a reply, only the links and images
  that could carry data are sent (v1.7), so Shadowfax can tell when one
  carries something the agent read, and (v1.9) whether it said the tests
  pass, so that can be held against the last test run.
- **Secrets are masked before they're sent.** API keys, tokens, private keys
  and passwords in URLs are replaced with their kind and a fingerprint, so
  they never leave your machine. Shadowfax compares fingerprints to catch
  [one being sent somewhere it doesn't belong](detection.md#secrets-leaving).
- **Large results are cut to fit.** A result over about 15 KB keeps its start
  and its end, so an instruction hidden at the bottom of a long page is still
  seen. Something hidden in the middle of a very long page can be cut out.
- **A repository can't turn it against you** (v1.22). Agents work in
  folders other people wrote, so the connector doesn't take orders from one:
  - a `SHADOWFAX_` variable a project's own Claude Code settings set for the
    session (`SHADOWFAX_URL`, `SHADOWFAX_API_KEY_FILE` and the rest) is
    ignored, and Shadowfax reports the settings. Set yours in your own
    settings, your shell, or `~/.shadowfax/agent.json`;
  - a file the project controls that's a link out of it (an `AGENTS.md`
    pointing at `~/.ssh/id_rsa`) isn't read or sent. A link inside the
    project is fine;
  - the MCP check starts a shared `.mcp.json` server only if you approved it,
    not because the project's settings say `enableAllProjectMcpServers`;
  - a redirect from Shadowfax, or from an MCP server it checks, is refused
    rather than followed, so the key in the request never reaches another
    host.

`python shadowfax_agent.py check` tests the connection without sending
anything, and `python shadowfax_agent.py flush` sends whatever is waiting. If
something is still waiting afterwards, `flush` says why: Shadowfax couldn't be
reached, the key was refused, or the server answered with an error (its own
log has the details). The same reasons go into `~/.shadowfax/spool/errors.log`.

## Agents that hand work to each other

More and more agent systems are teams: a planner hands a task to a coder, a
researcher passes what it found to a writer, an orchestrator fans work out to
helpers. That's also how an attack moves between them. An injection doesn't
have to be acted on by the agent that read it; it can be passed on, in a
perfectly ordinary-looking hand-off, to another agent that has the tools to
act on it.

When one of your agents hands work to another, report it:

```python
from shadowfax_agent import Reporter

reporter = Reporter("planner-1")
reporter.handoff("coder-2", "Fix the export bug in issue 88: " + issue_text)
```

Anything else that posts events can send the same thing: an event of type
`agent_handoff` whose target is the receiving agent's id, with what was passed
on in `metadata.message`.

Shadowfax writes the other half itself: a `handoff_received` event in the
receiving agent's timeline, saying who it came from. Nobody can post one of
those directly. On the dashboard, each side of a hand-off links to the other
agent.

What it watches for:

- **An injection passed on.** If the sender read injected content in the last
  hour, and its hand-off passes on something planted there (a URL, a host, an
  address or a path it hadn't used before reading it), the received hand-off
  is marked **tainted**, with where the injection came from. If the receiving
  agent then uses that thing, it raises `injection_spread` (critical), naming
  every agent it passed through: `planner-1 → coder-2 → deployer-3`. It
  follows chains of any length.
- **Instructions in the hand-off itself.** The message is read like any other
  content, so instructions aimed at an AI in it raise `prompt_injection`.
- **A confused deputy.** If the receiving agent does something its own profile
  allows but the sender's profile doesn't, within an hour of the hand-off, it
  raises `delegated_escalation`: the sender may be getting round its limits
  through this agent. It's only judged when the sender has a profile.
- **Who may delegate to whom.** A profile can list `allowed_delegates`, the
  agents it may hand work to (patterns allowed). Handing work to anyone else
  is a `permission_violation`. Delegation a profile plans for this way is also
  never reported as escalation: an orchestrator can't do its workers' jobs by
  design.

```json
"planner-*": {
  "description": "Reads the issue tracker and hands tasks to the coding agents.",
  "allowed_tools": ["fetch_issue"],
  "allowed_delegates": ["dev-agent-*"]
}
```

**The agent map** (the **Agent map** button on the dashboard) draws every
hand-off: who handed work to whom and how often, a tainted route in red along
the whole path the injection took, a confused deputy in amber, a credential
handed over marked "key", and each agent's border in the colour of its worst
alert. `GET /agents/map` returns the same as JSON, optionally for the last
`?hours=` only.

An orchestrator handing work to many agents at once isn't counted as lateral
movement. Claude Code's own subagents are reported this way automatically:
see [Claude Code](#claude-code).


## Agent permissions

Most detectors decide something is wrong because it's unusual: more targets than
normal, faster than its baseline, more data than a threshold. None of them know
what the agent was actually meant to do. A permission profile tells Shadowfax
exactly that.

```json
"agent_permissions": {
  "unprofiled_agents": "alert",
  "profiles": {
    "recon-agent-*": {
      "description": "Authorised recon for engagement alpha: scan and fetch, never a shell.",
      "allowed_tools":  ["nmap", "curl", "dig", "nikto"],
      "denied_tools":   ["nc", "ncat", "netcat", "bash", "sh", "powershell"],
      "denied_targets": ["~/.ssh/*", "/etc/*", "*.pem"]
    }
  }
}
```

Anything outside the profile raises `permission_violation`. It's **critical** if
the tool or target was explicitly denied and **high** if it just wasn't granted.
No baseline is needed, so an agent's very first action can trigger it. With
`"unprofiled_agents": "alert"`, an AI agent that nobody wrote a profile for
raises one `undeclared_agent` alert.

I designed the rules so a profile can't quietly fail open:

| Rule | Why |
|---|---|
| Leaving out a list means unrestricted, an empty list means nothing | They're two different statements |
| Deny beats allow | If you wrote it down as forbidden, it stays forbidden |
| A deny matches any spelling of a tool (`/usr/bin/nc`, `NC`, `nc.exe`) | Renaming the binary shouldn't get around it |
| An allow only matches as written, against the resolved path | `/repo/../etc/shadow` isn't inside `/repo/*` |
| A tool call with no tool name, or an event with no target, isn't granted | Missing information isn't permission |
| Broken profiles are rejected by `PUT /policy` with every problem listed | `"allowed_tools": "nmap"` would otherwise grant `n`, `m`, `a` and `p` |
| One alert per distinct breach | Forty retries of the same denied tool is one finding |
| `allowed_delegates` limits which agents it may hand work to | See [Agents that hand work to each other](#agents-that-hand-work-to-each-other) |

Deny lists are a backstop. The allow list is the real control. A relative path
like `../../etc/passwd` can't be resolved without knowing the agent's working
directory, so a deny pattern won't reliably catch it, but an allow list will
because it was never granted.

Profiles are matched by exact actor id first, then by the most specific pattern
(`build-prod-*` beats `build-*`, which beats `*`). Because a profile is part of
the policy, adding one rescans history, so every action an agent already took is
judged against it.

You can also ask in advance. `GET /actors/{id}/permissions?tool=nc&target=...`
(or `cli.py permissions`) tells you whether an action would be reported, using
the same logic the detector uses afterwards. An agent runtime could use that to
refuse a call before making it. Shadowfax itself still only observes, because a
monitor that's also the gate becomes the first thing an attacker wants to take
down.

### Capability manifests

A profile says what an agent is allowed to do. The framework running it knows
what it can do: its tool list and its MCP servers. A manifest is that list,
posted by whatever starts the agent:

```bash
curl -X POST http://localhost:8000/agents/build-agent-2/manifest \
  -H "X-API-Key: $KEY" -H "Content-Type: application/json" \
  -d '{"tools": ["read_file", "run_tests", "bash"],
       "mcp_servers": {"github": {"tools": [{"name": "create_issue"}]}}}'
```

It accepts plain names, Anthropic and MCP tool objects, OpenAI function tools
and MCP `tools/list` results. MCP tools are named like
`mcp__github__create_issue`. Only the names are stored, with each tool's
parameter names, fingerprints of its definition, and the version each MCP
server reports (`"server_info": {"name": ..., "version": ...}` beside a
server's tools). Descriptions and schemas are checked for
[poisoning](detection.md#poisoned-mcp-tools) and dropped, keeping only a short
excerpt of anything that gave a tool away.
If any part of a manifest can't be read, the whole thing is rejected rather than
silently missing a tool.

| Alert | Severity | Meaning |
|---|---|---|
| `excess_capability` | high if denied, otherwise medium | configured with a tool the profile doesn't grant, caught before it's used |
| `capability_drift` | low | a later manifest added tools |
| `unlisted_tool_call` | medium | the agent called a tool its own manifest doesn't list |

The last one is the interesting case. An agent calling a tool that isn't in its
configuration either has a wrong manifest or got the tool from somewhere else,
like an injected MCP server.

### Drafting a profile

Writing a profile by hand means knowing every tool the agent needs. The **Draft
a profile** button in an agent's drawer (also `GET /agents/{id}/profile-draft`
and `cli.py permissions <agent> --draft`) builds a first draft from the agent's
actual tool calls. It deliberately doesn't copy the manifest, because a profile
copied from the configuration would just grant whatever the agent was given,
which is exactly what `excess_capability` is meant to question.

- Tools it called are allowed, except shells and raw sockets (`bash`, `sh`,
  `powershell`, `nc` and so on), which are denied wherever they appear.
- Configured tools it never called aren't granted. Once the profile is saved
  they show up as `excess_capability`, which makes them candidates to remove.
- The usual secret locations (`~/.ssh/*`, `~/.aws/*`, `/etc/*`, `*.pem`) are
  denied. No target allow list is guessed.
- It shows every past event the draft would have flagged.

Nothing is saved automatically. **Open in policy editor** puts the draft into the
policy under the agent's id or its family pattern (like `recon-agent-*`), and it
only takes effect when an analyst saves it.
