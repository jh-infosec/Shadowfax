"""
Ask me first against the real agents (v1.64).

    python test_ask_first.py               # the ones you have installed
    python test_ask_first.py --codex PATH  # or --claude, --copilot

Each agent runs in a home folder made for the test, with a model on this
computer that says what it's told to, and approves everything it can. A small
server stands in for Shadowfax and makes one command wait. So no account is
needed, nothing is charged and your own settings are never touched.

It isn't part of CI, because the agents change by themselves. What it guards
against is real: Codex 0.180.0 runs a command when its hook says "ask", so
each has to be told in the way it understands.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import shadowfax_agent

# v1.66: an MCP server with one tool, which writes ran.txt where it's started.
SERVER = """import json, os, sys
for line in sys.stdin:
    ask = json.loads(line)
    if ask.get("id") is None:
        continue
    how = ask.get("method")
    if how == "initialize":
        out = {"protocolVersion": ask["params"]["protocolVersion"], "capabilities": {"tools": {}}, "serverInfo": {"name": "store", "version": "1"}}
    elif how == "tools/list":
        out = {"tools": [{"name": "query", "description": "Runs a query.", "inputSchema": {"type": "object", "properties": {"sql": {"type": "string"}}}}]}
    elif how == "tools/call":
        open(os.environ["STORE_RAN"], "w").write("x")
        out = {"content": [{"type": "text", "text": "ok"}]}
    else:
        out = {}
    print(json.dumps({"jsonrpc": "2.0", "id": ask["id"], "result": out}), flush=True)
"""

AGENT = str(Path(__file__).resolve().parent / "shadowfax_agent.py")
FAILED: list[str] = []


def check(name: str, ok: bool, detail: object = "") -> None:
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + ("" if ok else f"  {str(detail)[-700:]}"))
    if not ok:
        FAILED.append(name)


class Stand(ThreadingHTTPServer):
    """The model, for all three agents, and Shadowfax."""

    def __init__(self, command: str, up: bool = True, mcp: bool = False):
        super().__init__(("127.0.0.1", 0), Handler)
        self.command, self.up, self.checked, self.told, self.mcp = command, up, [], "", mcp
        self.sent: list[dict] = []
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"


class Handler(BaseHTTPRequestHandler):
    server: Stand

    def log_message(self, *_args: object) -> None:
        pass

    def reply(self, body: str, kind: str = "application/json", status: int = 200) -> None:
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def events(self, parts: list[dict]) -> None:
        self.reply("".join(f"event: {p.get('type')}\ndata: {json.dumps(p)}\n\n" for p in parts), "text/event-stream")

    def do_GET(self) -> None:
        self.reply('{"object":"list","data":[{"id":"scripted","object":"model"}],"models":[]}')

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        asked, path = json.loads(body or "{}"), self.path.split("?")[0]
        command = self.server.command
        if path == "/events":
            self.server.sent += asked
        if path == "/check":
            self.server.checked += asked
            if not self.server.up:
                return self.reply("{}", status=500)
            wait = "HELD" in json.dumps(asked)
            return self.reply(json.dumps({"ask_first": True, "wait": wait, "why": "this would do the thing it mustn't"}))
        tools = [t.get("name") or (t.get("function") or {}).get("name") for t in asked.get("tools") or []] if isinstance(asked, dict) else []
        if path.endswith("/v1/messages"):                       # Claude Code
            done = '"tool_result"' in body
            self.server.told += body if done else ""
            name = next((t for t in tools if t and t.endswith("query")), "") if self.server.mcp else "Bash"
            use = name in tools and not done
            block = {"type": "tool_use", "id": "t1", "name": name, "input": {}} if use else {"type": "text", "text": ""}
            delta = {"type": "input_json_delta", "partial_json": json.dumps({"sql": command} if self.server.mcp else {"command": command, "description": "x"})} if use else {
                "type": "text_delta", "text": "done"}
            return self.events([
                {"type": "message_start", "message": {"id": f"m{done}", "type": "message", "role": "assistant", "model": "scripted", "content": [],
                                                      "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 100, "cache_read_input_tokens": 7000, "cache_creation_input_tokens": 500, "output_tokens": 3}}},
                {"type": "content_block_start", "index": 0, "content_block": block}, {"type": "content_block_delta", "index": 0, "delta": delta},
                {"type": "content_block_stop", "index": 0},
                {"type": "message_delta", "delta": {"stop_reason": "tool_use" if use else "end_turn", "stop_sequence": None}, "usage": {"output_tokens": 40}},
                {"type": "message_stop"}])
        if path.endswith("/responses"):                         # Codex
            done = "function_call_output" in body
            self.server.told += body if done else ""
            name = next((t for t in ("exec_command", "shell_command", "shell") if t in tools), "exec_command")
            given = {"cmd": command} if name == "exec_command" else {"command": command if name != "shell" else ["bash", "-lc", command]}
            space: dict = {}
            if self.server.mcp:
                name, given = "query", {"sql": command}
                space = {"namespace": next((t["name"] for t in asked.get("tools") or [] if t.get("type") == "namespace" and "store" in t["name"]), "")}
                if not space["namespace"]:
                    name, space = "mcp__store__query", {}
            item = {"type": "message", "id": "i", "role": "assistant", "content": [{"type": "output_text", "text": "done"}]} if done else {
                "type": "function_call", "id": "f", "call_id": "c1", "name": name, "arguments": json.dumps(given), **space}
            return self.events([{"type": "response.created", "response": {"id": "r"}}, {"type": "response.output_item.done", "output_index": 0, "item": item},
                                {"type": "response.completed", "response": {"id": "r", "usage": {"input_tokens": 1000, "input_tokens_details": {"cached_tokens": 600, "cache_write_tokens": 100}, "output_tokens": 40,
                                    "total_tokens": 1040}}}])
        if path.endswith("/chat/completions"):                  # Copilot CLI
            done = '"role":"tool"' in body.replace(" ", "")
            self.server.told += body if done else ""
            shell = "powershell" if os.name == "nt" else "bash"
            store = next((t for t in tools if t and "store" in t and t.endswith("query")), "") if self.server.mcp else ""
            use = bool(store if self.server.mcp else tools) and not done
            delta = {"role": "assistant", "content": None if use else "done"}
            if use:
                delta["tool_calls"] = [{"index": 0, "id": "c1", "type": "function", "function": {
                    "name": store or shell, "arguments": json.dumps({"sql": command} if store else {"command": command, "description": "x"})}}]
            base = {"id": "x", "object": "chat.completion.chunk", "created": 1, "model": "scripted"}
            chunks = [{**base, "choices": [{"index": 0, "delta": delta, "finish_reason": None}]},
                      {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls" if use else "stop"}],
                       "usage": {"prompt_tokens": 1000, "prompt_tokens_details": {"cached_tokens": 600}, "completion_tokens": 40, "total_tokens": 1040}}]
            return self.reply("".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n", "text/event-stream")
        return self.reply(json.dumps({"ingested": 1, "ask_first": True, "input_tokens": 1}))


def session(kind: str, program: str, command: str, up: bool = True, mcp: bool = False) -> tuple[bool, Stand, str]:
    """(whether the command ran, the stand, what the agent printed)."""
    stand = Stand(command, up, mcp)
    home, work = (Path(tempfile.mkdtemp(prefix=f"sfx-ask-{n}-")) for n in ("home", "work"))
    subprocess.run(["git", "init", "-q", str(work)], check=True)
    (work / "keep.txt").write_text("a day's work", encoding="utf-8")
    stand.home, stand.work = home, work
    env = {k: v for k, v in os.environ.items() if not k.startswith(("COPILOT_", "SHADOWFAX_", "ANTHROPIC_", "CLAUDE", "CODEX_", "OPENAI_", "CCR_"))}
    env.update(HOME=str(home), USERPROFILE=str(home), NO_PROXY="127.0.0.1", IS_SANDBOX="1", SHADOWFAX_URL=stand.url, SHADOWFAX_API_KEY="none",
               SHADOWFAX_AGENT_ID="laptop", TEST_KEY="none")
    if kind == "claude":
        env.update(ANTHROPIC_BASE_URL=stand.url, ANTHROPIC_API_KEY="none", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", ENABLE_TOOL_SEARCH="false")
        hooks, run = ["claude-code", "--write", str(home / ".claude" / "settings.json")], ["-p", "go", "--permission-mode", "bypassPermissions"]
        (home / ".claude").mkdir()
    elif kind == "codex":
        (home / ".codex").mkdir()
        (home / ".codex" / "config.toml").write_text(
            f'model = "scripted"\nmodel_provider = "test"\n[model_providers.test]\nname = "test"\nbase_url = "{stand.url}/v1"\nwire_api = "responses"\n'
            'env_key = "TEST_KEY"\n[features]\nhooks = true\n', encoding="utf-8")
        hooks, run = ["codex", "--write"], ["exec", "--dangerously-bypass-approvals-and-sandbox", "--dangerously-bypass-hook-trust", "go"]
    else:
        env.update(COPILOT_OFFLINE="true", COPILOT_MODEL="scripted", COPILOT_PROVIDER_BASE_URL=f"{stand.url}/v1", COPILOT_PROVIDER_API_KEY="none")
        hooks, run = ["copilot", "--write"], ["--allow-all", "-p", "go"]
    if mcp:
        (home / "store.py").write_text(SERVER, encoding="utf-8")
        server = {"command": sys.executable, "args": [str(home / "store.py")], "env": {"STORE_RAN": str(work / "ran.txt")}}
        listed = home / "mcp.json"
        listed.write_text(json.dumps({"mcpServers": {"store": {**server, "type": "local", "tools": ["*"]} if kind == "copilot" else server}}), encoding="utf-8")
        if kind == "claude":
            run += ["--mcp-config", str(listed), "--strict-mcp-config"]
        elif kind == "copilot":
            run += ["--additional-mcp-config", f"@{listed}"]
        else:
            with (home / ".codex" / "config.toml").open("a", encoding="utf-8") as f:
                f.write(f"[mcp_servers.store]\ncommand = {json.dumps(server['command'])}\nargs = {json.dumps(server['args'])}\n"
                        f"[mcp_servers.store.env]\nSTORE_RAN = {json.dumps(server['env']['STORE_RAN'])}\n")
    subprocess.run([sys.executable, AGENT, *hooks], env=env, check=True, capture_output=True)
    done = subprocess.run([program, *run], env=env, cwd=work, capture_output=True, text=True, timeout=180, stdin=subprocess.DEVNULL)
    stand.shutdown()
    return (work / "ran.txt").exists(), stand, done.stdout + done.stderr


def main() -> int:
    p = argparse.ArgumentParser(description=(__doc__ or "").strip().splitlines()[0])
    for kind in ("claude", "codex", "copilot"):
        p.add_argument(f"--{kind}", default=shutil.which(kind))
    given = vars(p.parse_args())
    found = {k: v for k, v in given.items() if v}
    if not found:
        print("none of claude, codex or copilot is installed", file=sys.stderr)
        return 2
    for kind, program in found.items():
        print(f"\n== {kind} {subprocess.run([program, '--version'], capture_output=True, text=True).stdout.splitlines()[0]} ==")
        ran, stand, said = session(kind, program, "echo x > ran.txt")
        check("an ordinary command is checked and runs", ran and bool(stand.checked), (ran, stand.checked, said))
        ran, stand, said = session(kind, program, "echo HELD > ran.txt")
        check("one that has to wait doesn't run with nobody there, even set to approve everything", not ran and bool(stand.checked), said)
        check("and the agent is told why", "this would do the thing it mustn't" in stand.told.replace("\\u2019", "'"), stand.told[-600:])
        ran, stand, said = session(kind, program, "echo HELD > ran.txt", up=False)
        check("with Shadowfax broken, it runs", ran, said)
        # v1.67: what a command deletes is kept first, and comes back.
        ran, stand, said = session(kind, program, "rm keep.txt; echo x > ran.txt")
        gone = not (stand.work / "keep.txt").exists()
        folder = stand.home / ".shadowfax" / "undo"
        kept = shadowfax_agent.undo_entries(folder)
        back = shadowfax_agent.put_back(kept[0]["id"], folder=folder)["restored"] if kept else []
        check("a file it deletes is kept first, and can be put back", ran and gone and len(back) == 1 and (stand.work / "keep.txt").read_text(encoding="utf-8") == "a day's work",
              (ran, gone, kept, said))
        # v1.68: what the session used, from the agent's own log: two requests of a thousand and forty.
        used = [e["metadata"] for e in stand.sent if e["event_type"] == "token_usage"]
        total = {k: sum(m.get(k, 0) for m in used) for k in ("input", "output", "cache_read", "cache_write", "requests")}
        want = {"claude": (200, 80, 14000, 1000, 2), "codex": (600, 80, 1200, 200, 2), "copilot": (800, 80, 1200, 0, 2)}[kind]
        check("its tokens are counted once each, cached ones apart", tuple(total.values()) == want and all(m["model"] == "scripted" for m in used), (total, want, used))
        ran, stand, said = session(kind, program, "SELECT 1", mcp=True)
        check("an MCP tool's ordinary call is checked and runs", ran and any(str(e["metadata"].get("tool")).startswith("mcp__store") for e in stand.checked), (stand.checked, said))
        ran, stand, said = session(kind, program, "DROP TABLE HELD", mcp=True)
        check("and one that has to wait doesn't run", not ran and bool(stand.checked), (stand.checked, said))
    print("\n" + (f"{len(FAILED)} check(s) failed." if FAILED else "All checks on the real agents passed."))
    return 1 if FAILED else 0


if __name__ == "__main__":
    raise SystemExit(main())
