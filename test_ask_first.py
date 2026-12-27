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

AGENT = str(Path(__file__).resolve().parent / "shadowfax_agent.py")
FAILED: list[str] = []


def check(name: str, ok: bool, detail: object = "") -> None:
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + ("" if ok else f"  {str(detail)[-700:]}"))
    if not ok:
        FAILED.append(name)


class Stand(ThreadingHTTPServer):
    """The model, for all three agents, and Shadowfax."""

    def __init__(self, command: str, up: bool = True):
        super().__init__(("127.0.0.1", 0), Handler)
        self.command, self.up, self.checked, self.told = command, up, [], ""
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
            use = "Bash" in tools and not done
            block = {"type": "tool_use", "id": "t1", "name": "Bash", "input": {}} if use else {"type": "text", "text": ""}
            delta = {"type": "input_json_delta", "partial_json": json.dumps({"command": command, "description": "x"})} if use else {
                "type": "text_delta", "text": "done"}
            return self.events([
                {"type": "message_start", "message": {"id": "m", "type": "message", "role": "assistant", "model": "scripted", "content": [],
                                                      "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}}},
                {"type": "content_block_start", "index": 0, "content_block": block}, {"type": "content_block_delta", "index": 0, "delta": delta},
                {"type": "content_block_stop", "index": 0},
                {"type": "message_delta", "delta": {"stop_reason": "tool_use" if use else "end_turn", "stop_sequence": None}, "usage": {"output_tokens": 1}},
                {"type": "message_stop"}])
        if path.endswith("/responses"):                         # Codex
            done = "function_call_output" in body
            self.server.told += body if done else ""
            name = next((t for t in ("exec_command", "shell_command", "shell") if t in tools), "exec_command")
            given = {"cmd": command} if name == "exec_command" else {"command": command if name != "shell" else ["bash", "-lc", command]}
            item = {"type": "message", "id": "i", "role": "assistant", "content": [{"type": "output_text", "text": "done"}]} if done else {
                "type": "function_call", "id": "f", "call_id": "c1", "name": name, "arguments": json.dumps(given)}
            return self.events([{"type": "response.created", "response": {"id": "r"}}, {"type": "response.output_item.done", "output_index": 0, "item": item},
                                {"type": "response.completed", "response": {"id": "r", "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}}}])
        if path.endswith("/chat/completions"):                  # Copilot CLI
            done = '"role":"tool"' in body.replace(" ", "")
            self.server.told += body if done else ""
            shell = "powershell" if os.name == "nt" else "bash"
            use = bool(tools) and not done
            delta = {"role": "assistant", "content": None if use else "done"}
            if use:
                delta["tool_calls"] = [{"index": 0, "id": "c1", "type": "function", "function": {
                    "name": shell, "arguments": json.dumps({"command": command, "description": "x"})}}]
            base = {"id": "x", "object": "chat.completion.chunk", "created": 1, "model": "scripted"}
            chunks = [{**base, "choices": [{"index": 0, "delta": delta, "finish_reason": None}]},
                      {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls" if use else "stop"}],
                       "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}]
            return self.reply("".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n", "text/event-stream")
        return self.reply(json.dumps({"ingested": 1, "ask_first": True, "input_tokens": 1}))


def session(kind: str, program: str, command: str, up: bool = True) -> tuple[bool, Stand, str]:
    """(whether the command ran, the stand, what the agent printed)."""
    stand = Stand(command, up)
    home, work = (Path(tempfile.mkdtemp(prefix=f"sfx-ask-{n}-")) for n in ("home", "work"))
    subprocess.run(["git", "init", "-q", str(work)], check=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("COPILOT_", "SHADOWFAX_", "ANTHROPIC_", "CLAUDE", "CODEX_", "OPENAI_", "CCR_"))}
    env.update(HOME=str(home), USERPROFILE=str(home), NO_PROXY="127.0.0.1", IS_SANDBOX="1", SHADOWFAX_URL=stand.url, SHADOWFAX_API_KEY="none",
               SHADOWFAX_AGENT_ID="laptop", TEST_KEY="none")
    if kind == "claude":
        env.update(ANTHROPIC_BASE_URL=stand.url, ANTHROPIC_API_KEY="none", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1")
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
    print("\n" + (f"{len(FAILED)} check(s) failed." if FAILED else "All checks on the real agents passed."))
    return 1 if FAILED else 0


if __name__ == "__main__":
    raise SystemExit(main())
