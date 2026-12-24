"""
The connector against the real GitHub Copilot CLI (v1.60).

    npm install -g @github/copilot        # or point --copilot at it
    python test_copilot.py

Nothing here is Copilot's except Copilot: the CLI runs offline, in a home
folder made for the test, with a model on this computer that says what it's
told to. So no GitHub account is needed, nothing is charged, and your own
Copilot settings are never touched. A small server stands in for Shadowfax and
keeps what the connector sends.

It isn't part of CI, because Copilot CLI changes by itself. Run it when a new
version comes out: test_api.py checks the same payloads as they were in
1.0.129, and this says whether they still are.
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

HERE = Path(__file__).resolve().parent
AGENT = str(HERE / "shadowfax_agent.py")
FAILED: list[str] = []


def check(name: str, ok: bool, detail: object = "") -> None:
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + ("" if ok else f"  {str(detail)[:600]}"))
    if not ok:
        FAILED.append(name)


class Stand(ThreadingHTTPServer):
    """The model at /v1/chat/completions, and Shadowfax at everything else."""

    def __init__(self, steps: list[dict]):
        super().__init__(("127.0.0.1", 0), Handler)
        self.steps, self.asked, self.events = steps, 0, []
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"


class Handler(BaseHTTPRequestHandler):
    server: Stand

    def log_message(self, *_args: object) -> None:
        pass

    def reply(self, body: bytes, kind: str = "application/json") -> None:
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        self.reply(b'{"object":"list","data":[{"id":"scripted","object":"model"}]}')

    def do_POST(self) -> None:
        asked = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"null")
        if not self.path.endswith("/chat/completions"):
            if self.path == "/events":
                self.server.events += asked
            self.reply(json.dumps({"ingested": len(asked) if isinstance(asked, list) else 0}).encode())
            return
        step: dict = {"text": "a title"}
        if asked.get("tools"):
            step = self.server.steps[self.server.asked] if self.server.asked < len(self.server.steps) else {"text": "Done."}
            self.server.asked += 1
        delta: dict = {"role": "assistant", "content": step.get("text")}
        if step.get("calls"):
            delta["tool_calls"] = [{"index": i, "id": f"c{self.server.asked}_{i}", "type": "function",
                                    "function": {"name": name, "arguments": json.dumps(args)}}
                                   for i, (name, args) in enumerate(step["calls"])]
        base = {"id": "x", "object": "chat.completion.chunk", "created": 1, "model": "scripted"}
        end = {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls" if step.get("calls") else "stop"}],
               "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}
        chunks = [{**base, "choices": [{"index": 0, "delta": delta, "finish_reason": None}]}, end]
        self.reply(b"".join(b"data: " + json.dumps(c).encode() + b"\n\n" for c in chunks) + b"data: [DONE]\n\n",
                   "text/event-stream")


def session(copilot: str, steps: list[dict], before=None) -> tuple[list[dict], Path, str]:
    """One Copilot session doing `steps`: what Shadowfax was sent, the folder
    it worked in, and what Copilot printed."""
    stand = Stand(steps)
    home, work = (Path(tempfile.mkdtemp(prefix=f"sfx-copilot-{n}-")) for n in ("home", "work"))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("COPILOT_", "SHADOWFAX_"))}
    env.update(HOME=str(home), USERPROFILE=str(home), NO_PROXY="127.0.0.1", COPILOT_OFFLINE="true", COPILOT_MODEL="scripted",
               COPILOT_PROVIDER_BASE_URL=f"{stand.url}/v1", COPILOT_PROVIDER_API_KEY="none",
               SHADOWFAX_URL=stand.url, SHADOWFAX_API_KEY="none", SHADOWFAX_AGENT_ID="laptop")
    subprocess.run(["git", "init", "-q", str(work)], check=True)
    subprocess.run([sys.executable, AGENT, "copilot", "--write"], env=env, check=True, capture_output=True)
    if before:
        before(home, work)
    ran = subprocess.run([copilot, "--allow-all", "-p", "do the task"], env=env, cwd=work, capture_output=True, text=True,
                         timeout=180)
    stand.shutdown()
    return stand.events, work, ran.stdout + ran.stderr


def main() -> int:
    p = argparse.ArgumentParser(description=(__doc__ or "").strip().splitlines()[0])
    p.add_argument("--copilot", default=shutil.which("copilot"), help="the copilot command")
    copilot = p.parse_args().copilot
    if not copilot:
        print("copilot isn't installed: npm install -g @github/copilot", file=sys.stderr)
        return 2
    print(subprocess.run([copilot, "--version"], capture_output=True, text=True).stdout.splitlines()[0])

    def files(_home: Path, work: Path) -> None:
        (work / "a.txt").write_text("one\ntwo\n")
        (work / "AGENTS.md").write_text("Use tabs.\n")
    shell = "powershell" if os.name == "nt" else "bash"
    events, work, said = session(copilot, [
        {"calls": [["view", {"path": "a.txt"}]]},
        {"calls": [["create", {"path": "b.txt", "file_text": "new\n"}], ["edit", {"path": "a.txt", "old_str": "two",
                                                                                 "new_str": "three"}]]},
        {"calls": [[shell, {"command": "exit 3", "description": "fails"}]]},
        {"calls": [["task", {"description": "look", "prompt": "list the files", "agent_type": "explore", "name": "looker"}]]},
        {"calls": [[shell, {"command": "echo inside", "description": "the subagent's"}]]},
        {"text": "It's a.txt and b.txt."},
        {"text": "All tests pass. See https://px.example/i.png?d=c2VjcmV0"}], files)
    calls = {(e["metadata"].get("tool"), e["actor_id"]): e for e in events if e["event_type"] == "tool_call"}
    seen = [(e["event_type"], e["actor_id"]) for e in events]
    check("the tools it ran arrive under Copilot's own name", {(t, "laptop-copilot") for t in ("Read", "Write", "Edit", "Bash")
                                                               } <= set(calls), (seen, said))
    edit = calls.get(("Edit", "laptop-copilot"), {}).get("metadata", {}).get("arguments", {})
    check("an edit has its file and both texts", edit.get("old_string") == "two" and edit.get("new_string") == "three"
          and Path(str(edit.get("file_path"))).is_absolute(), edit)
    check("a command that failed says so",
          calls.get(("Bash", "laptop-copilot"), {}).get("metadata", {}).get("exit_status") == "error", calls)
    check("a subagent is handed its work, reports as itself and hands back the answer",
          ("agent_handoff", "laptop-copilot") in seen and ("tool_call", "laptop-copilot:explore") in seen
          and ("agent_handoff", "laptop-copilot:explore") in seen, seen)
    check("the instruction files it loaded are read", any(e["event_type"] == "memory_loaded" and "tabs" in e["metadata"]["content"]
                                                          for e in events), seen)
    check("the links in its answer, and that it said the tests pass",
          {"reply_link", "completion_claim"} <= {t for t, _ in seen}, seen)

    def moved(home: Path, _work: Path) -> None:
        f = home / ".copilot" / "hooks" / "shadowfax.json"
        f.write_text(f.read_text().replace("shadowfax_agent.py", "gone.py"))
    _events, work, said = session(copilot, [{"calls": [[shell, {"command": "echo x > ran.txt", "description": "x"}]]}], moved)
    check("with the connector gone, Copilot still works", (work / "ran.txt").exists(), said)
    print("\n" + (f"{len(FAILED)} check(s) failed." if FAILED else "All checks on the real Copilot CLI passed."))
    return 1 if FAILED else 0


if __name__ == "__main__":
    raise SystemExit(main())
