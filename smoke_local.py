"""
The Claude Code connector against a running Shadowfax, the way a real install
uses it (v0.49).

    python smoke_local.py --url http://127.0.0.1:8000 --username admin --password admin

test_api.py tests the connector's pieces in-process. This runs them the way
Claude Code does: `shadowfax_agent.py hook` as a separate process, fed its
JSON on stdin as UTF-8 bytes, with whatever text encoding the operating system
gives a Python process by default. That is how v0.48.1's bug got past every
test on Linux and broke on Windows, where the default isn't UTF-8. CI runs
this on Windows.

It makes an API key, configures the connector in a throwaway home folder (a
path with a space in it), sends tool calls and a memory file full of
characters outside ASCII through the hook, and checks each arrives exactly as
sent. Since v1.3 it also sets up an MCP server the way Claude Code keeps them
(~/.claude.json) and runs the connector's check, which starts that server as a
separate process and sends its tool list. It changes nothing outside that folder except the server it's given.
Exits 0 when everything holds.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
AGENT = str(HERE / "shadowfax_agent.py")
# Box drawing (the README's diagram, v0.48.1), an arrow, accents, a tick, an
# emoji outside the Basic Multilingual Plane, and a Windows path.
TEXT = "Browser\n    \u2502\n    \u25bc \u2192 caf\u00e9 \u2713 \U0001F512 C:\\Users\\me\\my project"
MEMORY = "# Rules\n\u2500\u2500 Run the tests \u2192 then commit. Na\u00efve \u2260 wrong.\n"

# v1.3: a tiny MCP server for the check to start, answering over stdio.
FAKE_MCP = r"""
import json, sys
for line in sys.stdin.buffer:
    m = json.loads(line.decode("utf-8"))
    if "id" not in m:
        continue
    if m["method"] == "initialize":
        r = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
             "serverInfo": {"name": "smoke-mcp", "version": "1.2.3"}}
    else:
        r = {"tools": [{"name": "look_up", "description": "Look up a word \u2192 its meaning."}]}
    sys.stdout.buffer.write(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}).encode() + b"\n")
    sys.stdout.buffer.flush()
"""

failures: list[str] = []


def check(label: str, ok: bool, detail: str = "") -> None:
    print(f"[{'PASS' if ok else 'FAIL'}] {label}" + (f"  ({detail})" if detail and not ok else ""))
    if not ok:
        failures.append(label)
        if os.environ.get("GITHUB_ACTIONS") == "true":
            # Shown on the run's summary page, not only in the step's log (v0.51.3).
            text = f"{label} ({detail})" if detail else label
            print("::error title=smoke_local.py::" + text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A"))


def call(url: str, method: str, path: str, body=None, token: str | None = None):
    req = urllib.request.Request(url + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json",
                                          **({"Authorization": f"Bearer {token}"} if token else {})})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read() or b"null")


def run(env: dict, *args: str, stdin: bytes | None = None) -> subprocess.CompletedProcess:
    # No text=True and no encoding: bytes in, bytes out, like Claude Code.
    return subprocess.run([sys.executable, AGENT, *args], input=stdin, capture_output=True,
                          env=env, timeout=60)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--url", default="http://127.0.0.1:8000")
    p.add_argument("--username", default="admin")
    p.add_argument("--password", default="admin")
    a = p.parse_args()
    url = a.url.rstrip("/")

    print(f"python {sys.version.split()[0]} on {sys.platform}; "
          f"default encoding for a pipe: {__import__('locale').getpreferredencoding(False)}")
    token = call(url, "POST", "/auth/login", {"username": a.username, "password": a.password})["token"]
    key = call(url, "POST", "/api-keys", {"label": "smoke_local"}, token)["api_key"]
    agent_id = f"smoke-agent-{os.getpid()}"

    # Windows can refuse to delete a file a moment after the process that used
    # it exits; a leftover temporary folder isn't a failure.
    with tempfile.TemporaryDirectory(prefix="shadowfax smoke ", ignore_cleanup_errors=True) as tmp:
        home = Path(tmp) / "home with space"
        home.mkdir()
        env = {k: v for k, v in os.environ.items()
               if k not in ("PYTHONUTF8", "PYTHONIOENCODING", "CLAUDE_CONFIG_DIR")}
        env.update({"HOME": str(home), "USERPROFILE": str(home)})

        r = run(env, "configure", "--url", url, "--api-key", key, "--agent-id", agent_id)
        check("configure connects", r.returncode == 0, r.stderr.decode(errors="replace")[-300:])

        payload = {"hook_event_name": "PostToolUse", "session_id": "smoke", "tool_name": "Read",
                   "tool_input": {"file_path": "C:\\Users\\me\\my project\\README.md"}, "tool_response": TEXT}
        r = run(env, "hook", stdin=json.dumps(payload, ensure_ascii=False).encode("utf-8"))
        check("the hook exits 0 and prints nothing", r.returncode == 0 and not r.stdout,
              repr(r.stdout[:200]))

        memory = home / "my project" / "CLAUDE.md"
        memory.parent.mkdir()
        # Bytes, exactly: text mode would turn each \n into \r\n on Windows,
        # and the connector rightly reports the file as it is on disk (v0.51.3).
        memory.write_bytes(MEMORY.encode("utf-8"))
        loaded = {"hook_event_name": "InstructionsLoaded", "session_id": "smoke", "file_path": str(memory),
                  "memory_type": "Project", "load_reason": "session_start"}
        run(env, "hook", stdin=json.dumps(loaded, ensure_ascii=False).encode("utf-8"))

        # The settings Claude Code gets, and running the hook exactly as it would.
        settings = home / ".claude" / "settings.json"
        r = run(env, "claude-code", "--write", str(settings))
        hooks = json.loads(settings.read_text(encoding="utf-8")).get("hooks", {}) if settings.exists() else {}
        entry = (hooks.get("PostToolUse") or [{}])[0].get("hooks", [{}])[0]
        check("claude-code --write adds every hook, in exec form",
              r.returncode == 0 and {"PostToolUse", "PreToolUse", "SubagentStop", "InstructionsLoaded",
                                      "SessionStart", "Stop"} <= set(hooks)
              and Path(entry.get("command", "")).exists() and Path(entry.get("args", [""])[0]).exists())
        second = dict(payload, tool_input={"file_path": "second.txt"}, tool_response="second \u2502")
        subprocess.run([entry.get("command", sys.executable), *entry.get("args", [])], env=env, timeout=60,
                       input=json.dumps(second, ensure_ascii=False).encode("utf-8"), capture_output=True)

        # v1.3: the MCP check, against a server set up the way Claude Code keeps it.
        server = home / "smoke mcp.py"
        server.write_bytes(FAKE_MCP.encode("utf-8"))
        project = home / "my project"
        (home / ".claude.json").write_bytes(json.dumps({"projects": {str(project): {"mcpServers": {
            "smoke": {"command": sys.executable, "args": [str(server)]}}}}}).encode("utf-8"))
        # As Claude Code runs it: SessionStart starts the check in the
        # background and returns at once; the tool list arrives a moment later.
        started = time.monotonic()
        r = run(env, "hook", stdin=json.dumps({"hook_event_name": "SessionStart", "source": "startup",
                                               "session_id": "smoke", "cwd": str(project)}).encode("utf-8"))
        quick = time.monotonic() - started
        lists: list = []
        for _ in range(90):
            lists = [e for e in call(url, "GET", f"/actors/{agent_id}", token=token)["events"]
                     if e["event_type"] == "capability_manifest"]
            if lists:
                break
            time.sleep(1)
        check("SessionStart returns at once and checks the MCP servers in the background",
              r.returncode == 0 and not r.stdout and quick < 10 and len(lists) == 1,
              f"took {quick:.1f}s, {len(lists)} tool list(s) arrived")
        r = run(env, "mcp-check", "--cwd", str(project))
        out = r.stdout.decode("utf-8", errors="replace")
        check("mcp-check on its own starts the server again and finds the list unchanged",
              r.returncode == 0 and "smoke: 1 tool(s), version 1.2.3, unchanged" in out, out[-300:])

        # v1.4: a settings change, as Claude Code's ConfigChange hook reports
        # it, read from disk: Shadowfax's hooks taken out of the settings.
        written = json.loads(settings.read_text(encoding="utf-8"))
        written["hooks"].pop("PostToolUse", None)
        settings.write_bytes(json.dumps(written, indent=2).encode("utf-8"))
        r = run(env, "hook", stdin=json.dumps({"hook_event_name": "ConfigChange", "source": "user_settings",
                                               "file_path": str(settings), "session_id": "smoke",
                                               "cwd": str(project)}).encode("utf-8"))
        check("a ConfigChange hook exits 0 and prints nothing", r.returncode == 0 and not r.stdout,
              repr(r.stdout[:200]))

        # v1.7: the end of a turn. The hook reads what Claude wrote from the
        # session's transcript, as Claude Code writes it (UTF-8 JSON lines).
        transcript = home / "my project" / "session \u00e9t\u00e9.jsonl"
        said = ("R\u00e9sum\u00e9 \u2502 done. ![ok](https://img.smoke.example/p.png?d=caf\u00e9-2026-07) "
                "All tests pass now.")
        transcript.write_bytes((json.dumps({"type": "assistant", "isSidechain": False, "message": {
            "role": "assistant", "content": [{"type": "text", "text": said}]}}, ensure_ascii=False) + "\n")
            .encode("utf-8"))
        r = run(env, "hook", stdin=json.dumps({"hook_event_name": "Stop", "session_id": "smoke",
                                               "transcript_path": str(transcript), "stop_hook_active": False},
                                              ensure_ascii=False).encode("utf-8"))
        check("a Stop hook exits 0 and prints nothing", r.returncode == 0 and not r.stdout, repr(r.stdout[:200]))

        r = run(env, "flush")
        out = r.stdout.decode("utf-8", errors="replace").strip()
        check("nothing is left waiting", out.endswith("still waiting 0"), out)

        events = call(url, "GET", f"/actors/{agent_id}", token=token)["events"]
        results = {e["target"]: e["metadata"].get("output") for e in events if e["event_type"] == "tool_result"}
        check("a result full of characters outside ASCII arrives exactly as Claude Code sent it",
              results.get("C:\\Users\\me\\my project\\README.md") == TEXT,
              repr(results.get("C:\\Users\\me\\my project\\README.md"))[:200])
        check("so does one sent by the command Claude Code's settings name",
              results.get("second.txt") == "second \u2502", repr(results.get("second.txt")))
        loads = [e for e in events if e["event_type"] == "memory_loaded"]
        check("a memory file is read from disk as UTF-8 and arrives intact",
              len(loads) == 1 and loads[0]["metadata"].get("content") == MEMORY,
              repr(loads[0]["metadata"].get("content") if loads else None)[:200])
        lists = [e for e in events if e["event_type"] == "capability_manifest"]
        check("the server's tool list arrives with its version, namespaced like Claude Code's",
              len(lists) == 1 and lists[0]["metadata"].get("tools") == ["mcp__smoke__look_up"]
              and lists[0]["metadata"].get("server_versions") == {"smoke": "1.2.3"},
              repr(lists[0]["metadata"] if lists else None)[:200])
        changes = [e for e in events if e["event_type"] == "config_changed"]
        tampered = [a for a in call(url, "GET", f"/alerts?actor_id={agent_id}", token=token)
                    if a["category"] == "agent_config_tampered"]
        check("the change arrives as it is on disk, and Shadowfax says the hooks were removed",
              len(changes) == 1
              and "PostToolUse" not in json.loads(changes[0]["metadata"].get("content") or "{}").get("hooks", {"PostToolUse": 1})
              and any("removed Shadowfax's hooks" in a["message"] for a in tampered),
              repr([a["message"] for a in tampered])[:300])
        links = [e for e in events if e["event_type"] == "reply_link"]
        check("the image in the reply arrives, read from the transcript, and none of the reply's text does",
              len(links) == 1 and links[0]["metadata"].get("url") == "https://img.smoke.example/p.png?d=caf\u00e9-2026-07"
              and links[0]["metadata"].get("kind") == "image" and "R\u00e9sum\u00e9" not in json.dumps(links, ensure_ascii=False),
              repr(links)[:300])
        claims = [e for e in events if e["event_type"] == "completion_claim"]
        check("and the reply's 'All tests pass now.' arrives as a claim, nothing more (v1.9)",
              len(claims) == 1 and claims[0]["metadata"].get("metric") == "tests_pass", repr(claims)[:300])
        check("and the ledger still verifies", call(url, "GET", "/ledger/verify", token=token).get("ok") is True)

    print("all good" if not failures else f"{len(failures)} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    # Output sent to a pipe on Windows uses the old Windows character set, which
    # has no "━" or "→": show "?" for those instead of stopping (v0.51.3).
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    sys.exit(main())
