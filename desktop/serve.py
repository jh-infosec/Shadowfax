"""The server inside the desktop app (v1.58). local-server.js starts it:

    python serve.py run --port 8000
    python serve.py recover admin [--remove-2fa]

It only ever listens on this computer. `run` stops when its standard input
closes, which is also what happens when the app crashes or is ended from Task
Manager, so no server is ever left running with nobody looking after it.

What the app needs to know comes back as one JSON object on a line that starts
with SFX. A password travels only through that pipe, never into the log.
"""

import argparse
import json
import os
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
# The folders beside this file, and nothing from this computer's own Python.
sys.path[:0] = [os.path.join(HERE, "app"), os.path.join(HERE, "lib")]


def tell(**what):
    print("SFX " + json.dumps(what), flush=True)


def first_account():
    """On a database with no accounts yet, choose the first password here, so
    the app can show it. Never admin/admin."""
    import auth
    import db
    if os.environ.get("SHADOWFAX_ADMIN_PASSWORD"):
        return None
    if db.DATABASE_URL or db.DB_PATH.exists():
        try:
            with db.get_conn() as conn:
                if db.count_users(conn):
                    return None
        except Exception:    # no such table yet: a new, empty database
            pass
    password = auth.generate_password()
    os.environ["SHADOWFAX_ADMIN_PASSWORD"] = password
    return {"username": os.environ.get("SHADOWFAX_ADMIN_USERNAME") or "admin", "password": password}


def run(port):
    first = first_account()
    import uvicorn

    import app
    import bus

    config = uvicorn.Config(app.app, host="127.0.0.1", port=port, timeout_graceful_shutdown=3, access_log=False)
    server = uvicorn.Server(config)

    def until_the_app_goes():
        while sys.stdin.buffer.read(4096):
            pass
        bus.close_all()    # open dashboards would hold the shutdown up
        server.should_exit = True

    ready = server.startup

    async def startup(sockets=None):
        await ready(sockets=sockets)
        if server.started:
            tell(ready=True, version=app.VERSION, first=first)

    server.startup = startup
    threading.Thread(target=until_the_app_goes, daemon=True).start()
    server.run()
    return 0 if server.started else 3


def recover(username, remove_2fa):
    import recover as recovery
    try:
        tell(ok=True, **recovery.recover(username, remove_2fa=remove_2fa))
    except (LookupError, FileNotFoundError) as exc:
        tell(ok=False, error=str(exc.args[0]))
    return 0


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="what", required=True)
    r = sub.add_parser("run")
    r.add_argument("--port", type=int, default=8000)
    c = sub.add_parser("recover")
    c.add_argument("username")
    c.add_argument("--remove-2fa", action="store_true")
    a = p.parse_args()
    return run(a.port) if a.what == "run" else recover(a.username, a.remove_2fa)


if __name__ == "__main__":
    sys.exit(main())
