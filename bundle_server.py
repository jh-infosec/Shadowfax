"""
The server bundle attached to each release (v0.49).

    python bundle_server.py --out dist-server

Writes Shadowfax-Server-<version>.zip: the server's code from this checkout
(what git tracks, minus the desktop app and CI), plus the dashboard already
built in frontend/dist. Unzip it on any computer with Python 3.10 or newer and
run start-shadowfax.bat (Windows) or `pip install -r requirements.txt` and
uvicorn (anywhere else): no Node.js, no git, no build step.

The dashboard has to be built first (npm run build in frontend/). The bundle
is refused without it, since the point of it is not having to.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
LEFT_OUT = ("desktop/", ".github/", ".signpath/")


def version() -> str:
    m = re.search(r'^VERSION = "([^"]+)"', (HERE / "app.py").read_text(encoding="utf-8"), re.M)
    if not m:
        raise SystemExit("couldn't find VERSION in app.py")
    return m.group(1)


def tracked() -> list[str]:
    out = subprocess.run(["git", "ls-files", "-z"], cwd=HERE, capture_output=True, check=True).stdout
    return sorted(p for p in out.decode("utf-8").split("\0") if p and not p.startswith(LEFT_OUT))


def build(out_dir: Path, files: list[str] | None = None, dist: Path | None = None) -> Path:
    dist = dist or HERE / "frontend" / "dist"
    if not (dist / "index.html").exists():
        raise SystemExit("frontend/dist isn't built; run `npm ci && npm run build` in frontend/ first")
    v = version()
    root = f"Shadowfax-Server-{v}"
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / f"{root}.zip"
    files = tracked() if files is None else files
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for rel in files:
            path = HERE / rel
            if path.is_file():
                z.write(path, f"{root}/{rel}")
        for path in sorted(dist.rglob("*")):
            if path.is_file():
                z.write(path, f"{root}/frontend/dist/{path.relative_to(dist).as_posix()}")
    return target


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--out", default="dist-server")
    a = p.parse_args()
    target = build(Path(a.out))
    with zipfile.ZipFile(target) as z:
        names = z.namelist()
    print(f"{target} ({target.stat().st_size // 1024:,} KB, {len(names)} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
