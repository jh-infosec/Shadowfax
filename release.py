"""
Getting a release ready (v0.51).

    python release.py --check          is everything consistent? (CI runs this)
    python release.py 1.0.0            set the version everywhere, then --check

The version lives in six files: app.py, shadowfax_agent.py, and the
package.json and package-lock.json of the dashboard and the desktop app. They
have to agree: CI's publish job refuses a release whose tag doesn't match
app.py and the dashboard, and the release job refuses one that doesn't match
the desktop app. This sets all six at once.

--check also wants a "## Version X.Y.Z" entry at the top of CHANGELOG.md for
the current version, and no long dashes in the README or the guides. Setting a
new version without a changelog entry is allowed (you write it next) but
--check says what's missing.

Exits 0 when everything is consistent, 1 with a list of what isn't.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PY_FILES = ("app.py", "shadowfax_agent.py")
PACKAGES = ("frontend", "desktop")
SEMVER = re.compile(r"^\d+\.\d+\.\d+$")
_PY_VERSION = re.compile(r'^(VERSION = ")([^"]+)(")', re.M)
LONG_DASHES = ("—", "–", " -- ")


def versions(root: Path = HERE) -> dict[str, str]:
    """Each place the version is written, and what it says."""
    out: dict[str, str] = {}
    for name in PY_FILES:
        m = _PY_VERSION.search((root / name).read_text(encoding="utf-8"))
        out[name] = m.group(2) if m else "(missing)"
    for pkg in PACKAGES:
        out[f"{pkg}/package.json"] = json.loads((root / pkg / "package.json").read_text(encoding="utf-8")).get(
            "version", "(missing)")
        lock = json.loads((root / pkg / "package-lock.json").read_text(encoding="utf-8"))
        out[f"{pkg}/package-lock.json"] = lock.get("version", "(missing)")
        out[f"{pkg}/package-lock.json (root package)"] = (lock.get("packages", {}).get("", {})
                                                          .get("version", "(missing)"))
    return out


def set_version(new: str, root: Path = HERE) -> list[str]:
    """Write `new` into every place; returns the files changed."""
    if not SEMVER.match(new):
        raise SystemExit(f"{new!r} isn't a version like 1.0.0")
    changed = []
    for name in PY_FILES:
        path = root / name
        text = path.read_text(encoding="utf-8")
        updated = _PY_VERSION.sub(lambda m: f"{m.group(1)}{new}{m.group(3)}", text, count=1)
        if updated != text:
            path.write_text(updated, encoding="utf-8")
            changed.append(name)
    for pkg in PACKAGES:
        for name in ("package.json", "package-lock.json"):
            path = root / pkg / name
            text = path.read_text(encoding="utf-8")
            data = json.loads(text)
            old = data.get("version")
            # Only the two version fields that are this project's own: the top
            # one, and the lock's entry for the root package (key ""). Edited
            # as text so the files keep their formatting byte for byte.
            count = 2 if name == "package-lock.json" else 1
            updated = text.replace(f'"version": "{old}"', f'"version": "{new}"', count) if old else text
            if name == "package-lock.json":
                check = json.loads(updated)
                if check.get("version") != new or check.get("packages", {}).get("", {}).get("version") != new:
                    raise SystemExit(f"couldn't set the version in {pkg}/{name} cleanly; nothing else was touched there")
            if updated != text:
                path.write_text(updated, encoding="utf-8")
                changed.append(f"{pkg}/{name}")
    return changed


def problems(root: Path = HERE) -> list[str]:
    found = versions(root)
    out = []
    distinct = sorted(set(found.values()))
    if len(distinct) != 1:
        out.append("the version isn't the same everywhere: "
                   + ", ".join(f"{k} says {v}" for k, v in found.items()))
    current = found["app.py"]
    if not SEMVER.match(current):
        out.append(f"app.py's version {current!r} isn't like 1.0.0")
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    top = re.search(r"^## Version (\S+)", changelog, re.M)
    if not top or top.group(1) != current:
        out.append(f"CHANGELOG.md's newest entry is {top.group(1) if top else 'missing'}, "
                   f"not {current}: add a '## Version {current}' section at the top")
    for path in [root / "README.md", *sorted((root / "docs").glob("*.md"))]:
        text = path.read_text(encoding="utf-8")
        for dash in LONG_DASHES:
            if dash in text:
                out.append(f"{path.relative_to(root)} has a long dash ({dash.strip() or dash!r}); "
                           f"the README and guides don't use them")
                break
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("version", nargs="?", help="the new version, like 1.0.0")
    p.add_argument("--check", action="store_true", help="only check, change nothing")
    a = p.parse_args(argv)
    if a.version and not a.check:
        changed = set_version(a.version)
        print(f"set {a.version} in: {', '.join(changed) or 'nothing (already set)'}")
    elif a.version:
        p.error("give a version or --check, not both")
    found = problems()
    for problem in found:
        print(f"  not ready: {problem}")
    if not found:
        print(f"ready: {versions()['app.py']} everywhere, with a changelog entry")
    return 1 if found else 0


if __name__ == "__main__":
    # Output sent to a pipe on Windows uses the old Windows character set, which
    # has no "━" or "→": show "?" for those instead of stopping (v0.51.3).
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    sys.exit(main())
