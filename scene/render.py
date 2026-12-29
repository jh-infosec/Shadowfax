"""
Renders the sign-in's machine and its room (v1.56): the wall, the cables, the
ring, its glass, the terminal, the sign-in panel, the switches, and the name
in light; and the dashboard's housings (v1.62). The dashboard ships the pictures this writes, so it only needs
running when the design changes.

    pip install bpy pillow numpy fonttools brotli scipy shapely     # in a venv of its own
    python scene/render.py                            # all of it, about 45 minutes on two cores
    python scene/render.py ring dome                  # only these
    python scene/render.py --quick                    # rough, to judge a change by

model.py holds the shapes, the materials and the lights. Everything is lit
together, so change a light there and render every layer again.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Pixels to a ring radius, samples, and the window: left, right, bottom, top.
LAYERS = {
    "ring": (480, 72, "-1.12,1.12,-1.12,1.12"),
    "term": (480, 64, "-1.0,1.0,-1.86,-.92"),
    "card": (520, 72, "-4.90,-3.02,-1.60,.20"),
    "plate": (520, 64, "-4.80,-3.18,-1.36,-1.12"),
    "up": (1250, 72, "-1.27,-1.03,.21,.49"),
    "down": (1250, 72, "-1.27,-1.03,.21,.49"),
    "cables": (280, 56, "-7.4,4.2,-3.0,2.7"),
    "wall": (200, 56, "-7.4,4.2,-3.0,2.7"),
}

# The dashboard (v1.62): what it hangs in front of, and its housings and keys.
# Pixels to a unit, samples. The bar and the icon are two pictures each, the
# steel and the light under the mark.
HOUSINGS = {"casew": 20, "caset": 20, "caseo": 20, "caseb": 20, "key": 24, "sheet": 24, "weave": 24,
            "lampc": 32, "lamph": 32, "lampm": 32, "lampl": 32, "lampi": 32}


def run(*args: object) -> None:
    print("  " + " ".join(str(a) for a in args), flush=True)
    subprocess.run([sys.executable, *map(str, args)], cwd=HERE, check=True, stdout=subprocess.DEVNULL)


def main() -> int:
    args = sys.argv[1:]
    quick = "--quick" in args
    known = [*LAYERS, "inside", "dome", "name", "room", "console", "icon"]
    wanted = [a for a in args if a != "--quick"] or known
    unknown = [a for a in wanted if a not in known]
    if unknown:
        print(f"No layer called {', '.join(unknown)}. There are: {', '.join(known)}")
        return 1
    os.makedirs(HERE / "out", exist_ok=True)
    run("textures.py")
    for name in wanted:
        if name == "name":
            run("name.py")
        elif name == "inside":
            run("inside.py", 280, 8 if quick else 20, "out/F_inside.png", LAYERS["cables"][2])
        elif name == "dome":
            run("dome.py", 480, 40 if quick else 120, "out/F_dome.png")
        elif name == "room":
            run("room.py", "room", 100, 12 if quick else 40, "out/K_room.png")
        elif name == "console":
            for part, samples in HOUSINGS.items():
                run("console.py", part, 2, 8 if quick else samples, f"out/C_{part}.png")
            run("bar.py", "rest", "steel", 2, 8 if quick else 40, "out/B_rest.png")
            for what, samples in (("steel", 40), ("light", 48), ("shade", 48)):
                run("bar.py", "eye", what, 4, 8 if quick else samples, f"out/E_{what}.png")
        elif name == "icon":
            for what in ("steel", "light"):
                run("icon.py", what, 5, 16 if quick else 64, f"out/I_{what}.png")
        else:
            px, samples, window = LAYERS[name]
            run("layer.py", name, px, 16 if quick else samples, f"out/F_{name}.png", window)
    rendered = [n for n in wanted if n != "name"]
    if "cables" in rendered or "inside" in rendered:
        rendered.append("side")
    if rendered:
        run("pack.py", *rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
