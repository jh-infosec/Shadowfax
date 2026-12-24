"""
Renders the sign-in's machine and its room (v1.56): the wall, the cables, the
ring, its glass, the terminal, the sign-in panel, the switches, and the name
in light. The dashboard ships the pictures this writes, so it only needs
running when the design changes.

    pip install bpy pillow numpy fonttools brotli     # in a venv of its own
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

# The dashboard's own parts (kit.py): pixels to a unit, samples.
KIT = {
    "frame": (200, 40), "beam": (150, 40), "plate": (110, 48), "strip": (110, 48), "slot": (200, 48), "key": (200, 48),
    "dkey": (200, 48), "dkeyin": (200, 48), "seat": (200, 48), "sign": (200, 64), "lampc": (200, 40), "lamph": (200, 40),
    "lampm": (200, 40), "lampl": (200, 40), "lampi": (200, 40), "drop": (200, 48), "droplit": (200, 32), "room": (100, 40),
}


def run(*args: object) -> None:
    print("  " + " ".join(str(a) for a in args), flush=True)
    subprocess.run([sys.executable, *map(str, args)], cwd=HERE, check=True, stdout=subprocess.DEVNULL)


def main() -> int:
    args = sys.argv[1:]
    quick = "--quick" in args
    known = [*LAYERS, "inside", "dome", "name", "kit"]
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
        elif name == "kit":
            for part, (px, samples) in KIT.items():
                run("kit.py", part, px, 12 if quick else samples, f"out/K_{part}.png")
        else:
            px, samples, window = LAYERS[name]
            run("layer.py", name, px, 16 if quick else samples, f"out/F_{name}.png", window)
    rendered = [n for n in wanted if n != "name"]
    if "kit" in rendered:
        rendered.append("room")
    if "cables" in rendered or "inside" in rendered:
        rendered.append("side")
    if rendered:
        run("pack.py", *rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
