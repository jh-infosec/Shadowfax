"""
Draws backdrop.svg, the faint network behind the dashboard and the desktop
app's connect page (v1.29). It's ShadowSnip's Console skin: a sparse
constellation of points in the accent green (blue until v1.42), joined to their near neighbours.
The scanlines, the glows and the vignette are CSS.

    python make_backdrop.py      # writes frontend/src/backdrop.svg and desktop/backdrop.svg

The same seed draws the same picture, so running it again changes nothing.
"""

from __future__ import annotations

import random
from pathlib import Path

W, H = 1600, 1000
ACCENT = "#2fd18a"


def svg() -> str:
    rnd = random.Random(11)
    count = max(12, int(W * H / 26000))
    pts = [(rnd.random() * W, rnd.random() * H) for _ in range(count)]
    reach = 0.16 * max(W, H)
    lines, dots = [], []
    for i, (ax, ay) in enumerate(pts):
        for bx, by in pts[i + 1:]:
            d = ((ax - bx) ** 2 + (ay - by) ** 2) ** 0.5
            if d < reach:
                lines.append(f'<line x1="{ax:.0f}" y1="{ay:.0f}" x2="{bx:.0f}" y2="{by:.0f}" '
                             f'stroke-opacity="{0.13 * (1 - d / reach):.3f}"/>')
    for x, y in pts:
        dots.append(f'<circle cx="{x:.0f}" cy="{y:.0f}" r="{rnd.choice((1.0, 1.2, 1.6))}" '
                    f'fill-opacity="{rnd.randint(40, 110) / 255:.2f}"/>')
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" preserveAspectRatio="xMidYMid slice">'
            f'<g stroke="{ACCENT}" stroke-width="1">{"".join(lines)}</g>'
            f'<g fill="{ACCENT}">{"".join(dots)}</g></svg>\n')


def main() -> None:
    root = Path(__file__).parent
    text = svg()
    for where in ("frontend/src/backdrop.svg", "desktop/backdrop.svg"):
        (root / where).write_text(text, encoding="utf-8")
        print(f"wrote {where} ({len(text):,} bytes)")


if __name__ == "__main__":
    main()
