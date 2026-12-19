"""
Draw Shadowfax Desktop's icons (v0.38; ShadowSnip's frame since v1.31; the
JHinfosec frequency core since v1.42).

    python desktop/make_icons.py

The frequency core, as an SVG rendered by the same
headless browser the screenshots use, so the icons are regenerated rather than
hand-edited. Writes desktop/build/icon.png (512 px; electron-builder makes the
Windows .ico from it), tray.png and badge.png.
"""

from pathlib import Path

OUT = Path(__file__).parent / "build"

import math

# v1.42: the frequency core from the JHinfosec profile: a dark ring with green
# ticks round an orb made of signal lines, pale at the top and green below,
# in the profile's corner brackets.
GREEN, MINT, PALE = "#2fd18a", "#7dffc0", "#e6fff3"


def orb(rows: int, width: float, dots: float) -> str:
    """The orb's rows of signal: each a line across the sphere at its
    latitude, jittering more toward the top. A fixed pattern, so drawing the
    icons again changes nothing."""
    out = []
    for j in range(rows):
        f = j / (rows - 1)
        lat = math.radians(70 - f * 140)
        hw, yc = 150 * math.cos(lat), 256 - 150 * math.sin(lat)
        n = max(4, round(hw / 18))
        pts = []
        for i in range(n + 1):
            u = i / n
            amp = (6 + 10 * max(0.0, 1 - f * 2)) * math.sin(math.pi * u)
            y = yc + amp * math.sin(u * 11 + j * 1.9) * (0.6 + 0.4 * math.cos(u * 23 + j))
            pts.append((256 - hw + 2 * hw * u, y))
        colour = PALE if f < 0.34 else MINT if f < 0.67 else GREEN
        alpha = 0.95 - 0.45 * f
        line = " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)
        out.append(f'<polyline points="{line}" fill="none" stroke="{colour}" stroke-opacity="{alpha * 0.7:.2f}" '
                   f'stroke-width="{width}" stroke-linejoin="round"/>')
        if dots:
            out.extend(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{dots}" fill="{colour}" fill-opacity="{alpha:.2f}"/>'
                       for x, y in pts)
    return "".join(out)


def ticks(width: float) -> str:
    """Green ticks round the ring, one in each of its segments."""
    out = []
    for i in range(24):
        a = 2 * math.pi * (i + 0.5) / 24
        x1, y1 = 256 + 196 * math.cos(a), 256 + 196 * math.sin(a)
        x2, y2 = 256 + 214 * math.cos(a), 256 + 214 * math.sin(a)
        out.append(f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" stroke="{GREEN}" '
                   f'stroke-opacity="0.8" stroke-width="{width}"/>')
    return "".join(out)


ICON_SVG = """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="{size}" height="{size}">
  <defs>
    <radialGradient id="bg" cx="50%" cy="40%" r="75%">
      <stop offset="0" stop-color="#0c1714"/><stop offset="1" stop-color="#040606"/>
    </radialGradient>
    <radialGradient id="glow" cx="50%" cy="50%" r="50%">
      <stop offset="0.75" stop-color="#2fd18a" stop-opacity="0.18"/><stop offset="1" stop-color="#2fd18a" stop-opacity="0"/>
    </radialGradient>
  </defs>
  {background}
  {frame}
  <circle cx="256" cy="256" r="246" fill="url(#glow)"/>
  <circle cx="256" cy="256" r="224" fill="#0a0c0d" stroke="#3c4043" stroke-width="{ring}"/>
  <circle cx="256" cy="256" r="186" fill="#050607" stroke="#25292c" stroke-width="{ring}"/>
  {ticks}
  {orb}
</svg>
"""

# v1.31: a viewfinder's corner brackets around the mark, the frame of
# ShadowSnip's, so the two apps read as one family (green since v1.42).
FRAME = "".join(
    f'<path d="M{x} {y + dy} V{y} H{x + dx}" fill="none" stroke="#7dffc0" stroke-width="12" '
    f'stroke-linecap="round" stroke-linejoin="round"/>'
    for x, y, dx, dy in ((40, 40, 64, 64), (472, 40, -64, 64), (40, 472, 64, -64), (472, 472, -64, -64)))

BADGE_SVG = """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="16" height="16">
  <circle cx="8" cy="8" r="7" fill="#ef4a52" stroke="#040606" stroke-width="1.5"/>
</svg>
"""


def main() -> None:
    from playwright.sync_api import sync_playwright

    OUT.mkdir(parents=True, exist_ok=True)
    shapes = {
        "icon.png": (512, ICON_SVG.format(
            size=512, ring=6, frame=FRAME, ticks=ticks(8), orb=orb(9, 4, 5),
            background='<rect x="16" y="16" width="480" height="480" rx="112" fill="url(#bg)"/>')),
        # The tray icon has no tile behind it and thicker lines, so it reads at
        # 16 to 32 pixels on a light or a dark taskbar.
        "tray.png": (32, ICON_SVG.format(
            size=32, ring=22, frame="", ticks="", orb=orb(5, 26, 0),
            background='<circle cx="256" cy="256" r="250" fill="#040606"/>')),
        "badge.png": (16, BADGE_SVG),
    }
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        for name, (size, svg) in shapes.items():
            page = browser.new_page(viewport={"width": size, "height": size})
            page.set_content(f'<html><body style="margin:0;background:transparent">{svg}</body></html>')
            page.locator("svg").screenshot(path=str(OUT / name), omit_background=True)
            page.close()
        browser.close()
    print("wrote " + ", ".join(str(OUT / n) for n in shapes))


if __name__ == "__main__":
    main()
