"""
Draw Shadowfax Desktop's icons (v0.38; ShadowSnip's frame since v1.31; the
JHinfosec frequency core since v1.42; the rendered steel ring and glass
since v1.58).

    python desktop/make_icons.py

The app icon is the machine from the sign-in: the ring and the glass are the
pictures scene/render.py made, with the core's signal lines between them. The
tray icon stays a simple drawing, since steel turns to mud at 16 pixels. The
same headless browser the screenshots use draws them all, so the icons are
regenerated rather than hand-edited. Writes desktop/build/icon.png (512 px; electron-builder makes the
Windows .ico from it), tray.png and badge.png.
"""

import base64
import math
from pathlib import Path

OUT = Path(__file__).parent / "build"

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

# v1.58: the app icon. The ring's rim is at 45% of its picture's width and the
# glass covers its middle, as on the sign-in (Login.jsx).
SCENE = OUT.parents[1] / "frontend" / "src" / "scene"


def picture(name: str) -> str:
    return "data:image/webp;base64," + base64.b64encode((SCENE / name).read_bytes()).decode()


def machine() -> str:
    r = 219    # the ring's radius in the 512 square
    ring, dome = 2.24 * r, 1.6 * r
    return f"""
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 512 512" width="512" height="512">
  <defs>
    <radialGradient id="well"><stop offset="0" stop-color="#0b3a31"/><stop offset="0.7" stop-color="#04120f"/><stop offset="1" stop-color="#020404"/></radialGradient>
    <filter id="lit" x="-30%" y="-30%" width="160%" height="160%"><feGaussianBlur stdDeviation="7" result="b"/>
      <feMerge><feMergeNode in="b"/><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
  </defs>
  <circle cx="256" cy="256" r="{0.8 * r}" fill="url(#well)"/>
  <image href="{picture("ring.webp")}" x="{256 - ring / 2}" y="{256 - ring / 2}" width="{ring}" height="{ring}"/>
  <g filter="url(#lit)" transform="translate(256 256) scale({0.62 * r / 150}) translate(-256 -256)">{orb(8, 7, 0)}</g>
  <image href="{picture("dome.webp")}" x="{256 - dome / 2}" y="{256 - dome / 2}" width="{dome}" height="{dome}"/>
</svg>"""


BADGE_SVG = """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="16" height="16">
  <circle cx="8" cy="8" r="7" fill="#ef4a52" stroke="#040606" stroke-width="1.5"/>
</svg>
"""


def main() -> None:
    from playwright.sync_api import sync_playwright

    OUT.mkdir(parents=True, exist_ok=True)
    shapes = {
        "icon.png": (512, machine()),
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
            page.wait_for_timeout(300)
            page.locator("svg").first.screenshot(path=str(OUT / name), omit_background=True)
            page.close()
        browser.close()
    print("wrote " + ", ".join(str(OUT / n) for n in shapes))


if __name__ == "__main__":
    main()
