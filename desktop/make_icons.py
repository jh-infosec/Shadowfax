"""
Draw Shadowfax Desktop's icons (v0.38; its own mark since v1.62).

    python desktop/make_icons.py

The app icon is Shadowfax's mark cut through a square of steel, with its light
on: two pictures made by scene/icon.py, kept in desktop/art, put together here
with the light the dashboard's bar has. The tray icon is the mark alone, since
steel turns to mud at 16 pixels. The same headless browser the screenshots use
draws them, so the icons are regenerated rather than hand-edited. Writes
desktop/build/icon.png (512 px; electron-builder makes the Windows .ico from
it), tray.png and badge.png.
"""

import base64
from pathlib import Path

OUT = Path(__file__).parent / "build"
ART = Path(__file__).parent / "art"

# scene/mark.py's outline, a little heavier, in a square of 512. The
# dashboard's favicon has the same one.
MARK = (
    "M373.7 340.4L347.9 355.5L329.2 363.6L303.2 371.5L283.1 375.2L262.8 376.8L242.4 376.5L222.1 "
    "374.2L195.7 368.0L176.5 361.1L158.0 352.4L140.5 341.9L119.0 325.4L104.3 311.2L91.1 295.6L79.5 "
    "278.9L67.2 256.0L129.8 256.0L139.5 267.4L150.7 278.3L163.0 288.1L176.2 296.6L190.1 303.7L204.7 "
    "309.5L219.7 313.8L235.2 316.6L261.2 317.9L276.8 316.6L292.3 313.8L317.1 305.8L343.3 291.9ZM309.0 "
    "259.5L307.3 269.7L303.6 279.5L298.1 288.3L291.0 295.9L282.6 302.0L273.1 306.3L262.9 308.6L252.5 "
    "309.0L242.3 307.3L232.5 303.6L223.7 298.1L216.1 291.0L210.0 282.6L205.7 273.1L203.4 262.9L203.0 "
    "252.5L204.7 242.3L208.4 232.5L213.9 223.7L221.0 216.1L229.4 210.0L238.9 205.7L249.1 203.4L259.5 "
    "203.0L269.7 204.7L279.5 208.4L288.3 213.9L295.9 221.0L302.0 229.4L306.3 238.9L308.6 249.1ZM152.1 "
    "162.9L176.5 150.9L195.7 144.0L215.5 139.0L235.6 136.1L256.0 135.1L276.4 136.1L296.5 139.0L316.3 "
    "144.0L335.5 150.9L354.0 159.6L371.5 170.1L393.0 186.6L407.7 200.8L420.9 216.4L432.5 233.1L444.8 "
    "256.0L382.2 256.0L372.5 244.6L361.3 233.7L349.0 223.9L335.8 215.4L321.9 208.3L307.3 202.5L292.3 "
    "198.2L276.8 195.4L261.2 194.1L245.6 194.4L219.7 198.2L194.9 206.2L168.7 220.1L138.3 171.6Z"
)


def picture(name: str) -> str:
    return "data:image/webp;base64," + base64.b64encode((ART / name).read_bytes()).decode()


def app_icon() -> str:
    """The steel, and the light under it: brightest in a band that slants
    across, as when a ripple passes on the dashboard."""
    return f"""
<div id="i" style="position:relative;width:512px;height:512px">
  <img src="{picture("icon-steel.webp")}" style="position:absolute;inset:0;width:512px;height:512px" />
  <div style="position:absolute;inset:0;filter:drop-shadow(0 0 7px rgba(72,240,198,.55)) drop-shadow(0 0 26px rgba(48,220,176,.45))">
    <div style="position:absolute;inset:0;background:linear-gradient(112deg,#1fb488 12%,#4be0b2 34%,#e6fff6 50%,#4be0b2 66%,#1fae84 88%);
      -webkit-mask:url({picture("icon-light.webp")}) 0 0 / 100% 100%"></div>
  </div>
</div>"""


TRAY_SVG = f"""
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="32" height="32">
  <rect width="512" height="512" rx="112" fill="#0b1314"/>
  <path d="{MARK}" fill="#7dffd2" stroke="#7dffd2" stroke-width="10" stroke-linejoin="round"/>
</svg>
"""

BADGE_SVG = """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="16" height="16">
  <circle cx="8" cy="8" r="7" fill="#ef4a52" stroke="#040606" stroke-width="1.5"/>
</svg>
"""


def main() -> None:
    from playwright.sync_api import sync_playwright

    OUT.mkdir(parents=True, exist_ok=True)
    shapes = {"icon.png": (512, app_icon()), "tray.png": (32, TRAY_SVG), "badge.png": (16, BADGE_SVG)}
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        for name, (size, body) in shapes.items():
            page = browser.new_page(viewport={"width": size, "height": size})
            page.set_content(f'<html><body style="margin:0;background:transparent">{body}</body></html>')
            page.wait_for_timeout(300)
            page.locator("body > *").first.screenshot(path=str(OUT / name), omit_background=True)
            page.close()
        browser.close()
    print("wrote " + ", ".join(str(OUT / n) for n in shapes))


if __name__ == "__main__":
    main()
