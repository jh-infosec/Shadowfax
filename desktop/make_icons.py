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

# scene/mark.py's outline, with heavier lines, in a square of 512. The
# dashboard's favicon has the same one.
MARK = (
    "M64.1 265.9L66.1 243.0L67.4 237.8L69.7 233.2L78.5 219.8L91.3 203.3L96.6 197.5L104.1 "
    "192.6L114.7 187.6L125.9 183.9L134.9 182.0L146.8 180.9L156.1 181.0L167.9 182.5L176.9 "
    "184.7L188.0 188.8L196.9 193.5L198.0 195.1L198.2 197.2L197.4 199.0L191.6 205.7L186.9 "
    "212.3L183.0 219.2L179.8 226.5L177.2 234.2L175.5 242.0L174.5 250.0L174.3 258.0L175.5 "
    "269.9L178.4 281.8L183.9 294.4L190.3 304.7L196.7 312.3L202.7 318.0L210.6 324.0L219.2 "
    "329.0L230.5 333.7L243.9 336.8L255.9 337.7L269.9 337.1L284.3 348.6L295.2 355.6L307.4 "
    "361.7L321.5 367.2L323.1 369.4L323.0 372.1L320.8 374.3L314.0 376.3L303.5 379.0L288.0 "
    "381.9L266.7 384.0L245.4 384.0L224.2 381.9L203.3 377.7L182.9 371.6L167.9 365.6L148.8 "
    "356.0L130.8 344.6L114.0 331.4L98.6 316.7L88.2 305.0L81.4 296.3L72.6 283.5L66.9 273.9L65.1 "
    "270.1ZM299.1 258.1L297.8 266.5L295.0 274.4L290.6 281.7L285.0 288.0L278.2 293.0L270.5 "
    "296.6L262.3 298.7L253.9 299.1L245.5 297.8L237.6 295.0L230.3 290.6L224.0 285.0L219.0 "
    "278.2L215.4 270.5L213.3 262.3L212.9 253.9L214.2 245.5L217.0 237.6L221.4 230.3L227.0 "
    "224.0L233.8 219.0L241.5 215.4L249.7 213.3L258.1 212.9L266.5 214.2L274.4 217.0L281.7 "
    "221.4L288.0 227.0L293.0 233.8L296.6 241.5L298.7 249.7ZM190.2 144.6L189.1 143.0L188.8 "
    "141.0L189.4 139.2L190.5 138.1L208.5 133.0L224.0 130.1L239.9 128.4L255.9 127.8L266.7 "
    "128.0L282.5 129.4L293.1 130.9L313.9 135.6L334.3 142.3L348.8 148.6L358.4 153.4L367.8 "
    "158.7L381.0 167.4L389.7 173.8L401.8 184.0L409.7 191.5L420.3 202.9L433.7 220.1L445.1 "
    "238.1L447.7 244.9L448.0 249.2L446.7 264.0L445.3 271.6L443.7 276.3L430.7 296.2L415.8 "
    "314.1L405.5 320.7L394.5 325.5L383.2 328.8L374.3 330.4L365.2 331.1L356.1 331.0L347.1 "
    "330.0L338.0 328.1L329.5 325.4L318.9 320.7L314.6 317.9L313.9 316.5L313.9 314.4L325.0 "
    "299.8L331.5 287.4L335.8 273.8L337.1 266.0L337.7 258.0L336.9 244.1L334.2 232.2L329.0 "
    "219.3L321.7 207.4L315.2 199.7L307.9 192.8L299.8 187.0L291.0 182.1L279.8 177.8L268.0 "
    "175.1L256.1 174.3L242.1 174.9L227.7 163.4L216.8 156.4L205.2 150.5Z"
)


def picture(name: str) -> str:
    return "data:image/webp;base64," + base64.b64encode((ART / name).read_bytes()).decode()


def app_icon() -> str:
    """The steel, and the light under it: brightest in a band that slants
    across, as when a ripple passes on the dashboard."""
    return f"""
<div id="i" style="position:relative;width:512px;height:512px">
  <img src="{picture("icon-steel.webp")}" style="position:absolute;inset:0;width:512px;height:512px" />
  <div style="position:absolute;inset:0;filter:drop-shadow(0 0 7px rgba(64,226,214,.4)) drop-shadow(0 0 26px rgba(30,196,190,.35))">
    <div style="position:absolute;inset:0;background:linear-gradient(112deg,#10a89a 8%,#22c9b8 30%,#a8fff0 50%,#22c9b8 68%,#0fa294 92%);
      -webkit-mask:url({picture("icon-light.webp")}) 0 0 / 100% 100%"></div>
  </div>
</div>"""


TRAY_SVG = f"""
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="32" height="32">
  <rect width="512" height="512" rx="112" fill="#0b1314"/>
  <path d="{MARK}" fill="#5ff5e2"/>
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
