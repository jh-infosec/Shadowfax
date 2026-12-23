"""
Draws the README's banner and buttons (v1.46), in the JHinfosec profile's
style: the frequency core the dashboard draws (frontend/src/core.js), the name
in Chakra Petch, and the profile's filled blue and outlined buttons.

    python make_banner.py      # writes docs/banner.png and docs/btn-*.svg

The banner is a picture of a page rendered by the same headless browser the
screenshots use, reduced to 256 colours so it loads quickly on GitHub. The
buttons are SVG files with the font inside them (GitHub shows a README's
images with no access to anything else), and a slow shine across the filled
one, as the profile's has.
"""

from __future__ import annotations

import base64
from pathlib import Path

ROOT = Path(__file__).parent
# The GitHub profile's fonts, kept for the README (the dashboard uses Sora since v1.51).
FONTS = Path(__file__).parent / "docs" / "fonts"
DOCS = ROOT / "docs"

BANNER = """<!doctype html><html><head><meta charset="utf-8"><style>
@font-face{font-family:CP;font-weight:700;src:url(data:font/woff2;base64,__CP__)}
@font-face{font-family:PX;font-weight:400;src:url(data:font/woff2;base64,__PX__)}
@font-face{font-family:JBM;font-weight:500;src:url(data:font/woff2;base64,__JBM__)}
html,body{margin:0;background:transparent}
.card{position:relative;width:1280px;height:400px;overflow:hidden;border-radius:12px;border:1px solid #1d3a30;
 background:radial-gradient(circle at 12% -10%,rgba(47,209,138,.13),transparent 55%),linear-gradient(180deg,#0a1012,#040606)}
canvas{position:absolute;inset:0;width:100%;height:100%}
#spot{position:absolute;right:70px;top:-40px;width:480px;height:480px}
.shade{position:absolute;inset:0;background:linear-gradient(90deg,rgba(4,6,6,.92) 0%,rgba(4,6,6,.75) 38%,rgba(4,6,6,0) 62%)}
.frame{position:absolute;inset:14px;--b:rgba(125,255,192,.55);--l:22px;--w:1.5px;background:
linear-gradient(var(--b),var(--b)) top left/var(--l) var(--w) no-repeat,linear-gradient(var(--b),var(--b)) top left/var(--w) var(--l) no-repeat,
linear-gradient(var(--b),var(--b)) top right/var(--l) var(--w) no-repeat,linear-gradient(var(--b),var(--b)) top right/var(--w) var(--l) no-repeat,
linear-gradient(var(--b),var(--b)) bottom left/var(--l) var(--w) no-repeat,linear-gradient(var(--b),var(--b)) bottom left/var(--w) var(--l) no-repeat,
linear-gradient(var(--b),var(--b)) bottom right/var(--l) var(--w) no-repeat,linear-gradient(var(--b),var(--b)) bottom right/var(--w) var(--l) no-repeat}
.text{position:absolute;left:64px;top:62px;width:640px}
.eyebrow{display:flex;align-items:center;gap:14px;font:500 13px JBM;letter-spacing:.34em;color:#90969d}
.eyebrow:before{content:"";width:30px;height:1.5px;background:#2fd18a}
h1{margin:14px 0 0;font:700 96px/0.95 CP;color:#f2fff8;letter-spacing:-.01em}
h1 span{background:linear-gradient(180deg,#7dffc0,#2fd18a);-webkit-background-clip:text;color:transparent}
p{margin:18px 0 0;font:400 19px/1.55 PX;color:#c3ccc8;max-width:560px}
.chips{margin-top:22px;display:flex;gap:8px}
.chip{font:500 12.5px JBM;color:#9fffd0;border:1px solid #1f5c43;background:rgba(14,42,31,.6);border-radius:3px;padding:4px 9px}
</style></head><body><div class="card" id="card">
<canvas id="c"></canvas><div id="spot"></div><div class="shade"></div><div class="frame"></div>
<div class="text"><div class="eyebrow">AI AGENT SECURITY OPERATIONS</div>
<h1>Shadow<span>fax</span></h1>
<p>Watches what your AI agents actually do, raises what goes wrong, and explains every alert. Detection stays
deterministic; language models only explain.</p>
<div class="chips"><span class="chip">__DETECTORS__ detectors</span><span class="chip">MITRE ATT&amp;CK + ATLAS</span>
<span class="chip">hash-chained evidence</span><span class="chip">MIT</span></div></div>
</div>
<script>__CORE__</script>
<script>ShadowfaxCore.start(document.getElementById('c'),{anchor:document.getElementById('spot'),stars:30,cables:24});</script>
</body></html>"""

# (file, label, link it's for, filled or outlined, colour)
BUTTONS = [
    ("btn-start.svg", "GET STARTED", "Getting started", True, "#3fa9ff"),
    ("btn-tour.svg", "TAKE THE TOUR", "The tour", False, "#3fa9ff"),
    ("btn-detection.svg", "WHAT IT CATCHES", "Detection", False, "#2fd18a"),
]


def _font(name: str) -> str:
    # JetBrains Mono is still the dashboard's own, so it lives with it.
    found = next(p for p in (FONTS / name, ROOT / "frontend" / "src" / "fonts" / name) if p.exists())
    return base64.b64encode(found.read_bytes()).decode()


def button(label: str, title: str, filled: bool, colour: str) -> str:
    """One button as an SVG: the label in Chakra Petch, an arrow drawn as a
    line (the font's Latin set has no arrow), the profile's glow and shine."""
    width = 64 + len(label) * 12 + 30
    text_x = 32 + len(label) * 6
    ax = text_x + len(label) * 6 + 10
    fill = colour if filled else "#04080f"
    ink = "#020605" if filled else colour
    shine = ('<g clip-path="url(#bc)"><rect class="bsh" x="0" y="0" width="70" height="64" fill="url(#bs)"/></g>'
             if filled else "")
    glow = (f'<g class="bglow"><rect x="2" y="2" width="{width - 4}" height="60" rx="9" fill="{colour}" '
            f'fill-opacity=".12"/><rect x="5" y="5" width="{width - 10}" height="54" rx="6" fill="{colour}" '
            f'fill-opacity=".2"/></g>' if filled else "")
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="64" viewBox="0 0 {width} 64" role="img" '
        f'aria-label="{title}"><title>{title}</title><style>'
        f"@font-face{{font-family:'CP';font-weight:700;src:url(data:font/woff2;base64,{_font('chakra-petch-latin-700-normal.woff2')}) "
        "format('woff2')}"
        ".d{font-family:'CP','Segoe UI',system-ui,sans-serif}"
        ".bglow{opacity:.55;animation:bp 2.8s ease-in-out infinite}@keyframes bp{50%{opacity:.95}}"
        f".bsh{{transform:translateX(-90px);animation:bsh 3.6s ease-in-out 1s infinite}}@keyframes bsh{{0%{{transform:"
        f"translateX(-90px)}}35%,100%{{transform:translateX({width + 20}px)}}}}"
        "</style><defs><linearGradient id=\"bs\" x1=\"0\" x2=\"1\"><stop offset=\"0\" stop-color=\"#ffffff\" "
        "stop-opacity=\"0\"/><stop offset=\".5\" stop-color=\"#ffffff\" stop-opacity=\".45\"/><stop offset=\"1\" "
        "stop-color=\"#ffffff\" stop-opacity=\"0\"/></linearGradient>"
        f'<clipPath id="bc"><rect x="8" y="8" width="{width - 16}" height="48" rx="4"/></clipPath></defs>'
        f'{glow}<rect x="8.75" y="8.75" width="{width - 17.5}" height="46.5" rx="4" fill="{fill}" stroke="{colour}" '
        f'stroke-width="1.5"/>{shine}'
        f'<text x="{text_x}" y="38" text-anchor="middle" class="d" font-size="17" font-weight="700" letter-spacing="1" '
        f'fill="{ink}">{label}</text>'
        f'<path d="M{ax} 32h13M{ax + 8} 27l5 5-5 5" fill="none" stroke="{ink}" stroke-width="2.2" '
        'stroke-linecap="square"/></svg>\n')


def main() -> None:
    import detectors
    from playwright.sync_api import sync_playwright
    try:
        from PIL import Image
    except ImportError:          # without Pillow the banner is kept as rendered, just bigger
        Image = None

    page = (BANNER.replace("__CP__", _font("chakra-petch-latin-700-normal.woff2"))
            .replace("__PX__", _font("ibm-plex-sans-latin-400-normal.woff2"))
            .replace("__JBM__", _font("jetbrains-mono-latin-500-normal.woff2"))
            .replace("__CORE__", (ROOT / "frontend" / "src" / "core.js").read_text(encoding="utf-8"))
            .replace("__DETECTORS__", str(len(detectors.NATIVE_CATEGORIES))))
    raw = DOCS / "banner-raw.png"
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        tab = browser.new_page(viewport={"width": 1280, "height": 400}, device_scale_factor=1.5)
        tab.set_content(page)
        tab.evaluate("document.fonts.ready")
        tab.wait_for_timeout(2600)            # the core settles: packets out, the orb's rows on their beat
        tab.locator("#card").screenshot(path=str(raw), omit_background=True)
        browser.close()
    if Image is not None:
        image = Image.open(raw).convert("RGBA")
        image.quantize(colors=256, method=Image.Quantize.FASTOCTREE, dither=Image.Dither.FLOYDSTEINBERG).save(
            DOCS / "banner.png", optimize=True)
        raw.unlink()
    else:
        raw.replace(DOCS / "banner.png")
    for name, label, title, filled, colour in BUTTONS:
        (DOCS / name).write_text(button(label, title, filled, colour), encoding="utf-8")
    print("wrote docs/banner.png and " + ", ".join(f"docs/{b[0]}" for b in BUTTONS))


if __name__ == "__main__":
    main()
