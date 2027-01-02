"""
Draws the README's banner and buttons (v1.46): the sign-in's rendered room
with the live core in it, Shadowfax's eye (v1.69.1) and the name in light
(v1.56, the pictures in frontend/src/scene), and the profile's filled blue and outlined buttons.

    python make_banner.py      # writes docs/banner.webp and docs/btn-*.svg

The eye is the one in the dashboard's bar, without the bar: cut in steel by
`scene/icon.py steel|light 5 160 FILE round`, cropped to scene/eye-*.webp, with
the liquid from Mark.jsx standing still in it.

The banner is a picture of a page rendered by the same headless browser the
screenshots use, saved as webp so it keeps its dark gradients and still loads
quickly on GitHub. The buttons are SVG files with the font inside them (GitHub
shows a README's images with no access to anything else), and a slow shine
across the filled one, as the profile's has.
"""

from __future__ import annotations

import base64
import io
from pathlib import Path

ROOT = Path(__file__).parent
# The GitHub profile's fonts, kept for the README (the dashboard uses Sora since v1.51).
FONTS = Path(__file__).parent / "docs" / "fonts"
DOCS = ROOT / "docs"

BANNER = """<!doctype html><html><head><meta charset="utf-8"><style>
@font-face{font-family:SO;font-weight:400;src:url(data:font/woff2;base64,__SO__)}
@font-face{font-family:JBM;font-weight:500;src:url(data:font/woff2;base64,__JBM__)}
html,body{margin:0;background:transparent}
.card{position:relative;width:1280px;height:400px;overflow:hidden;border-radius:12px;background:#0a1316}
canvas{position:absolute;inset:0;width:100%;height:100%}
#spot{position:absolute;left:758px;top:-40px;width:480px;height:480px}
.card>img{position:absolute;max-width:none}
.wall,.cables{left:calc(var(--cx) - 7.4*var(--r));top:calc(var(--cy) - 2.7*var(--r));width:calc(11.6*var(--r))}
.ring{left:calc(var(--cx) - 1.12*var(--r));top:calc(var(--cy) - 1.12*var(--r));width:calc(2.24*var(--r))}
.dome{left:calc(var(--cx) - .8*var(--r));top:calc(var(--cy) - .8*var(--r));width:calc(1.6*var(--r))}
.shade{position:absolute;inset:0;background:linear-gradient(90deg,rgba(5,11,13,.86) 0%,rgba(5,11,13,.74) 40%,rgba(5,11,13,.62) 54%,rgba(5,11,13,0) 64%)}
.edge{position:absolute;inset:0;border-radius:12px;box-shadow:inset 0 0 0 1px #24433c}
.frame{position:absolute;inset:14px;--b:rgba(125,255,192,.55);--l:22px;--w:1.5px;background:
linear-gradient(var(--b),var(--b)) top left/var(--l) var(--w) no-repeat,linear-gradient(var(--b),var(--b)) top left/var(--w) var(--l) no-repeat,
linear-gradient(var(--b),var(--b)) top right/var(--l) var(--w) no-repeat,linear-gradient(var(--b),var(--b)) top right/var(--w) var(--l) no-repeat,
linear-gradient(var(--b),var(--b)) bottom left/var(--l) var(--w) no-repeat,linear-gradient(var(--b),var(--b)) bottom left/var(--w) var(--l) no-repeat,
linear-gradient(var(--b),var(--b)) bottom right/var(--l) var(--w) no-repeat,linear-gradient(var(--b),var(--b)) bottom right/var(--w) var(--l) no-repeat}
.text{position:absolute;left:64px;top:58px;width:700px}
.eyebrow{display:flex;align-items:center;gap:14px;font:500 13px JBM;letter-spacing:.34em;color:#9aa5a8}
.eyebrow:before{content:"";width:30px;height:1.5px;background:#2fd18a}
.name{position:relative;height:98px;margin-top:20px;font-size:84px}
.name>img{position:absolute;left:calc(178px - .548em);top:-.30em;width:6.798em}
.eye{position:absolute;left:-3px;top:-1.5px;width:158px;height:107px;filter:drop-shadow(0 7px 12px rgba(0,0,0,.6))}
.eye>*{position:absolute;inset:0;width:100%;height:100%}
.lit{filter:drop-shadow(0 0 3px rgba(120,250,232,.5)) drop-shadow(0 0 13px rgba(30,206,188,.5))}
.lit canvas{-webkit-mask:url(__EYE_LIGHT__) 0 0/100% 100%;mask:url(__EYE_LIGHT__) 0 0/100% 100%}
p{position:relative;margin:26px 0 0;font:400 18px/1.55 SO;color:#dbe5e5;max-width:560px}
.chips{margin-top:22px;display:flex;gap:8px}
.chip{font:500 12.5px JBM;color:#9ff5e0;border:1px solid #235c52;background:rgba(8,26,24,.8);border-radius:3px;padding:4px 9px}
</style></head><body><div class="card" id="card">
<img class="wall" src="__WALL__"><img class="cables" src="__CABLES__"><img class="ring" src="__RING__">
<canvas id="c"></canvas><img class="dome" src="__DOME__"><div id="spot"></div><div class="shade"></div><div class="frame"></div>
<div class="text"><div class="eyebrow">AI AGENT SECURITY OPERATIONS</div>
<div class="name"><div class="eye"><img src="__EYE_EDGE__"><div class="lit"><canvas id="liquid"></canvas></div><img src="__EYE_SHADOW__"></div>
<img src="__NAME__"></div>
<p>Watches what your AI agents actually do, raises what goes wrong, and explains every alert. Detection stays
deterministic; the language models only explain.</p>
<div class="chips"><span class="chip">__DETECTORS__ detectors</span><span class="chip">MITRE ATT&amp;CK + ATLAS</span>
<span class="chip">hash-chained evidence</span><span class="chip">MIT</span></div></div><div class="edge"></div>
</div>
<script>__CORE__</script>
<script>__LIQUID__
(function(){var c=document.getElementById('liquid'),x=c.getContext('2d'),d=x.createImageData(W,H);c.width=54;c.height=37;liquid(d.data,6);x.putImageData(d,-12,-20)})();</script>
<script>var card=document.getElementById('card').style;
ShadowfaxCore.start(document.getElementById('c'),{anchor:document.getElementById('spot'),world:true,
onPlace:function(x,y,r){card.setProperty('--cx',x+'px');card.setProperty('--cy',y+'px');card.setProperty('--r',r+'px')}});</script>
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


def _webp(picture, **how) -> str:
    out = io.BytesIO()
    picture.save(out, "WEBP", **how)
    return "data:image/webp;base64," + base64.b64encode(out.getvalue()).decode()


def eye() -> dict[str, str]:
    """The eye's three layers: the cut's polished edge with the plate round it
    gone, the shape the light shows through, and the edge's shadow on it."""
    from PIL import Image, ImageChops, ImageFilter

    hole = Image.open(ROOT / "scene" / "eye-light.webp").convert("L")
    edge = Image.open(ROOT / "scene" / "eye-steel.webp").convert("RGBA")
    edge.putalpha(hole.filter(ImageFilter.MaxFilter(9)).filter(ImageFilter.GaussianBlur(0.9)))
    lit = Image.new("RGBA", hole.size, (255, 255, 255, 0))
    lit.putalpha(hole)
    away = ImageChops.offset(hole, 6, 9).filter(ImageFilter.GaussianBlur(5))
    shadow = Image.new("RGBA", hole.size, (0, 14, 16, 0))
    shadow.putalpha(ImageChops.multiply(hole, ImageChops.invert(away)).point(lambda v: int(v * 0.8)))
    return {"EDGE": _webp(edge, quality=96), "LIGHT": _webp(lit, lossless=True), "SHADOW": _webp(shadow, lossless=True)}


def liquid() -> str:
    """Mark.jsx's own drawing of the liquid."""
    source = (ROOT / "frontend" / "src" / "components" / "Mark.jsx").read_text(encoding="utf-8")
    return source[source.index("const W = "):source.index("// The liquid's own light")].replace("export function", "function")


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
    from PIL import Image

    page = (BANNER.replace("__SO__", _font("sora-latin-400-normal.woff2"))
            .replace("__JBM__", _font("jetbrains-mono-latin-500-normal.woff2"))
            .replace("__CORE__", (ROOT / "frontend" / "src" / "core.js").read_text(encoding="utf-8"))
            .replace("__DETECTORS__", str(len(detectors.NATIVE_CATEGORIES))))
    page = page.replace("__LIQUID__", liquid())
    for name, picture in eye().items():
        page = page.replace(f"__EYE_{name}__", picture)
    for name in ("wall", "cables", "ring", "dome", "name"):
        picture = (ROOT / "frontend" / "src" / "scene" / f"{name}.webp").read_bytes()
        page = page.replace(f"__{name.upper()}__", "data:image/webp;base64," + base64.b64encode(picture).decode())
    raw = DOCS / "banner-raw.png"
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        tab = browser.new_page(viewport={"width": 1280, "height": 400}, device_scale_factor=2)
        tab.set_content(page)
        tab.evaluate("document.fonts.ready")
        tab.wait_for_timeout(2600)            # the core settles: packets out, the orb's rows on their beat
        tab.locator("#card").screenshot(path=str(raw), omit_background=True)
        browser.close()
    Image.open(raw).convert("RGBA").save(DOCS / "banner.webp", quality=88, method=6)
    raw.unlink()
    for name, label, title, filled, colour in BUTTONS:
        (DOCS / name).write_text(button(label, title, filled, colour), encoding="utf-8")
    print("wrote docs/banner.webp and " + ", ".join(f"docs/{b[0]}" for b in BUTTONS))


if __name__ == "__main__":
    main()
