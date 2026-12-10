"""
Builds globe.js, the rotating world on the sign-in screen, while the
dashboard loads, and on the desktop app's connect window (v1.35).

    python make_globe.py path/to/land-110m.json

`land-110m.json` is Natural Earth's land at 1:110m (public domain), as the
world-atlas npm package ships it (`npm pack world-atlas@2.0.2`). The world is
drawn as dots: points spread evenly over the sphere (a Fibonacci lattice),
kept where they fall on land. What's stored is one bit per point, so the
whole map is about two kilobytes, and the same input gives the same file.

Writes frontend/src/globe.js and desktop/globe.js, the same file in both: the
engine below, which draws on a canvas with no library, and the land bits.
"""

from __future__ import annotations

import base64
import json
import math
import sys
from pathlib import Path

POINTS = 22000


def _rings(topo: dict) -> list[list[tuple[float, float]]]:
    """Every ring of the land MultiPolygon, decoded from TopoJSON's quantised
    delta-encoded arcs into longitude and latitude."""
    sx, sy = topo["transform"]["scale"]
    tx, ty = topo["transform"]["translate"]
    arcs = []
    for arc in topo["arcs"]:
        x = y = 0
        pts = []
        for dx, dy in arc:
            x += dx
            y += dy
            pts.append((x * sx + tx, y * sy + ty))
        arcs.append(pts)

    def ring(indices: list[int]) -> list[tuple[float, float]]:
        out: list[tuple[float, float]] = []
        for i in indices:
            pts = arcs[i] if i >= 0 else list(reversed(arcs[~i]))
            out.extend(pts if not out else pts[1:])
        return out

    rings = []
    for geom in topo["objects"]["land"]["geometries"]:
        polys = geom["arcs"] if geom["type"] == "MultiPolygon" else [geom["arcs"]]
        for poly in polys:
            for r in poly:
                rings.append(_unwrap(ring(r)))
    return rings


def _unwrap(ring: list[tuple[float, float]]) -> list[tuple[float, float]]:
    """A ring that jumps across the date line (Fiji, the eastern tip of
    Russia) is made continuous, running past 180 or below -180, so it is one
    shape; land_bits also tests such rings at lon +/- 360. Without this a ring
    from -180 to 179 claims a band of open sea. Antarctica goes all the way
    round, so it doesn't close when unwrapped and is left as it is."""
    out = [ring[0]]
    shift = 0.0
    for i in range(1, len(ring)):
        step = ring[i][0] - ring[i - 1][0]
        if step > 180:
            shift -= 360
        elif step < -180:
            shift += 360
        out.append((ring[i][0] + shift, ring[i][1]))
    return out if shift == 0 else ring


def _inside(lon: float, lat: float, ring: list[tuple[float, float]]) -> bool:
    hit = False
    j = len(ring) - 1
    for i in range(len(ring)):
        xi, yi = ring[i]
        xj, yj = ring[j]
        if (yi > lat) != (yj > lat) and lon < (xj - xi) * (lat - yi) / (yj - yi + 1e-12) + xi:
            hit = not hit
        j = i
    return hit


def lattice(n: int = POINTS) -> list[tuple[float, float]]:
    """(longitude, latitude) of point i of n on a Fibonacci sphere. The
    engine computes the same points, so only the bits need storing."""
    golden = math.pi * (3 - math.sqrt(5))
    out = []
    for i in range(n):
        y = 1 - 2 * (i + 0.5) / n
        theta = golden * i
        lat = math.degrees(math.asin(y))
        lon = (math.degrees(theta) + 180) % 360 - 180
        out.append((lon, lat))
    return out


def land_bits(topo: dict) -> str:
    rings = _rings(topo)
    bits = bytearray((POINTS + 7) // 8)
    for i, (lon, lat) in enumerate(lattice()):
        # Even-odd over every ring: holes (lakes) count against.
        if sum(any(_inside(lon + k, lat, r) for k in (0, 360, -360)) for r in rings) % 2:
            bits[i // 8] |= 1 << (i % 8)
    return base64.b64encode(bytes(bits)).decode()


ENGINE = r"""// The rotating world (v1.35), drawn by make_globe.py's engine: land as
// dots on a Fibonacci lattice (one bit each in LAND below), seen in
// orthographic projection, turning slowly; arcs leap between cities, lift
// off the surface, run a bright head along a fading trail and light up
// where they land. Plain script, no library, the same file in the dashboard
// and the desktop app; it puts `ShadowfaxGlobe` on window.
//
//   const stop = ShadowfaxGlobe.start(canvas, { tilt: 18, speed: 6, centre: 15 });
//   stop.pulse("critical");    // an arc for a real alert, in its colour
//
// centre is the longitude facing you at the start; the world then turns
// eastward, the way it does seen from space.
//
// With reduced motion asked for (Windows: Animation effects off) it doesn't
// freeze, it goes calmer: a slower turn and half the arcs. v1.35.1.
// Generated: change make_globe.py.
(function (root) {
  "use strict";
  var LAND = "__LAND__";
  var POINTS = __POINTS__;
  // Places to leap between: [name, latitude, longitude].
  var CITIES = [
    ["London", 51.5, -0.1], ["Frankfurt", 50.1, 8.7], ["Amsterdam", 52.4, 4.9], ["Paris", 48.9, 2.4],
    ["Stockholm", 59.3, 18.1], ["Moscow", 55.8, 37.6], ["Istanbul", 41.0, 29.0], ["Tel Aviv", 32.1, 34.8],
    ["Dubai", 25.2, 55.3], ["Mumbai", 19.1, 72.9], ["Bangalore", 13.0, 77.6], ["Singapore", 1.35, 103.8],
    ["Hong Kong", 22.3, 114.2], ["Shanghai", 31.2, 121.5], ["Beijing", 39.9, 116.4], ["Seoul", 37.6, 127.0],
    ["Tokyo", 35.7, 139.7], ["Sydney", -33.9, 151.2], ["Auckland", -36.8, 174.8], ["Johannesburg", -26.2, 28.0],
    ["Cape Town", -33.9, 18.4], ["Lagos", 6.5, 3.4], ["Nairobi", -1.3, 36.8], ["Cairo", 30.0, 31.2],
    ["Sao Paulo", -23.6, -46.6], ["Buenos Aires", -34.6, -58.4], ["Bogota", 4.7, -74.1], ["Mexico City", 19.4, -99.1],
    ["New York", 40.7, -74.0], ["Washington", 38.9, -77.0], ["Toronto", 43.7, -79.4], ["Chicago", 41.9, -87.6],
    ["Dallas", 32.8, -96.8], ["San Francisco", 37.8, -122.4], ["Seattle", 47.6, -122.3], ["Los Angeles", 34.1, -118.2]
  ];
  // Arc colours by severity, as the dashboard draws them, most often the
  // calm blue of traffic it watched, now and then a level it raised.
  var COLOURS = [["#4d8dff", 0.46], ["#5bb6d6", 0.18], ["#e8c14a", 0.14], ["#f0964a", 0.12], ["#ef4a52", 0.10]];
  var CALM = [["#4d8dff", 0.75], ["#5bb6d6", 0.25]];
  var LEVEL = { critical: "#ef4a52", high: "#f0964a", medium: "#e8c14a", low: "#5bb6d6", info: "#7a8499" };

  function landPoints() {
    var raw = typeof atob === "function" ? atob(LAND) : "";
    var golden = Math.PI * (3 - Math.sqrt(5)), out = [];
    for (var i = 0; i < POINTS; i++) {
      if (!(raw.charCodeAt(i >> 3) & (1 << (i & 7)))) continue;
      var y = 1 - 2 * (i + 0.5) / POINTS, r = Math.sqrt(1 - y * y), th = golden * i;
      out.push([Math.cos(th) * r, y, Math.sin(th) * r]);
    }
    return out;
  }
  function vec(lat, lon) {
    var la = lat * Math.PI / 180, lo = lon * Math.PI / 180;
    return [Math.cos(la) * Math.cos(lo), Math.sin(la), Math.cos(la) * Math.sin(lo)];
  }
  function slerp(a, b, t) {
    var d = Math.max(-1, Math.min(1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2]));
    var w = Math.acos(d), s = Math.sin(w) || 1e-6;
    var k1 = Math.sin((1 - t) * w) / s, k2 = Math.sin(t * w) / s;
    return [a[0] * k1 + b[0] * k2, a[1] * k1 + b[1] * k2, a[2] * k1 + b[2] * k2];
  }
  function pick(list) {
    var r = Math.random(), acc = 0;
    for (var i = 0; i < list.length; i++) { acc += list[i][1]; if (r <= acc) return list[i][0]; }
    return list[0][0];
  }
  function rgba(hex, a) {
    var n = parseInt(hex.slice(1), 16);
    return "rgba(" + (n >> 16) + "," + ((n >> 8) & 255) + "," + (n & 255) + "," + a + ")";
  }

  function start(canvas, opts) {
    opts = opts || {};
    var ctx = canvas.getContext("2d");
    if (!ctx) return function () {};
    var land = landPoints();
    var cities = CITIES.map(function (c) { return { name: c[0], v: vec(c[1], c[2]), flash: 0 }; });
    var tilt = (opts.tilt == null ? 18 : opts.tilt) * Math.PI / 180;
    var speed = (opts.speed == null ? 6 : opts.speed) * Math.PI / 180;      // degrees a second
    var every = opts.every || 420;                                           // a new arc each, ms
    // calm: the ambient arcs stay blue, so a warm one only ever means a
    // real alert, sent with pulse(level).
    var palette = opts.calm ? CALM : COLOURS;
    var calmer = typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (calmer) { speed = Math.min(speed, 3 * Math.PI / 180); every = Math.max(every * 2, 1200); }
    var arcs = [], pings = [], rot = (90 - (opts.centre == null ? 15 : opts.centre)) * Math.PI / 180, last = 0, spawned = 0, raf = 0, alive = true;
    var W = 0, H = 0, R = 0, cx = 0, cy = 0, dpr = 1;

    function size() {
      dpr = Math.min(2, root.devicePixelRatio || 1);
      var box = canvas.getBoundingClientRect();
      W = Math.max(1, box.width); H = Math.max(1, box.height);
      canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      R = Math.min(W, H) * 0.38; cx = W / 2; cy = H / 2;   // room for the halo, 1.28 R
    }
    // Rotate about the vertical axis, then tilt toward the viewer.
    function project(p, lift) {
      var c = Math.cos(rot), s = Math.sin(rot);
      var x = p[0] * c - p[2] * s, z = p[0] * s + p[2] * c, y = p[1];
      var ct = Math.cos(tilt), st = Math.sin(tilt);
      var y2 = y * ct - z * st, z2 = y * st + z * ct;
      var k = R * (1 + (lift || 0));
      return [cx - x * k, cy - y2 * k, z2, k];   // east to the right
    }
    function visible(q) {
      var dx = q[0] - cx, dy = q[1] - cy;
      return q[2] > 0 || dx * dx + dy * dy > R * R;
    }
    function spawn(colour, bright) {
      // Mostly from a city on the side facing you, so the leaps are seen.
      var facing = cities.filter(function (c) { return project(c.v)[2] > 0.15; });
      var from = facing.length && Math.random() < 0.85 ? facing : cities;
      var a = from[(Math.random() * from.length) | 0], b = a;
      while (b === a) b = cities[(Math.random() * cities.length) | 0];
      var d = Math.acos(Math.max(-1, Math.min(1, a.v[0] * b.v[0] + a.v[1] * b.v[1] + a.v[2] * b.v[2])));
      arcs.push({ a: a, b: b, t: 0, dur: (bright ? 1500 : 1100) + d * 700, h: 0.06 + Math.min(0.26, d * 0.12),
                  colour: colour || pick(palette), landed: false });
      a.flash = 1;
    }
    function draw(now) {
      if (!alive) return;
      var dt = last ? Math.min(64, now - last) : 16;
      last = now;
      rot += speed * dt / 1000;
      if (now - spawned > every) { spawned = now; spawn(); }
      if (arcs.length > 40) arcs.splice(0, arcs.length - 40);
      ctx.clearRect(0, 0, W, H);

      // The atmosphere, then the sphere, lit from the upper left.
      var halo = ctx.createRadialGradient(cx, cy, R * 0.92, cx, cy, R * 1.28);
      halo.addColorStop(0, "rgba(77,141,255,0.20)"); halo.addColorStop(1, "rgba(77,141,255,0)");
      ctx.fillStyle = halo; ctx.beginPath(); ctx.arc(cx, cy, R * 1.28, 0, Math.PI * 2); ctx.fill();
      var body = ctx.createRadialGradient(cx - R * 0.35, cy - R * 0.4, R * 0.1, cx, cy, R);
      body.addColorStop(0, "#13284a"); body.addColorStop(0.6, "#0a1730"); body.addColorStop(1, "#050b18");
      ctx.fillStyle = body; ctx.beginPath(); ctx.arc(cx, cy, R, 0, Math.PI * 2); ctx.fill();
      ctx.strokeStyle = "rgba(157,192,255,0.35)"; ctx.lineWidth = 1; ctx.stroke();

      // Land, dimmer toward the edge.
      // A small globe draws fewer dots, or the land runs together.
      var dot = Math.max(1.1, R / 150), stride = R < 90 ? 3 : R < 150 ? 2 : 1;
      for (var i = 0; i < land.length; i += stride) {
        var q = project(land[i]);
        if (q[2] <= 0) continue;
        ctx.fillStyle = "rgba(157,192,255," + (0.22 + 0.68 * q[2]).toFixed(3) + ")";
        ctx.fillRect(q[0] - dot / 2, q[1] - dot / 2, dot, dot);
      }

      // Arcs: a fading trail behind a bright head, lifted off the surface.
      for (var j = arcs.length - 1; j >= 0; j--) {
        var arc = arcs[j];
        arc.t += dt / arc.dur;
        var head = Math.min(1, arc.t), tail = Math.max(0, arc.t - 0.45);
        if (tail >= 1) { arcs.splice(j, 1); continue; }
        var steps = 36, prev = null;
        for (var k = 0; k <= steps; k++) {
          var u = tail + (head - tail) * k / steps;
          var p = project(slerp(arc.a.v, arc.b.v, u), arc.h * Math.sin(Math.PI * u));
          if (prev && visible(p) && visible(prev)) {
            // Brighter toward the head, fainter where it runs behind.
            var a = Math.pow(k / steps, 1.6) * (p[2] > 0 ? 1 : 0.4);
            ctx.beginPath(); ctx.moveTo(prev[0], prev[1]); ctx.lineTo(p[0], p[1]);
            ctx.strokeStyle = rgba(arc.colour, (0.22 * a).toFixed(3));
            ctx.lineWidth = 2 + 4 * a; ctx.stroke();
            ctx.strokeStyle = rgba(arc.colour, (0.95 * a).toFixed(3));
            ctx.lineWidth = 0.6 + 1.4 * a; ctx.stroke();
          }
          prev = p;
        }
        if (arc.t < 1 && prev && visible(prev)) {
          ctx.fillStyle = "#ffffff"; ctx.shadowColor = arc.colour; ctx.shadowBlur = 10;
          ctx.beginPath(); ctx.arc(prev[0], prev[1], 1.8, 0, Math.PI * 2); ctx.fill(); ctx.shadowBlur = 0;
        }
        if (arc.t >= 1 && !arc.landed) {
          arc.landed = true; arc.b.flash = 1; pings.push({ v: arc.b.v, t: 0, colour: arc.colour });
        }
      }

      // Where an arc landed: a ring spreading out, and the city lit.
      for (var m = pings.length - 1; m >= 0; m--) {
        var pg = pings[m]; pg.t += dt / 900;
        if (pg.t >= 1) { pings.splice(m, 1); continue; }
        var pq = project(pg.v);
        if (pq[2] <= 0) continue;
        ctx.strokeStyle = rgba(pg.colour, (1 - pg.t).toFixed(3)); ctx.lineWidth = 1.2;
        ctx.beginPath(); ctx.ellipse(pq[0], pq[1], 3 + pg.t * 16, (3 + pg.t * 16) * Math.max(0.25, pq[2]), 0, 0, Math.PI * 2);
        ctx.stroke();
      }
      for (var n = 0; n < cities.length; n++) {
        var city = cities[n], cq = project(city.v);
        city.flash = Math.max(0, city.flash - dt / 1200);
        if (cq[2] <= 0) continue;
        var glow = 0.35 + 0.65 * city.flash;
        ctx.fillStyle = "rgba(232,240,255," + (glow * cq[2]).toFixed(3) + ")";
        if (city.flash > 0.05) { ctx.shadowColor = "#9dc0ff"; ctx.shadowBlur = 12 * city.flash; }
        ctx.beginPath(); ctx.arc(cq[0], cq[1], 1.4 + 1.8 * city.flash, 0, Math.PI * 2); ctx.fill();
        ctx.shadowBlur = 0;
      }
      raf = root.requestAnimationFrame(draw);
    }

    size();
    var onResize = function () { size(); };
    root.addEventListener("resize", onResize);
    raf = root.requestAnimationFrame(draw);
    function stop() { alive = false; root.cancelAnimationFrame(raf); root.removeEventListener("resize", onResize); }
    // A real alert: an arc in its severity's colour, a little slower.
    stop.pulse = function (level) {
      if (!alive) return;
      spawn(LEVEL[level] || LEVEL.info, true);
    };
    return stop;
  }

  root.ShadowfaxGlobe = { start: start, cities: CITIES.length };
})(typeof window !== "undefined" ? window : this);
"""


def build(topo: dict) -> str:
    return ENGINE.replace("__LAND__", land_bits(topo)).replace("__POINTS__", str(POINTS))


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(__doc__.split("\n\n")[1])
    text = build(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")))
    root = Path(__file__).parent
    for where in ("frontend/src/globe.js", "desktop/globe.js"):
        (root / where).write_text(text, encoding="utf-8")
        print(f"wrote {where} ({len(text):,} bytes)")


if __name__ == "__main__":
    main()
