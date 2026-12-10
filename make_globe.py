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
FINE = 66000      # v1.37: a finer lattice for when it's zoomed in to fill the screen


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


def land_bits(topo: dict, n: int = POINTS) -> str:
    rings = _rings(topo)
    # Each ring's box, so most rings are skipped for most points.
    boxes = [(min(x for x, _ in r), max(x for x, _ in r), min(y for _, y in r), max(y for _, y in r)) for r in rings]
    bits = bytearray((n + 7) // 8)
    for i, (lon, lat) in enumerate(lattice(n)):
        # Even-odd over every ring: holes (lakes) count against.
        inside = 0
        for r, (x0, x1, y0, y1) in zip(rings, boxes):
            if not y0 <= lat <= y1:
                continue
            inside += any(x0 <= lon + k <= x1 and _inside(lon + k, lat, r) for k in (0, 360, -360))
        if inside % 2:
            bits[i // 8] |= 1 << (i % 8)
    return base64.b64encode(bytes(bits)).decode()


ENGINE = r"""// The rotating world (v1.35), drawn by make_globe.py's engine: land as
// dots on a Fibonacci lattice (one bit each in LAND below), seen in
// orthographic projection, turning; arcs leap between cities, lift off the
// surface, run a bright head along a fading trail, light up where they land
// and often bounce on to another city. The big hubs are busiest and glow,
// and lights flicker across the land. Plain script, no library, the same
// file in the dashboard and the desktop app; it puts `ShadowfaxGlobe` on
// window.
//
//   const stop = ShadowfaxGlobe.start(canvas, { tilt: 18, speed: 9, centre: 15,
//                                               every: 200, interactive: true });
//   stop.pulse("critical");    // an arc for a real alert, in its colour
//
// centre is the longitude facing you at the start; the world then turns
// eastward, the way it does seen from space. interactive (v1.36): drag to
// turn it (it carries on spinning when let go), the wheel or a pinch to zoom,
// double-click to put it back. The canvas says data-zoom and data-tilt.
// anchor and zoomMax (v1.37): see start().
//
// With reduced motion asked for (Windows: Animation effects off) it doesn't
// freeze, it goes a little calmer: 70% of the speed, fewer arcs and lights.
// Generated: change make_globe.py.
(function (root) {
  "use strict";
  var LAND = "__LAND__";
  var POINTS = __POINTS__;
  // v1.37: three times as many, for a globe zoomed in to fill the screen.
  var LAND_FINE = "__LAND_FINE__";
  var FINE = __FINE__;
  var DEG = Math.PI / 180;
  // Places to leap between: [name, latitude, longitude, weight]. The hubs
  // (weight 3) send and take three times the traffic and glow brighter.
  var CITIES = [
    ["London", 51.5, -0.1, 3], ["Frankfurt", 50.1, 8.7, 3], ["Amsterdam", 52.4, 4.9, 2], ["Paris", 48.9, 2.4, 2],
    ["Stockholm", 59.3, 18.1, 1], ["Moscow", 55.8, 37.6, 2], ["Istanbul", 41.0, 29.0, 1], ["Tel Aviv", 32.1, 34.8, 1],
    ["Dubai", 25.2, 55.3, 2], ["Mumbai", 19.1, 72.9, 2], ["Bangalore", 13.0, 77.6, 1], ["Singapore", 1.35, 103.8, 3],
    ["Hong Kong", 22.3, 114.2, 2], ["Shanghai", 31.2, 121.5, 2], ["Beijing", 39.9, 116.4, 2], ["Seoul", 37.6, 127.0, 1],
    ["Tokyo", 35.7, 139.7, 3], ["Sydney", -33.9, 151.2, 2], ["Auckland", -36.8, 174.8, 1], ["Johannesburg", -26.2, 28.0, 3],
    ["Cape Town", -33.9, 18.4, 2], ["Lagos", 6.5, 3.4, 1], ["Nairobi", -1.3, 36.8, 1], ["Cairo", 30.0, 31.2, 1],
    ["Sao Paulo", -23.6, -46.6, 3], ["Buenos Aires", -34.6, -58.4, 1], ["Bogota", 4.7, -74.1, 1], ["Mexico City", 19.4, -99.1, 1],
    ["New York", 40.7, -74.0, 3], ["Washington", 38.9, -77.0, 2], ["Toronto", 43.7, -79.4, 1], ["Chicago", 41.9, -87.6, 2],
    ["Dallas", 32.8, -96.8, 1], ["San Francisco", 37.8, -122.4, 3], ["Seattle", 47.6, -122.3, 1], ["Los Angeles", 34.1, -118.2, 2]
  ];
  // Arc colours by severity, as the dashboard draws them, most often the
  // calm blue of traffic it watched, now and then a level it raised.
  var COLOURS = [["#4d8dff", 0.46], ["#5bb6d6", 0.18], ["#e8c14a", 0.14], ["#f0964a", 0.12], ["#ef4a52", 0.10]];
  var CALM = [["#4d8dff", 0.75], ["#5bb6d6", 0.25]];
  var LEVEL = { critical: "#ef4a52", high: "#f0964a", medium: "#e8c14a", low: "#5bb6d6", info: "#7a8499" };
  var ZOOM_MIN = 0.6, TILT_MAX = 70 * DEG;

  function landPoints(bits, n) {
    var raw = typeof atob === "function" ? atob(bits) : "";
    var golden = Math.PI * (3 - Math.sqrt(5)), out = [];
    for (var i = 0; i < n; i++) {
      if (!(raw.charCodeAt(i >> 3) & (1 << (i & 7)))) continue;
      var y = 1 - 2 * (i + 0.5) / n, r = Math.sqrt(1 - y * y), th = golden * i;
      out.push([Math.cos(th) * r, y, Math.sin(th) * r]);
    }
    return out;
  }
  function vec(lat, lon) {
    var la = lat * DEG, lo = lon * DEG;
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
  function weighted(list, not) {
    var total = 0, i;
    for (i = 0; i < list.length; i++) if (list[i] !== not) total += list[i].w;
    var r = Math.random() * total;
    for (i = 0; i < list.length; i++) {
      if (list[i] === not) continue;
      r -= list[i].w;
      if (r <= 0) return list[i];
    }
    return list[0] === not ? list[1] : list[0];
  }
  function rgba(hex, a) {
    var n = parseInt(hex.slice(1), 16);
    return "rgba(" + (n >> 16) + "," + ((n >> 8) & 255) + "," + (n & 255) + "," + a + ")";
  }

  function start(canvas, opts) {
    opts = opts || {};
    var ctx = canvas.getContext("2d");
    if (!ctx) return function () {};
    var land = landPoints(LAND, POINTS), fine = null;
    var cities = CITIES.map(function (c) {
      return { name: c[0], v: vec(c[1], c[2]), w: c[3], flash: 0, phase: Math.random() * 6.28 };
    });
    var tilt0 = (opts.tilt == null ? 18 : opts.tilt) * DEG, tilt = tilt0;
    var speed = (opts.speed == null ? 6 : opts.speed) * DEG;                 // degrees a second
    var every = opts.every || 420;                                           // a new arc each, ms
    var sparkRate = opts.sparks == null ? 18 : opts.sparks;                  // lights a second
    // calm: the ambient arcs stay blue, so a warm one only ever means a
    // real alert, sent with pulse(level).
    var palette = opts.calm ? CALM : COLOURS;
    var calmer = typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (calmer) { speed = speed * 0.7; every = every * 1.4; sparkRate = sparkRate * 0.6; }
    var arcs = [], pings = [], sparks = [], sparkDue = 0;
    var rot = (90 - (opts.centre == null ? 15 : opts.centre)) * DEG, last = 0, spawned = 0, raf = 0, alive = true;
    var zoom = 1, zoomTo = 1, tiltTo = null, spin = 0;      // spin: what a drag threw, radians a second
    var W = 0, H = 0, R = 0, R0 = 0, cx = 0, cy = 0, homeX = 0, homeY = 0, dpr = 1;
    // anchor (v1.37): an element that marks where the globe sits and how big
    // it is, when the canvas itself is bigger (the whole sign-in screen), so
    // zooming in grows the world over the screen instead of inside a box.
    // Zoomed in, it also drifts to the middle of the screen.
    var anchor = opts.anchor || null, ZOOM_MAX = opts.zoomMax || 2.2;

    function size() {
      dpr = Math.min(2, root.devicePixelRatio || 1);
      var box = canvas.getBoundingClientRect();
      W = Math.max(1, box.width); H = Math.max(1, box.height);
      canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      if (anchor) {
        var a = anchor.getBoundingClientRect();
        homeX = a.left - box.left + a.width / 2; homeY = a.top - box.top + a.height / 2;
        R0 = Math.max(20, Math.min(a.width, a.height) * 0.38);
      } else {
        homeX = W / 2; homeY = H / 2;
        R0 = Math.min(W, H) * 0.38;   // room for the halo, 1.28 R
      }
      cx = homeX; cy = homeY;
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
    function facing() { return cities.filter(function (c) { return project(c.v)[2] > 0.15; }); }
    function launch(a, b, colour, bright, hops) {
      var d = Math.acos(Math.max(-1, Math.min(1, a.v[0] * b.v[0] + a.v[1] * b.v[1] + a.v[2] * b.v[2])));
      arcs.push({ a: a, b: b, t: 0, dur: (bright ? 1500 : 950) + d * 600, h: 0.06 + Math.min(0.26, d * 0.12),
                  colour: colour, landed: false, hops: hops || 0 });
      a.flash = 1;
    }
    function spawn(colour, bright) {
      // Mostly from a city on the side facing you, so the leaps are seen,
      // and mostly from the hubs.
      var front = facing();
      var a = weighted(front.length && Math.random() < 0.85 ? front : cities);
      launch(a, weighted(cities, a), colour || pick(palette), bright, 0);
    }
    function draw(now) {
      if (!alive) return;
      var dt = last ? Math.min(64, now - last) : 16;
      last = now;
      if (!dragging) {
        rot += speed * dt / 1000 + spin * dt / 1000;
        spin *= Math.exp(-dt / 700);
      }
      zoom += (zoomTo - zoom) * Math.min(1, dt / 110);
      if (tiltTo != null) {
        tilt += (tiltTo - tilt) * Math.min(1, dt / 160);
        if (Math.abs(tiltTo - tilt) < 0.001) { tilt = tiltTo; tiltTo = null; }
      }
      R = R0 * zoom;
      var drift = Math.max(0, Math.min(1, (zoom - 1) / Math.max(0.5, (ZOOM_MAX - 1) * 0.6)));
      cx = homeX + (W / 2 - homeX) * drift; cy = homeY + (H / 2 - homeY) * drift;
      canvas.dataset.zoom = zoomTo.toFixed(2);
      canvas.dataset.zoomed = zoom > 1.2 ? "1" : "0";     // for a page to fade what's over it
      canvas.dataset.tilt = String(Math.round((tiltTo == null ? tilt : tiltTo) / DEG));
      if (now - spawned > every) { spawned = now; spawn(); }
      if (arcs.length > 70) arcs.splice(0, arcs.length - 70);
      ctx.clearRect(0, 0, W, H);

      // The atmosphere, then the sphere, lit from the upper left.
      var halo = ctx.createRadialGradient(cx, cy, R * 0.92, cx, cy, R * 1.28);
      halo.addColorStop(0, "rgba(77,141,255,0.22)"); halo.addColorStop(1, "rgba(77,141,255,0)");
      ctx.fillStyle = halo; ctx.beginPath(); ctx.arc(cx, cy, R * 1.28, 0, Math.PI * 2); ctx.fill();
      var body = ctx.createRadialGradient(cx - R * 0.35, cy - R * 0.4, R * 0.1, cx, cy, R);
      body.addColorStop(0, "#13284a"); body.addColorStop(0.6, "#0a1730"); body.addColorStop(1, "#050b18");
      ctx.fillStyle = body; ctx.beginPath(); ctx.arc(cx, cy, R, 0, Math.PI * 2); ctx.fill();
      ctx.strokeStyle = "rgba(157,192,255,0.35)"; ctx.lineWidth = 1; ctx.stroke();

      // Land, dimmer toward the edge. A small globe draws fewer dots, or
      // the land runs together.
      // Drawn in eight bands of brightness, one path each; round once
      // they're big enough to see the corners (zoomed in).
      var useFine = R > 420;
      if (useFine && !fine) fine = landPoints(LAND_FINE, FINE);
      var pts = useFine ? fine : land;
      var dot = useFine ? Math.max(1.5, Math.min(3.2, R / 260)) : Math.max(1.1, Math.min(3.2, R / 150));
      var stride = useFine ? 1 : R < 90 ? 3 : R < 150 ? 2 : 1;
      var round = dot >= 2, bands = [[], [], [], [], [], [], [], []];
      for (var i = 0; i < pts.length; i += stride) {
        var q = project(pts[i]);
        if (q[2] <= 0) continue;
        bands[Math.min(7, (q[2] * 8) | 0)].push(q);
      }
      for (var bI = 0; bI < 8; bI++) {
        var band = bands[bI];
        if (!band.length) continue;
        ctx.fillStyle = "rgba(157,192,255," + (0.22 + 0.68 * (bI + 0.5) / 8).toFixed(3) + ")";
        ctx.beginPath();
        for (var bJ = 0; bJ < band.length; bJ++) {
          var bq = band[bJ];
          if (round) { ctx.moveTo(bq[0] + dot / 2, bq[1]); ctx.arc(bq[0], bq[1], dot / 2, 0, Math.PI * 2); }
          else ctx.rect(bq[0] - dot / 2, bq[1] - dot / 2, dot, dot);
        }
        ctx.fill();
      }

      // Lights flickering on across the land.
      sparkDue += sparkRate * dt / 1000;
      while (sparkDue >= 1) {
        sparkDue -= 1;
        sparks.push({ p: land[(Math.random() * land.length) | 0], t: 0, dur: 600 + Math.random() * 900 });
      }
      for (var sI = sparks.length - 1; sI >= 0; sI--) {
        var sp = sparks[sI]; sp.t += dt / sp.dur;
        if (sp.t >= 1) { sparks.splice(sI, 1); continue; }
        var sq = project(sp.p);
        if (sq[2] <= 0.05) continue;
        var sa = Math.sin(Math.PI * sp.t) * sq[2];
        ctx.fillStyle = "rgba(200,222,255," + (0.85 * sa).toFixed(3) + ")";
        ctx.beginPath(); ctx.arc(sq[0], sq[1], dot * 0.9 + 0.8 * sa, 0, Math.PI * 2); ctx.fill();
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
          arc.landed = true; arc.b.flash = 1;
          pings.push({ v: arc.b.v, t: 0, colour: arc.colour, big: arc.b.w >= 3 });
          // Bouncing on: most landings send it to another city, up to
          // three hops, the same colour.
          if (arc.hops < 3 && Math.random() < 0.6) launch(arc.b, weighted(cities, arc.b), arc.colour, false, arc.hops + 1);
        }
      }

      // Where an arc landed: a ring spreading out (two at a hub), and the
      // city lit.
      for (var m = pings.length - 1; m >= 0; m--) {
        var pg = pings[m]; pg.t += dt / 1000;
        if (pg.t >= 1) { pings.splice(m, 1); continue; }
        var pq = project(pg.v);
        if (pq[2] <= 0) continue;
        var flat = Math.max(0.25, pq[2]), rr = (3 + pg.t * 22) * Math.min(1.6, zoom);
        ctx.strokeStyle = rgba(pg.colour, (1 - pg.t).toFixed(3)); ctx.lineWidth = 1.3;
        ctx.beginPath(); ctx.ellipse(pq[0], pq[1], rr, rr * flat, 0, 0, Math.PI * 2); ctx.stroke();
        if (pg.big && pg.t > 0.25) {
          var r2 = rr * 0.55;
          ctx.strokeStyle = rgba(pg.colour, (0.7 * (1 - pg.t)).toFixed(3));
          ctx.beginPath(); ctx.ellipse(pq[0], pq[1], r2, r2 * flat, 0, 0, Math.PI * 2); ctx.stroke();
        }
      }
      for (var n = 0; n < cities.length; n++) {
        var city = cities[n], cq = project(city.v);
        city.flash = Math.max(0, city.flash - dt / 1200);
        if (cq[2] <= 0) continue;
        // Every city twinkles; a hub always has a soft glow around it.
        var twinkle = 0.12 * Math.sin(now / 380 + city.phase);
        var glow = Math.min(1, 0.4 + 0.1 * city.w + twinkle + 0.6 * city.flash);
        var dotR = (1.1 + 0.45 * city.w + 1.8 * city.flash) * Math.min(1.5, Math.sqrt(zoom));
        if (city.w >= 3 || city.flash > 0.05) {
          var g = ctx.createRadialGradient(cq[0], cq[1], 0, cq[0], cq[1], dotR * 5);
          g.addColorStop(0, "rgba(157,192,255," + (0.45 * glow * cq[2]).toFixed(3) + ")");
          g.addColorStop(1, "rgba(157,192,255,0)");
          ctx.fillStyle = g; ctx.beginPath(); ctx.arc(cq[0], cq[1], dotR * 5, 0, Math.PI * 2); ctx.fill();
        }
        ctx.fillStyle = "rgba(232,240,255," + (glow * cq[2]).toFixed(3) + ")";
        ctx.beginPath(); ctx.arc(cq[0], cq[1], dotR, 0, Math.PI * 2); ctx.fill();
      }
      raf = root.requestAnimationFrame(draw);
    }

    // Your hands on it (v1.36): drag to turn, wheel or pinch to zoom,
    // double-click to put it back.
    var dragging = false, pointers = {}, pinchFrom = 0, zoomFrom = 1, lastX = 0, lastY = 0, lastT = 0;
    var listeners = [];
    function on(target, type, fn, options) { target.addEventListener(type, fn, options); listeners.push([target, type, fn, options]); }
    function clampZoom(z) { return Math.max(ZOOM_MIN, Math.min(ZOOM_MAX, z)); }
    function spread() {
      var ids = Object.keys(pointers);
      if (ids.length < 2) return 0;
      var a = pointers[ids[0]], b = pointers[ids[1]];
      return Math.hypot(a.x - b.x, a.y - b.y);
    }
    if (opts.interactive) {
      canvas.style.cursor = "grab";
      canvas.style.touchAction = "none";
      on(canvas, "pointerdown", function (e) {
        if (e.pointerType === "mouse" && e.button !== 0) return;
        pointers[e.pointerId] = { x: e.clientX, y: e.clientY };
        try { canvas.setPointerCapture(e.pointerId); } catch (err) { /* not captured: dragging works anyway */ }
        if (Object.keys(pointers).length === 2) { pinchFrom = spread(); zoomFrom = zoomTo; }
        dragging = true; spin = 0; tiltTo = null;
        lastX = e.clientX; lastY = e.clientY; lastT = performance.now();
        canvas.style.cursor = "grabbing";
      });
      on(canvas, "pointermove", function (e) {
        if (!pointers[e.pointerId]) return;
        pointers[e.pointerId] = { x: e.clientX, y: e.clientY };
        if (Object.keys(pointers).length >= 2) {
          if (pinchFrom > 0) zoomTo = clampZoom(zoomFrom * spread() / pinchFrom);
          return;
        }
        // The land under the pointer follows it, near enough.
        var per = 1 / Math.max(40, R), nowT = performance.now();
        var dx = e.clientX - lastX, dy = e.clientY - lastY;
        rot += dx * per;
        tilt = Math.max(-TILT_MAX, Math.min(TILT_MAX, tilt + dy * per));
        var gap = Math.max(1, nowT - lastT);
        spin = 0.6 * spin + 0.4 * (dx * per * 1000 / gap);
        lastX = e.clientX; lastY = e.clientY; lastT = nowT;
      });
      var release = function (e) {
        delete pointers[e.pointerId];
        if (Object.keys(pointers).length) return;
        dragging = false;
        if (performance.now() - lastT > 120) spin = 0;     // paused before letting go: no throw
        spin = Math.max(-6, Math.min(6, spin));
        canvas.style.cursor = "grab";
      };
      on(canvas, "pointerup", release);
      on(canvas, "pointercancel", release);
      on(canvas, "wheel", function (e) {
        e.preventDefault();
        zoomTo = clampZoom(zoomTo * Math.exp(-e.deltaY * 0.0015));
      }, { passive: false });
      on(canvas, "dblclick", function () { zoomTo = 1; tiltTo = tilt0; spin = 0; });
    }

    size();
    on(root, "resize", size);
    // The anchor can move without the window changing (fonts loading, the
    // card changing height): measure again when it does.
    var watcher = typeof ResizeObserver === "function" ? new ResizeObserver(size) : null;
    if (watcher) { watcher.observe(canvas); if (anchor) watcher.observe(anchor); }
    raf = root.requestAnimationFrame(draw);
    function stop() {
      alive = false;
      root.cancelAnimationFrame(raf);
      listeners.forEach(function (l) { l[0].removeEventListener(l[1], l[2], l[3]); });
      if (watcher) watcher.disconnect();
    }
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
    return (ENGINE.replace("__LAND_FINE__", land_bits(topo, FINE)).replace("__FINE__", str(FINE))
            .replace("__LAND__", land_bits(topo)).replace("__POINTS__", str(POINTS)))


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
