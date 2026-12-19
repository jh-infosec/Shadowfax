// The frequency core (v1.42; drawn to the profile's detail and made light on
// the computer in v1.42.1), the mark from the JHinfosec profile drawn live: a
// machine of metal rings with segmented cables running out of it, and in the
// middle an orb made of rows of signal, dots on a tilted sphere that jitter
// and pulse like a frequency. Data runs along the cables as green packets; an
// alert sends a packet in, in its severity's colour, and a wave of that colour
// runs down through the orb. Plain script, no library, the same file in the
// dashboard and the desktop app; it puts `ShadowfaxCore` on window.
//
//   const stop = ShadowfaxCore.start(canvas, { speed: 1, cables: 22, labels: ["AGENTS WATCHED"] });
//   stop.pulse("critical");    // a real alert, in its colour
//
// Options:
//   speed     how lively it is (1 is the sign-in's pace)
//   fps       frames a second at most (30; the sidebar's draws 20)
//   cables    how many cables run out of it (0 for none)
//   reach     how far they run, in core radii; 0 means to the canvas edge
//   labels    words set round the rim, read clockwise (none on a small core)
//   calm      packets stay green, so a warm one only ever means a real alert
//   interactive  the orb's rows lift toward the pointer, a click sends a ping
//   anchor    an element marking where the core sits and how big it is, when
//             the canvas itself is bigger (the whole sign-in screen)
//   stars     specks in the dark around it
//   under     a second canvas, the same size and place, just behind this one:
//             what doesn't move is drawn there once, so a frame only clears
//             and draws what moves (without it, each frame copies it across)
//
// Light on the computer: everything that doesn't move (the cables, the
// housing, the labels, the stars) is drawn once into a layer of its own and
// only drawn again when the size changes; the rings that turn are pictures
// drawn once and turned. Each frame then draws only the orb, the packets and
// the lights, at most `fps` times a second, and nothing at all while the
// canvas is off screen or the window is hidden. With reduced motion asked for
// (Windows: Animation effects off) it doesn't freeze, it goes calmer: 60% of
// the pace, 20 frames a second and fewer packets.
(function (root) {
  "use strict";
  var TAU = Math.PI * 2;
  var GREEN = "#2fd18a", MINT = "#7dffc0", PALE = "#e6fff3", SOFT = "#9fffd0", DEEP = "#178a56";
  var LEVEL = { critical: "#ef4a52", high: "#f0964a", medium: "#e8c14a", low: "#5bb6d6", info: "#90969d" };
  var ROWS = 20;
  // The profile's colours down the orb: green at the top pole, mint, white
  // across the upper middle, mint, green, and deep green toward the bottom.
  var ROW_COLOUR = [GREEN, GREEN, SOFT, SOFT, SOFT, SOFT, PALE, PALE, PALE, PALE,
                    SOFT, SOFT, SOFT, GREEN, GREEN, DEEP, DEEP, DEEP, DEEP, DEEP];
  var TILT = 0.2;                                   // radians; the rows bow like latitudes seen from a little below

  function rgb(hex) {
    var n = parseInt(hex.slice(1), 16);
    return [n >> 16, (n >> 8) & 255, n & 255];
  }
  function mix(a, b, t) {
    return [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t];
  }
  function css(c, a) {
    return "rgba(" + (c[0] | 0) + "," + (c[1] | 0) + "," + (c[2] | 0) + "," + Math.max(0, Math.min(1, a)).toFixed(3) + ")";
  }
  // A steady pseudo-random number for (i, j): the same each frame, so the
  // cables and the jitter don't shimmer.
  function hash(i, j) {
    var h = Math.sin(i * 127.1 + j * 311.7) * 43758.5453;
    return h - Math.floor(h);
  }
  function layer(w, h) {
    var c = document.createElement("canvas");
    c.width = Math.max(1, Math.ceil(w)); c.height = Math.max(1, Math.ceil(h));
    return c;
  }
  function roundRect(g, x, y, w, h, r) {
    r = Math.min(r, w / 2, h / 2);
    g.beginPath();
    g.moveTo(x + r, y); g.lineTo(x + w - r, y); g.quadraticCurveTo(x + w, y, x + w, y + r);
    g.lineTo(x + w, y + h - r); g.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
    g.lineTo(x + r, y + h); g.quadraticCurveTo(x, y + h, x, y + h - r);
    g.lineTo(x, y + r); g.quadraticCurveTo(x, y, x + r, y); g.closePath();
  }

  function start(canvas, opts) {
    opts = opts || {};
    var ctx = canvas.getContext("2d");
    if (!ctx) return function () {};
    var pace = opts.speed == null ? 1 : opts.speed;
    var fps = opts.fps || 30;
    var nCables = opts.cables == null ? 22 : opts.cables;
    var reach = opts.reach || 0;
    var labels = opts.labels || [];
    var nStars = opts.stars == null ? 40 : opts.stars;
    var calmer = typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
    var packetEvery = 520 / pace;
    if (calmer) { pace = pace * 0.6; packetEvery = packetEvery * 1.8; fps = Math.min(fps, 20); }
    var anchor = opts.anchor || null, under = opts.under || null, uctx = under ? under.getContext("2d") : null;
    var W = 0, H = 0, R = 0, cx = 0, cy = 0, dpr = 1, raf = 0, alive = true, last = 0, drawn = 0, clock = 0, sent = 0;
    var cables = [], nodes = [], packets = [], waves = [], pings = [], blips = [];
    var pointer = null, excite = 0, frames = 0, shown = true, dirty = [], marks = [];
    var still = null, band = null, scale = null, box = null, glows = {};

    // The cables: each leaves the rim at its own angle and bends a little as
    // it runs out, some in pairs. Fixed at the start, so the picture holds.
    for (var c = 0; c < nCables; c++) {
      var base = (c + 0.5) / nCables * TAU + (hash(c, 1) - 0.5) * 0.18;
      cables.push({ a: base, bend: (hash(c, 2) - 0.5) * 0.55, w: 0.05 + hash(c, 3) * 0.035,
                    lit: hash(c, 5) < 0.45, twin: hash(c, 6) < 0.3 });
    }
    // Boxes on the rim where the ring is bolted to the housing.
    for (var n = 0; n < 8; n++) nodes.push({ a: (n + 0.25) / 8 * TAU, alert: 0, colour: GREEN, phase: hash(n, 13) * TAU });

    function size() {
      var box2 = canvas.getBoundingClientRect();
      W = Math.max(1, box2.width); H = Math.max(1, box2.height);
      // A canvas the size of the screen is drawn at no more than one and a
      // half pixels to each, which is sharp and a good deal lighter.
      dpr = Math.min(W * H > 1200000 ? 1.5 : 2, root.devicePixelRatio || 1);
      canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
      if (uctx) { under.width = canvas.width; under.height = canvas.height; }
      if (anchor) {
        var a = anchor.getBoundingClientRect();
        cx = a.left - box2.left + a.width / 2; cy = a.top - box2.top + a.height / 2;
        R = Math.max(20, Math.min(a.width, a.height) * 0.42);
      } else {
        cx = W / 2; cy = H / 2;
        // Room for the labels and a stretch of cable inside the canvas.
        R = Math.min(W, H) * (labels.length ? 0.36 : 0.40);
      }
      // Not laid out yet (or hidden): nothing to draw until it has a size.
      if (R < 12) { still = band = scale = box = null; dirty = []; return; }
      build();
    }
    function far() {
      // To the furthest corner, so the cables run off the canvas.
      return Math.max(Math.hypot(cx, cy), Math.hypot(W - cx, cy), Math.hypot(cx, H - cy), Math.hypot(W - cx, H - cy));
    }
    function cableLength() { return reach ? R * reach : far() - R; }
    // A point along cable k, t from 0 (the rim) to 1 (its far end).
    function along(k, t, length) {
      var cb = cables[k], ang = cb.a + cb.bend * Math.pow(t, 1.4), r = R * 1.02 + t * length;
      return [cx + Math.cos(ang) * r, cy + Math.sin(ang) * r];
    }
    function glow(colour) {
      // A soft round light, drawn once for each colour and stamped after.
      if (glows[colour]) return glows[colour];
      var s = 64, g = layer(s, s).getContext("2d"), col = rgb(colour);
      var gr = g.createRadialGradient(s / 2, s / 2, 0, s / 2, s / 2, s / 2);
      gr.addColorStop(0, css(mix(col, [255, 255, 255], 0.55), 1)); gr.addColorStop(0.18, css(col, 0.85));
      gr.addColorStop(0.45, css(col, 0.25)); gr.addColorStop(1, css(col, 0));
      g.fillStyle = gr; g.fillRect(0, 0, s, s);
      glows[colour] = g.canvas;
      return g.canvas;
    }
    function stamp(colour, x, y, r, alpha) {
      marks.push([x - r - 2, y - r - 2, r * 2 + 4, r * 2 + 4]);
      ctx.globalAlpha = alpha == null ? 1 : alpha;
      ctx.drawImage(glow(colour), x - r, y - r, r * 2, r * 2);
      ctx.globalAlpha = 1;
    }

    // ---- The layer that doesn't move, drawn when the size changes. ----
    function build() {
      still = layer(W * dpr, H * dpr);
      var g = still.getContext("2d");
      g.setTransform(dpr, 0, 0, dpr, 0, 0);
      for (var s = 0; s < nStars; s++) {
        g.fillStyle = css(rgb(MINT), 0.1 + 0.3 * hash(s, 9));
        g.beginPath(); g.arc(hash(s, 7) * W, hash(s, 8) * H, 0.6 + hash(s, 10), 0, TAU); g.fill();
      }
      var length = cableLength();
      for (var k = 0; k < cables.length; k++) drawCable(g, k, length);
      // The cables go into the dark the further they run.
      if (cables.length) {
        var fade = g.createRadialGradient(cx, cy, R * 1.5, cx, cy, Math.max(R * 1.6, R + length));
        fade.addColorStop(0, "rgba(4,6,6,0)"); fade.addColorStop(1, "rgba(4,6,6,0.6)");
        g.fillStyle = fade; g.fillRect(0, 0, W, H);
        for (var k2 = 0; k2 < cables.length; k2++) drawCollar(g, k2, length);
      }
      drawHousing(g);
      drawLabels(g);
      band = drawBand();
      scale = drawScale();
      box = drawBox();
      if (uctx) { uctx.setTransform(1, 0, 0, 1, 0, 0); uctx.clearRect(0, 0, under.width, under.height); uctx.drawImage(still, 0, 0); still = null; }
    }

    function drawCable(g, k, length) {
      var cb = cables[k], w = Math.max(4, R * cb.w);
      var offs = cb.twin ? [-w * 0.6, w * 0.6] : [0];
      for (var o = 0; o < offs.length; o++) {
        var ww = cb.twin ? w * 0.72 : w;
        // Points along it, spaced evenly by distance, for the blocks.
        var pts = [], steps = 160;
        for (var i = 0; i <= steps; i++) {
          var p = along(k, i / steps, length), q = along(k, Math.min(1, i / steps + 0.004), length);
          var ang = Math.atan2(q[1] - p[1], q[0] - p[0]);
          pts.push([p[0] - Math.sin(ang) * offs[o], p[1] + Math.cos(ang) * offs[o], ang]);
        }
        // A dark channel under it, then the blocks: brushed metal, lit from
        // the top, a bolt in the corner, and on a live cable a green seam.
        g.lineCap = "round"; g.lineJoin = "round";
        g.strokeStyle = "#050606"; g.lineWidth = ww + 3;
        g.beginPath();
        for (var j = 0; j < pts.length; j++) { if (j) g.lineTo(pts[j][0], pts[j][1]); else g.moveTo(pts[j][0], pts[j][1]); }
        g.stroke();
        var metal = g.createLinearGradient(0, -ww / 2, 0, ww / 2);
        metal.addColorStop(0, "#484d52"); metal.addColorStop(0.3, "#2b2f32"); metal.addColorStop(0.7, "#191b1d");
        metal.addColorStop(1, "#08090a");
        var blockLen = ww * 1.55, gap = Math.max(1.2, ww * 0.1), travelled = 0, next = R * 0.12 + hash(k, o + 20) * blockLen;
        for (var b = 1; b < pts.length; b++) {
          var dx = pts[b][0] - pts[b - 1][0], dy = pts[b][1] - pts[b - 1][1], d = Math.hypot(dx, dy);
          travelled += d;
          while (travelled >= next) {
            var f = (travelled - next) / (d || 1), x = pts[b][0] - dx * f, y = pts[b][1] - dy * f;
            var idx = Math.round(next / (blockLen + gap));
            g.save(); g.translate(x, y); g.rotate(pts[b][2]);
            roundRect(g, -blockLen / 2, -ww / 2, blockLen, ww, ww * 0.16);
            g.fillStyle = metal; g.fill();
            g.strokeStyle = "rgba(0,0,0,0.65)"; g.lineWidth = 1; g.stroke();
            g.fillStyle = "rgba(255,255,255,0.06)"; g.fillRect(-blockLen / 2 + 2, -ww / 2 + 1, blockLen - 4, Math.max(1, ww * 0.1));
            g.fillStyle = "#5e666c";
            g.beginPath(); g.arc(blockLen / 2 - ww * 0.2, -ww / 2 + ww * 0.22, Math.max(0.7, ww * 0.06), 0, TAU); g.fill();
            if (cb.lit && hash(idx, k * 7 + o) < 0.55) {
              g.strokeStyle = "rgba(47,209,138,0.55)"; g.lineWidth = Math.max(1, ww * 0.07); g.lineCap = "butt";
              g.beginPath(); g.moveTo(-blockLen * 0.35, ww * 0.06); g.lineTo(blockLen * 0.3, -ww * 0.04); g.stroke();
            }
            g.restore();
            next += blockLen + gap;
          }
        }
      }
    }
    // Where each cable plugs in: a collar of three bands, a green light in it.
    function drawCollar(g, k, length) {
      var cb = cables[k], w = Math.max(4, R * cb.w) * (cb.twin ? 1.9 : 1);
      var t0 = R * (0.05 + hash(k, 11) * 0.09) / length, p = along(k, t0, length), q = along(k, t0 + 0.01, length);
      var ang = Math.atan2(q[1] - p[1], q[0] - p[0]), cw = w * 1.35, cl = w * 1.5;
      g.save(); g.translate(p[0], p[1]); g.rotate(ang);
      var metal = g.createLinearGradient(-cl / 2, -cw / 2, cl / 2, cw / 2);
      metal.addColorStop(0, "#676e75"); metal.addColorStop(0.4, "#222426"); metal.addColorStop(0.6, "#464b50"); metal.addColorStop(1, "#0d0e0e");
      roundRect(g, -cl / 2, -cw / 2, cl, cw, w * 0.22);
      g.fillStyle = metal; g.fill();
      g.strokeStyle = "rgba(159,255,208,0.45)"; g.lineWidth = 1; g.stroke();
      g.strokeStyle = "#0a0b0c"; g.lineWidth = Math.max(1, w * 0.12);
      for (var i = -1; i <= 1; i++) { g.beginPath(); g.moveTo(i * cl * 0.24, -cw / 2 + 2); g.lineTo(i * cl * 0.24, cw / 2 - 2); g.stroke(); }
      if (hash(k, 12) < 0.7) {
        g.drawImage(glow(GREEN), cl * 0.05 - w * 0.4, cw * 0.15 - w * 0.4, w * 0.8, w * 0.8);
      }
      g.restore();
    }

    function drawHousing(g) {
      // A green glow round the housing, the housing in dark metal, the stems
      // the boxes stand on, and the well the orb sits in with a faint grid.
      var halo = g.createRadialGradient(cx, cy, R * 0.9, cx, cy, R * 1.4);
      halo.addColorStop(0, "rgba(47,209,138,0.13)"); halo.addColorStop(1, "rgba(47,209,138,0)");
      g.fillStyle = halo; g.beginPath(); g.arc(cx, cy, R * 1.4, 0, TAU); g.fill();
      var body = g.createRadialGradient(cx - R * 0.3, cy - R * 0.35, R * 0.2, cx, cy, R * 1.02);
      body.addColorStop(0, "#1a1e20"); body.addColorStop(0.85, "#0d0f10"); body.addColorStop(1, "#070808");
      g.fillStyle = body; g.beginPath(); g.arc(cx, cy, R * 1.0, 0, TAU); g.fill();
      g.lineWidth = Math.max(1, R * 0.012); g.strokeStyle = "#3c4043"; g.stroke();
      g.lineWidth = 1; g.strokeStyle = "rgba(159,255,208,0.14)";
      g.beginPath(); g.arc(cx, cy, R * 1.035, 0, TAU); g.stroke();
      for (var i = 0; i < nodes.length; i++) {
        var a = nodes[i].a;
        g.strokeStyle = "rgba(111,118,125,0.6)"; g.lineWidth = Math.max(1, R * 0.012);
        g.beginPath(); g.moveTo(cx + Math.cos(a) * R * 0.84, cy + Math.sin(a) * R * 0.84);
        g.lineTo(cx + Math.cos(a) * R * 0.99, cy + Math.sin(a) * R * 0.99); g.stroke();
      }
      g.fillStyle = "#030404"; g.beginPath(); g.arc(cx, cy, R * 0.82, 0, TAU); g.fill();
      var well = g.createRadialGradient(cx, cy - R * 0.1, 0, cx, cy, R * 0.82);
      well.addColorStop(0, "rgba(47,209,138,0.07)"); well.addColorStop(0.7, "rgba(47,209,138,0.02)"); well.addColorStop(1, "rgba(0,0,0,0.6)");
      g.fillStyle = well; g.fill();
      g.strokeStyle = "#25292c"; g.lineWidth = 1; g.stroke();
      if (R >= 60) {
        var step = R * 0.045;
        g.fillStyle = "rgba(159,255,208,0.08)";
        g.beginPath();
        for (var x = -R * 0.78; x <= R * 0.78; x += step) {
          for (var y = -R * 0.78; y <= R * 0.78; y += step) {
            if (x * x + y * y > R * R * 0.6) continue;
            g.moveTo(cx + x + 0.6, cy + y); g.arc(cx + x, cy + y, 0.6, 0, TAU);
          }
        }
        g.fill();
      }
    }

    // The segmented band, a picture drawn once and turned each frame.
    function drawBand() {
      var s = R * 2, c2 = layer(s * dpr, s * dpr), g = c2.getContext("2d");
      g.setTransform(dpr, 0, 0, dpr, 0, 0); g.translate(R, R);
      var segs = 36, r1 = R * 0.845, r2 = R * 0.955, gap = 0.014;
      for (var i = 0; i < segs; i++) {
        var a0 = i / segs * TAU + gap, a1 = (i + 1) / segs * TAU - gap, am = (a0 + a1) / 2;
        g.beginPath(); g.arc(0, 0, r2, a0, a1); g.arc(0, 0, r1, a1, a0, true); g.closePath();
        var metal = g.createLinearGradient(Math.cos(am) * r2, Math.sin(am) * r2, Math.cos(am) * r1, Math.sin(am) * r1);
        metal.addColorStop(0, i % 9 === 0 ? "#3a4044" : "#2c3134"); metal.addColorStop(0.45, "#1c1f21"); metal.addColorStop(1, "#0e1011");
        g.fillStyle = metal; g.fill();
        g.strokeStyle = "rgba(0,0,0,0.7)"; g.lineWidth = 1; g.stroke();
        g.strokeStyle = "rgba(255,255,255,0.07)";
        g.beginPath(); g.arc(0, 0, r2 - 1, a0 + 0.004, a1 - 0.004); g.stroke();
        var rm = (r1 + r2) / 2, tw = Math.max(1.2, R * 0.012), tl = R * 0.026;
        g.save(); g.rotate(am); g.fillStyle = "rgba(47,209,138,0.85)";
        g.fillRect(rm - tl / 2, -tw / 2, tl, tw); g.restore();
      }
      return c2;
    }
    // The fine scale round the well, turning the other way.
    function drawScale() {
      var s = R * 1.7, c2 = layer(s * dpr, s * dpr), g = c2.getContext("2d");
      g.setTransform(dpr, 0, 0, dpr, 0, 0); g.translate(s / 2, s / 2);
      var ticks = R < 60 ? 60 : 160;
      for (var t = 0; t < ticks; t++) {
        var a = t / ticks * TAU, long = t % 5 === 0, ra = R * 0.815, rb = R * (long ? 0.77 : 0.795);
        g.strokeStyle = long ? "rgba(207,255,232,0.42)" : "rgba(191,214,205,0.2)";
        g.lineWidth = long ? 1.2 : 1;
        g.beginPath(); g.moveTo(Math.cos(a) * ra, Math.sin(a) * ra); g.lineTo(Math.cos(a) * rb, Math.sin(a) * rb); g.stroke();
      }
      // A run of bold marks, like the profile's.
      for (var b = 0; b < 9; b++) {
        var ab = -0.55 + b * 0.035;
        g.strokeStyle = "rgba(230,255,243,0.55)"; g.lineWidth = Math.max(1.2, R * 0.01);
        g.beginPath(); g.moveTo(Math.cos(ab) * R * 0.815, Math.sin(ab) * R * 0.815);
        g.lineTo(Math.cos(ab) * R * 0.755, Math.sin(ab) * R * 0.755); g.stroke();
      }
      return c2;
    }
    // One box, drawn once, stamped on the rim eight times.
    function drawBox() {
      var bs = Math.max(6, R * 0.1), s = bs * 1.4, c2 = layer(s * dpr, s * dpr), g = c2.getContext("2d");
      g.setTransform(dpr, 0, 0, dpr, 0, 0); g.translate(s / 2, s / 2);
      var metal = g.createLinearGradient(-bs / 2, -bs / 2, bs / 2, bs / 2);
      metal.addColorStop(0, "#676e75"); metal.addColorStop(0.4, "#222426"); metal.addColorStop(0.6, "#464b50"); metal.addColorStop(1, "#0d0e0e");
      roundRect(g, -bs / 2, -bs / 2, bs, bs, bs * 0.2);
      g.fillStyle = metal; g.fill();
      g.strokeStyle = "rgba(159,255,208,0.5)"; g.lineWidth = 1; g.stroke();
      roundRect(g, -bs * 0.27, -bs * 0.27, bs * 0.54, bs * 0.54, bs * 0.1);
      g.fillStyle = "#060607"; g.fill();
      return c2;
    }

    // Words round the rim, each letter turned to the circle.
    function drawLabels(g) {
      if (!labels.length || R < 90) return;
      var size2 = Math.max(9, R * 0.045), r = R * 1.16;
      g.font = "500 " + size2.toFixed(1) + 'px "JetBrains Mono", ui-monospace, Consolas, monospace';
      g.fillStyle = "rgba(159,255,208,0.7)"; g.textAlign = "center"; g.textBaseline = "middle";
      var spots = [-1.05, 2.55, 0.95, -2.3];
      for (var l = 0; l < labels.length && l < spots.length; l++) {
        var text = labels[l], per = size2 * 1.05 / r, a = spots[l] - per * (text.length - 1) / 2;
        for (var i = 0; i < text.length; i++, a += per) {
          g.save(); g.translate(cx + Math.cos(a) * r, cy + Math.sin(a) * r); g.rotate(a + Math.PI / 2);
          g.fillText(text[i], 0, 0); g.restore();
        }
      }
    }

    // ---- What moves, each frame. ----
    function send(colour, inward) {
      if (!cables.length) return;
      var k = (Math.random() * cables.length) | 0;
      packets.push({ k: k, t: inward ? 1 : 0, dir: inward ? -1 : 1, colour: colour,
                     speed: (inward ? 0.55 : 0.28 + Math.random() * 0.2) * Math.max(0.6, pace), big: inward });
    }
    function drawPackets(length) {
      for (var j = packets.length - 1; j >= 0; j--) {
        var pk = packets[j];
        if (pk.t < -0.02 || pk.t > 1.02) { packets.splice(j, 1); continue; }
        var p = along(pk.k, Math.max(0, Math.min(1, pk.t)), length);
        stamp(pk.colour, p[0], p[1], Math.max(6, R * (pk.big ? 0.13 : 0.08)));
      }
    }
    function drawTurning() {
      if (band) {
        var s = R * 2;
        ctx.save(); ctx.translate(cx, cy); ctx.rotate(clock * 0.05);
        ctx.drawImage(band, -s / 2, -s / 2, s, s); ctx.restore();
      }
      if (scale) {
        var s2 = R * 1.7;
        ctx.save(); ctx.translate(cx, cy); ctx.rotate(-clock * 0.08);
        ctx.drawImage(scale, -s2 / 2, -s2 / 2, s2, s2); ctx.restore();
      }
    }
    function drawNodes(dt) {
      var bs = Math.max(6, R * 0.1), s = bs * 1.4;
      for (var i = 0; i < nodes.length; i++) {
        var nd = nodes[i], x = cx + Math.cos(nd.a) * R, y = cy + Math.sin(nd.a) * R;
        nd.alert = Math.max(0, nd.alert - dt / 5000);
        ctx.save(); ctx.translate(x, y); ctx.rotate(nd.a);
        ctx.drawImage(box, -s / 2, -s / 2, s, s); ctx.restore();
        var on = nd.alert > 0 ? nd.colour : GREEN;
        var level = nd.alert > 0 ? 1 : 0.45 + 0.4 * Math.sin(clock * 1.7 + nd.phase);
        stamp(on, x, y, bs * (nd.alert > 0 ? 0.55 : 0.32), level);
      }
    }
    // A bright arc running round the band, the segments under it lit.
    function drawRunner() {
      var head = clock * 0.55 * Math.max(0.5, pace), len = 0.75, r = R * 0.985;
      ctx.lineCap = "butt";
      ctx.strokeStyle = "rgba(125,255,192,0.10)"; ctx.lineWidth = R * 0.11;
      ctx.beginPath(); ctx.arc(cx, cy, R * 0.9, head - len * 0.6, head); ctx.stroke();
      for (var i = 0; i < 12; i++) {
        var a0 = head - len + len * i / 12, a1 = head - len + len * (i + 1) / 12;
        ctx.strokeStyle = css(rgb(MINT), 0.06 + 0.75 * Math.pow(i / 12, 2));
        ctx.lineWidth = Math.max(1.5, R * 0.016);
        ctx.beginPath(); ctx.arc(cx, cy, r, a0, a1); ctx.stroke();
      }
      stamp(MINT, cx + Math.cos(head) * r, cy + Math.sin(head) * r, Math.max(5, R * 0.06));
    }

    // The orb: rows of dots at the latitudes of a sphere tipped a little
    // toward you, so each row bows; the dots sit at even longitudes, so they
    // bunch toward the edge, and the sphere turns slowly. Each row jitters
    // like a signal and pulses on its own beat; under the jitter a dim dot
    // marks where each point rests. The lower rows are rougher and knitted
    // into a mesh. Glowing blips run along the rows.
    var rowCols = ROW_COLOUR.map(rgb), ghost = rgb("#313538");
    function orbRows() {
      var r0 = R * 0.7, spin = clock * 0.035 * Math.max(0.5, pace), rows = [];
      var ct = Math.cos(TILT), st = Math.sin(TILT);
      for (var j = 0; j < ROWS; j++) {
        var f = j / (ROWS - 1), lat = (80 - f * 160) * Math.PI / 180;
        var cl = Math.cos(lat), sl = Math.sin(lat);
        var count = Math.max(8, Math.round(34 * cl));
        // Its beat: a spike that rises and dies away, every 2 to 4.5 seconds.
        var period = 1.9 + hash(j, 3) * 2.6, ph = (clock * Math.max(0.5, pace) / period + hash(j, 4)) % 1;
        var beat = 0.35 + 0.65 * Math.exp(-(ph - 0.4) * (ph - 0.4) / 0.012);
        var rough = R * (f < 0.65 ? 0.022 + 0.014 * Math.abs(Math.sin(lat * 2)) : 0.034);
        var pts = [];
        for (var k = 0; k < count; k++) {
          var u = ((k + 0.5) / count + spin) % 1, lon = (u - 0.5) * Math.PI;
          var x = cx + r0 * cl * Math.sin(lon);
          var y0 = cy - r0 * (sl * ct + cl * Math.cos(lon) * st);
          var zz = (hash(k, j * 13 + 1) * 2 - 1) * (k % 2 ? 1 : -1);
          if (f > 0.65 && hash(k, j * 13 + 2) < 0.18) zz *= 2.4;     // the odd spike, low down
          var y = y0 + zz * rough * beat * Math.sin(Math.PI * u)
                     + Math.sin(lon * 3 + clock * 0.9 + j) * R * 0.008
                     + Math.sin(lon * 7 - clock * 1.3 + j * 2.1) * R * 0.006 * beat;
          if (pointer) {
            var pdx = x - pointer[0], pdy = y0 - pointer[1];
            y -= Math.exp(-(pdx * pdx + pdy * pdy) / (R * R * 0.04)) * excite * R * 0.07;
          }
          pts.push({ x: x, y: y, y0: y0, u: u, k: k });
        }
        pts.sort(function (a, b) { return a.u - b.u; });
        rows.push({ f: f, pts: pts });
      }
      return rows;
    }
    function drawOrb() {
      var rows = orbRows(), dot = Math.max(0.9, R * 0.0085), small = R < 60;
      ctx.save();
      ctx.beginPath(); ctx.arc(cx, cy, R * 0.76, 0, TAU); ctx.clip();
      for (var j = 0; j < rows.length; j++) {
        var row = rows[j], f = row.f, colour = rowCols[j], pts = row.pts, i;
        // A wave from pulse(): it runs down through the rows in its colour.
        var boost = 0;
        for (var w = 0; w < waves.length; w++) {
          var d = f - waves[w].t * 1.3 + 0.15, hit = Math.exp(-d * d / 0.012);
          if (hit > boost) { boost = hit; colour = mix(rowCols[j], waves[w].colour, hit * 0.9); }
        }
        var lineA = 0.3 + 0.12 * (1 - Math.abs(f - 0.4) * 2) + 0.3 * boost;
        if (!small) {
          ctx.fillStyle = css(ghost, 0.5);
          ctx.beginPath();
          for (i = 0; i < pts.length; i++) { ctx.moveTo(pts[i].x + dot * 0.7, pts[i].y0); ctx.arc(pts[i].x, pts[i].y0, dot * 0.7, 0, TAU); }
          ctx.fill();
        }
        ctx.strokeStyle = css(colour, lineA); ctx.lineWidth = Math.max(0.7, R * 0.0045); ctx.lineJoin = "round";
        ctx.beginPath();
        for (i = 0; i < pts.length; i++) { if (i) ctx.lineTo(pts[i].x, pts[i].y); else ctx.moveTo(pts[i].x, pts[i].y); }
        ctx.stroke();
        if (j > 0 && f > 0.62 && !small) {
          var up = rows[j - 1].pts;
          ctx.strokeStyle = css(colour, 0.28); ctx.lineWidth = Math.max(0.6, R * 0.0035);
          ctx.beginPath();
          for (i = 0; i < pts.length; i++) {
            if (hash(pts[i].k, j * 7 + 5) < 0.5) continue;
            var o2 = up[Math.min(up.length - 1, Math.round(pts[i].u * up.length - 0.5))];
            if (!o2) continue;
            ctx.moveTo(pts[i].x, pts[i].y); ctx.lineTo(o2.x, o2.y);
          }
          ctx.stroke();
        }
        ctx.fillStyle = css(colour, 0.8 + 0.2 * boost);
        ctx.beginPath();
        var rr = dot * (1 + boost * 0.6) * (f < 0.6 ? 1 : 0.85);
        for (i = 0; i < pts.length; i++) {
          var edge = Math.sin(Math.PI * pts[i].u);
          if (edge < 0.08) continue;
          ctx.moveTo(pts[i].x + rr, pts[i].y); ctx.arc(pts[i].x, pts[i].y, rr, 0, TAU);
        }
        ctx.fill();
      }
      if (!small) drawBlips(rows);
      ctx.restore();
    }
    function drawBlips(rows) {
      while (blips.length < 4) blips.push({ j: 2 + ((Math.random() * (ROWS - 6)) | 0), t: -Math.random(), dur: 2 + Math.random() * 2 });
      for (var b = blips.length - 1; b >= 0; b--) {
        var bl = blips[b], pts = rows[bl.j].pts;
        if (bl.t > 1.2) { blips.splice(b, 1); continue; }
        if (bl.t < 0) continue;
        var from = Math.max(0, bl.t - 0.14), to = Math.min(1, bl.t);
        ctx.beginPath();
        var started = false;
        for (var i = 0; i < pts.length; i++) {
          if (pts[i].u < from || pts[i].u > to) continue;
          if (started) ctx.lineTo(pts[i].x, pts[i].y); else { ctx.moveTo(pts[i].x, pts[i].y); started = true; }
        }
        if (!started) continue;
        ctx.lineCap = "round";
        ctx.strokeStyle = "rgba(125,255,192,0.12)"; ctx.lineWidth = R * 0.045; ctx.stroke();
        ctx.strokeStyle = "rgba(159,255,208,0.35)"; ctx.lineWidth = R * 0.016; ctx.stroke();
      }
    }

    function drawPings(dt) {
      for (var i = pings.length - 1; i >= 0; i--) {
        var pg = pings[i]; pg.t += dt / 1200;
        if (pg.t >= 1) { pings.splice(i, 1); continue; }
        ctx.strokeStyle = css(pg.colour, 0.8 * (1 - pg.t)); ctx.lineWidth = Math.max(1, R * 0.012);
        ctx.beginPath(); ctx.arc(cx, cy, R * (0.2 + pg.t * 0.6), 0, TAU); ctx.stroke();
      }
    }

    function frame(now) {
      if (!alive) return;
      raf = root.requestAnimationFrame(frame);
      // Nothing to draw off screen or in a hidden window, and never more
      // than `fps` times a second.
      if (!shown || !box || (typeof document !== "undefined" && document.hidden)) { last = now; return; }
      if (drawn && now - drawn < 1000 / fps - 2) return;
      drawn = now;
      var dt = last ? Math.min(100, now - last) : 16;
      last = now;
      clock += dt / 1000 * (0.6 + 0.4 * pace);
      excite += ((pointer ? 1 : 0) - excite) * Math.min(1, dt / 250);
      frames += 1;
      canvas.dataset.frames = String(frames);
      canvas.dataset.excite = excite.toFixed(2);
      if (now - sent > packetEvery) { sent = now; send(opts.calm ? GREEN : (Math.random() < 0.8 ? GREEN : MINT), false); }
      for (var p = 0; p < packets.length; p++) packets[p].t += packets[p].dir * packets[p].speed * dt / 1000;
      for (var w = waves.length - 1; w >= 0; w--) { waves[w].t += dt / 1800; if (waves[w].t > 1) waves.splice(w, 1); }
      for (var b = 0; b < blips.length; b++) blips[b].t += dt / 1000 / blips[b].dur;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      if (uctx) {
        // Only where something was drawn last time: the core and the packets.
        for (var dI = 0; dI < dirty.length; dI++) ctx.clearRect(dirty[dI][0], dirty[dI][1], dirty[dI][2], dirty[dI][3]);
      } else {
        ctx.setTransform(1, 0, 0, 1, 0, 0);
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        if (still) ctx.drawImage(still, 0, 0);
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      }
      marks = [[cx - R * 1.15, cy - R * 1.15, R * 2.3, R * 2.3]];
      drawPackets(cableLength());
      drawTurning();
      drawRunner();
      drawNodes(dt);
      drawOrb();
      drawPings(dt);
      dirty = marks;
    }

    var listeners = [];
    function on(target, type, fn, options) { target.addEventListener(type, fn, options); listeners.push([target, type, fn, options]); }
    if (opts.interactive) {
      canvas.style.cursor = "crosshair";
      on(canvas, "pointermove", function (e) {
        var bx = canvas.getBoundingClientRect(), x = e.clientX - bx.left, y = e.clientY - bx.top;
        pointer = Math.hypot(x - cx, y - cy) < R * 0.8 ? [x, y] : null;
      });
      on(canvas, "pointerleave", function () { pointer = null; });
      on(canvas, "click", function (e) {
        var bx = canvas.getBoundingClientRect();
        if (Math.hypot(e.clientX - bx.left - cx, e.clientY - bx.top - cy) > R * 1.05) return;
        pings.push({ t: 0, colour: rgb(MINT) });
        waves.push({ t: 0, colour: rgb(MINT) });
        send(MINT, true);
        canvas.dataset.pings = String(Number(canvas.dataset.pings || 0) + 1);
      });
    }

    size();
    on(root, "resize", size);
    // The anchor can move without the window changing (fonts loading, the
    // card changing height): measure again when it does.
    var watcher = typeof ResizeObserver === "function" ? new ResizeObserver(size) : null;
    if (watcher) { watcher.observe(canvas); if (anchor) watcher.observe(anchor); }
    // Off screen (the sidebar scrolled away), it stops drawing.
    var seen = typeof IntersectionObserver === "function"
      ? new IntersectionObserver(function (entries) { shown = entries[entries.length - 1].isIntersecting; }) : null;
    if (seen) seen.observe(canvas);
    raf = root.requestAnimationFrame(frame);
    function stop() {
      alive = false;
      root.cancelAnimationFrame(raf);
      listeners.forEach(function (l) { l[0].removeEventListener(l[1], l[2], l[3]); });
      if (watcher) watcher.disconnect();
      if (seen) seen.disconnect();
      still = band = scale = box = null; glows = {};
    }
    // A real alert: a packet comes in along a cable, a box on the rim lights,
    // and a wave runs down through the orb, all in the severity's colour.
    stop.pulse = function (level) {
      if (!alive) return;
      var colour = LEVEL[level] || LEVEL.info;
      send(colour, true);
      waves.push({ t: 0, colour: rgb(colour) });
      pings.push({ t: 0, colour: rgb(colour) });
      var nd = nodes[(Math.random() * nodes.length) | 0];
      nd.alert = 1; nd.colour = colour;
    };
    return stop;
  }

  root.ShadowfaxCore = { start: start, rows: ROWS };
})(typeof window !== "undefined" ? window : this);
