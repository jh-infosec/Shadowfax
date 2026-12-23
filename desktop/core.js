// The frequency core (v1.42; drawn to the profile's detail and made light on
// the computer in v1.42.1), the mark from the JHinfosec profile drawn live: a
// machine of metal rings with segmented cables running out of it, and in the
// middle an orb made of twenty rows of signal. Since v1.54 the rows move exactly
// as they do on the profile (ROW_DATA, its own keyframes), and signals do what
// they do there: one comes in along a cable, its plug lights and jolts, light
// runs both ways round the rim, a spark jumps the gap, and the orb is stirred
// where it lands, with an echo running on through the rows. An alert is a
// signal in its severity's colour, with a wave of it down through the orb. Plain script, no library, the same file in the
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
//   calm      fewer signals, for a small core
//   interactive  the orb's rows lift toward the pointer, a click sends a signal in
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
// drawn once and turned. Each frame then draws only the orb, the signals and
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
  // The profile's drawing is measured from the middle of the orb, with the
  // boxes on the rim at 127; one of those units is R / 127 here.
  var UNIT = 127, KEYS = 8;
  // How a signal goes, in shares of its time (the profile's own timing).
  var LANDS = 0.56, SPARKS = 0.605, SETTLED = 0.735;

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

  // A value read off keyframes: at(t, [t0, v0, t1, v1, ...]).
  function at(t, keys) {
    if (t <= keys[0]) return keys[1];
    for (var i = 2; i < keys.length; i += 2) {
      if (t <= keys[i]) return keys[i - 1] + (keys[i + 1] - keys[i - 1]) * (t - keys[i - 2]) / (keys[i] - keys[i - 2]);
    }
    return keys[keys.length - 1];
  }
  var DIGITS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_";
  function numbers(text) {
    var out = [];
    for (var i = 0; i < text.length; i += 2) out.push((DIGITS.indexOf(text[i]) * 64 + DIGITS.indexOf(text[i + 1]) - 2048) / 10);
    return out;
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
    var lanes = Math.min(opts.calm ? 3 : 6, nCables);
    if (calmer) { pace = pace * 0.6; lanes = Math.ceil(lanes / 2); fps = Math.min(fps, 20); }
    var anchor = opts.anchor || null, under = opts.under || null, uctx = under ? under.getContext("2d") : null;
    var W = 0, H = 0, R = 0, cx = 0, cy = 0, dpr = 1, raf = 0, alive = true, last = 0, drawn = 0, clock = 0, U = 1;
    var cables = [], nodes = [], collars = [], signals = [], waves = [], pings = [];
    var pointer = null, excite = 0, frames = 0, shown = true, dirty = [], marks = [];
    var orb = ROW_DATA.map(function (r, j) {
      return { dur: r[0], n: r[1], keys: numbers(r[2]), rest: numbers(r[3]), colour: rgb(ROW_COLOUR[j]) };
    });
    var still = null, band = null, scale = null, box = null, glows = {};

    // The cables: each leaves the rim at its own angle and bends a little as
    // it runs out, some in pairs. Fixed at the start, so the picture holds.
    for (var c = 0; c < nCables; c++) {
      var base = (c + 0.5) / nCables * TAU + (hash(c, 1) - 0.5) * 0.18;
      cables.push({ a: base, bend: (hash(c, 2) - 0.5) * 0.55, w: 0.05 + hash(c, 3) * 0.035,
                    lit: hash(c, 5) < 0.45, twin: hash(c, 6) < 0.3 });
    }
    // Boxes on the rim where the ring is bolted to the housing.
    for (var n = 0; n < 8; n++) nodes.push({ a: (n + 0.5) / 8 * TAU, alert: 0, colour: GREEN, phase: hash(n, 13) * TAU });
    // Signals, each lane with its own stretch of the rim and its own time.
    for (var l0 = 0; l0 < lanes; l0++) {
      var t0 = 4.25 + hash(l0, 31) * 1.4;
      signals.push({ lane: l0, k: pick(l0), T: t0, born: -hash(l0, 32) * t0, colour: null });
    }
    function pick(lane) {
      var share = nCables / lanes;
      return Math.min(nCables - 1, Math.floor(lane * share + Math.random() * share));
    }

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
      U = R / UNIT;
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
      collars = [];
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
      collars[k] = { t: t0, x: p[0], y: p[1], ang: ang, w: cw, l: cl, a: Math.atan2(p[1] - cy, p[0] - cx) };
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
      g.fillStyle = "#030404"; g.beginPath(); g.arc(cx, cy, R * 0.775, 0, TAU); g.fill();
      var well = g.createRadialGradient(cx, cy - R * 0.1, 0, cx, cy, R * 0.82);
      well.addColorStop(0, "rgba(47,209,138,0.05)"); well.addColorStop(0.75, "rgba(47,209,138,0)"); well.addColorStop(1, "rgba(47,209,138,0)");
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
      // Where each dot of the orb rests, faint, under the ones that move.
      g.fillStyle = "rgba(49,53,56,0.35)";
      g.beginPath();
      for (var j = 0; j < orb.length; j++) {
        for (var q = 0; q < orb[j].rest.length; q += 2) {
          var gx = cx + orb[j].rest[q] * U, gy = cy + orb[j].rest[q + 1] * U;
          g.moveTo(gx + Math.max(0.5, U * 0.5), gy); g.arc(gx, gy, Math.max(0.5, U * 0.5), 0, TAU);
        }
      }
      g.fill();
    }

    // The segmented band, a picture drawn once and turned each frame.
    function drawBand() {
      var s = R * 2, c2 = layer(s * dpr, s * dpr), g = c2.getContext("2d");
      g.setTransform(dpr, 0, 0, dpr, 0, 0); g.translate(R, R);
      var segs = 24, r1 = 100.5 * U, r2 = 107.5 * U, gap = 1.5 / 104;
      var metal = g.createLinearGradient(-r2, -r2, r2, r2);
      metal.addColorStop(0, "#676e75"); metal.addColorStop(0.4, "#2b2e30"); metal.addColorStop(0.6, "#464b50"); metal.addColorStop(1, "#17191a");
      g.fillStyle = "#111213"; g.beginPath(); g.arc(0, 0, r2 + U, 0, TAU); g.arc(0, 0, r1 - U, TAU, 0, true); g.fill();
      for (var i = 0; i < segs; i++) {
        var a0 = i / segs * TAU + gap, a1 = (i + 1) / segs * TAU - gap;
        g.beginPath(); g.arc(0, 0, r2, a0, a1); g.arc(0, 0, r1, a1, a0, true); g.closePath();
        g.fillStyle = metal; g.fill();
      }
      g.strokeStyle = "rgba(125,255,192,0.7)"; g.lineWidth = Math.max(1, 1.2 * U);
      for (var t = 0; t < 48; t++) {
        g.beginPath(); g.arc(0, 0, 104 * U, t / 48 * TAU, t / 48 * TAU + 2 / 104); g.stroke();
      }
      return c2;
    }
    // The fine scale round the well, turning the other way.
    function drawScale() {
      var s = R * 1.7, c2 = layer(s * dpr, s * dpr), g = c2.getContext("2d");
      g.setTransform(dpr, 0, 0, dpr, 0, 0); g.translate(s / 2, s / 2);
      var ticks = R < 60 ? 60 : 180;
      for (var t = 0; t < ticks; t++) {
        var a = t / ticks * TAU, long = t % 6 === 0, ra = 88 * U, rb = (long ? 94 : 91) * U;
        g.strokeStyle = "rgba(159,255,208,0.45)"; g.lineWidth = Math.max(0.6, 0.7 * U);
        g.beginPath(); g.moveTo(Math.cos(a) * ra, Math.sin(a) * ra); g.lineTo(Math.cos(a) * rb, Math.sin(a) * rb); g.stroke();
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
    // A signal of its own, outside the lanes: an alert, or a click. It starts
    // part of the way in, so it lands within a second.
    function send(colour, k) {
      if (!cables.length) return;
      var T = 3.6;
      signals.push({ lane: -1, k: k == null ? (Math.random() * cables.length) | 0 : k, T: T, born: clock - T * 0.3, colour: colour });
    }
    // Where each signal has got to; a lane starts its next, a sent one ends.
    function moveSignals() {
      for (var i = signals.length - 1; i >= 0; i--) {
        var s = signals[i];
        s.p = (clock - s.born) / s.T;
        if (s.p >= 1) {
          if (s.lane < 0) { signals.splice(i, 1); continue; }
          s.born = clock; s.p = 0; s.k = pick(s.lane);
        }
        // Where it lands on the orb: just inside its edge, on its own side.
        var col = collars[s.k];
        s.ex = cx + Math.cos(col.a) * 69 * U; s.ey = cy + Math.sin(col.a) * 69 * U;
        s.glow = s.colour || MINT; s.hot = s.colour ? mix(rgb(s.colour), [255, 255, 255], 0.45) : [242, 255, 248];
      }
    }
    // The comet: a bright head and a tail along the cable behind it.
    function drawComets(length) {
      for (var i = 0; i < signals.length; i++) {
        var s = signals[i];
        if (s.p >= LANDS) continue;
        var end = collars[s.k].t, t = 1 + (end - 1) * s.p / LANDS, tail = 62 * U / length;
        var line = [], n, lo = [1e9, 1e9], hi = [-1e9, -1e9];
        for (n = 0; n <= 10; n++) {
          var q = along(s.k, Math.min(1.05, t + tail * n / 10), length); line.push(q);
          lo = [Math.min(lo[0], q[0]), Math.min(lo[1], q[1])]; hi = [Math.max(hi[0], q[0]), Math.max(hi[1], q[1])];
        }
        ctx.lineCap = "butt";
        for (n = 0; n < 10; n++) {
          var left = 1 - n / 10;
          ctx.strokeStyle = css(mix(rgb(s.glow), s.hot, left * left), 0.95 * left * left);
          ctx.lineWidth = Math.max(0.8, 4.4 * U * left);
          ctx.beginPath(); ctx.moveTo(line[n][0], line[n][1]); ctx.lineTo(line[n + 1][0], line[n + 1][1]); ctx.stroke();
        }
        marks.push([lo[0] - 6 * U - 3, lo[1] - 6 * U - 3, hi[0] - lo[0] + 12 * U + 6, hi[1] - lo[1] + 12 * U + 6]);
        stamp(s.glow, line[0][0], line[0][1], Math.max(4, 8 * U), 0.9);
        ctx.fillStyle = css(s.hot, 1);
        ctx.beginPath(); ctx.arc(line[0][0], line[0][1], Math.max(1.2, 3 * U), 0, TAU); ctx.fill();
      }
    }
    // It lands: the plug lights and jolts, light runs both ways round the rim,
    // the band and the scale light there, and the nearest box with them.
    function drawLandings() {
      for (var i = 0; i < signals.length; i++) {
        var s = signals[i], p = s.p;
        if (p < LANDS || p > SETTLED) continue;
        var col = collars[s.k], glowing = rgb(s.glow), a = col.a;
        var lit = at(p, [0.56, 0, 0.57, 1, 0.61, 0.7, 0.72, 0]);
        if (lit > 0) {
          ctx.save(); ctx.translate(col.x, col.y); ctx.rotate(col.ang);
          ctx.translate(at(p, [0.56, 0, 0.57, -3, 0.61, 1, 0.72, 0]) * U, 0); ctx.globalAlpha = lit;
          roundRect(ctx, -col.l * 0.62, -col.w * 0.62, col.l * 1.24, col.w * 1.24, 3 * U);
          ctx.fillStyle = css(glowing, 0.35); ctx.fill();
          ctx.strokeStyle = css(s.hot, 1); ctx.lineWidth = Math.max(0.8, 1.2 * U); ctx.stroke();
          ctx.fillStyle = css(s.hot, 1);
          ctx.fillRect(-col.l * 0.28, -col.w * 0.69, Math.max(1, 2 * U), col.w * 1.38);
          ctx.fillRect(col.l * 0.12, -col.w * 0.69, Math.max(1, 2 * U), col.w * 1.38);
          ctx.restore(); ctx.globalAlpha = 1;
        }
        var run = at(p, [0.56, 0.01, 0.575, 0.12, 0.62, 0.34, 0.69, 0.42]);
        var runs = at(p, [0.56, 0, 0.575, 1, 0.62, 0.7, 0.69, 0]);
        if (runs > 0) {
          ctx.lineCap = "round";
          ctx.beginPath(); ctx.arc(cx, cy, 126 * U, a - run, a + run);
          ctx.strokeStyle = css(glowing, 0.3 * runs); ctx.lineWidth = Math.max(2, 6 * U); ctx.stroke();
          ctx.strokeStyle = css(s.hot, runs); ctx.lineWidth = Math.max(0.9, 1.4 * U); ctx.stroke();
        }
        var ring = at(p, [0.575, 0, 0.62, 1, 0.69, 0]);
        if (ring > 0) {
          ctx.lineCap = "butt"; ctx.strokeStyle = css(mix(glowing, s.hot, 0.3), 0.6 * ring); ctx.lineWidth = 7 * U;
          for (var b = -1; b <= 1; b++) {
            ctx.beginPath(); ctx.arc(cx, cy, 104 * U, a + b * 0.096 - 0.034, a + b * 0.096 + 0.034); ctx.stroke();
          }
          ctx.strokeStyle = css(s.hot, ring); ctx.lineWidth = Math.max(0.8, U);
          ctx.beginPath();
          for (var m = -5; m <= 5; m++) {
            var am = a + m * 0.035;
            ctx.moveTo(cx + Math.cos(am) * 88 * U, cy + Math.sin(am) * 88 * U);
            ctx.lineTo(cx + Math.cos(am) * 94 * U, cy + Math.sin(am) * 94 * U);
          }
          ctx.stroke();
          var near = nodes[((Math.round(a / TAU * 8 - 0.5) % 8) + 8) % 8].a;
          ctx.save(); ctx.translate(cx, cy); ctx.rotate(near); ctx.globalAlpha = ring;
          roundRect(ctx, 118 * U, -10 * U, 18 * U, 20 * U, 3 * U);
          ctx.fillStyle = css(glowing, 0.3); ctx.fill();
          ctx.strokeStyle = css(s.hot, 1); ctx.lineWidth = Math.max(0.8, U); ctx.stroke();
          ctx.restore(); ctx.globalAlpha = 1;
        }
        drawSpark(s, a);
      }
    }
    // The spark over the gap, from the rim to the orb: jagged, and jagged
    // differently a few times before it goes.
    function drawSpark(s, a) {
      var seen2 = at(s.p, [0.561, 0, 0.565, 1, 0.613, 1, 0.64, 0]);
      if (seen2 <= 0) return;
      var got = at(s.p, [0.561, 0.02, 0.605, 1]), shape = Math.floor(s.p * 80), nx = -Math.sin(a), ny = Math.cos(a);
      ctx.beginPath();
      for (var i = 0; i <= 10; i++) {
        var f = i / 10 * got, r = (100 - 31 * f) * U, off = i ? (hash(i, shape) - 0.5) * 9 * U : 0;
        var x = cx + Math.cos(a) * r + nx * off, y = cy + Math.sin(a) * r + ny * off;
        if (i) ctx.lineTo(x, y); else ctx.moveTo(x, y);
      }
      ctx.lineJoin = "round"; ctx.lineCap = "round";
      ctx.strokeStyle = css(rgb(s.glow), 0.35 * seen2); ctx.lineWidth = Math.max(1.6, 3 * U); ctx.stroke();
      ctx.strokeStyle = css(s.hot, 0.75 * seen2); ctx.lineWidth = Math.max(0.7, 0.7 * U); ctx.stroke();
    }
    function drawTurning() {
      if (band) {
        var s = R * 2;
        ctx.save(); ctx.translate(cx, cy); ctx.rotate(-clock * TAU / 90);
        ctx.drawImage(band, -s / 2, -s / 2, s, s); ctx.restore();
      }
      if (scale) {
        var s2 = R * 1.7;
        ctx.save(); ctx.translate(cx, cy); ctx.rotate(clock * TAU / 180);
        ctx.drawImage(scale, -s2 / 2, -s2 / 2, s2, s2); ctx.restore();
      }
    }
    function drawNodes(dt) {
      var bs = Math.max(6, R * 0.1), s = bs * 1.4;
      for (var i = 0; i < nodes.length; i++) {
        var nd = nodes[i], x = cx + Math.cos(nd.a) * R, y = cy + Math.sin(nd.a) * R;
        nd.alert = Math.max(0, nd.alert - dt / 5000);
        ctx.strokeStyle = "rgba(111,118,125,0.6)"; ctx.lineWidth = Math.max(1, 2 * U); ctx.lineCap = "butt";
        ctx.beginPath(); ctx.moveTo(cx + Math.cos(nd.a) * 96 * U, cy + Math.sin(nd.a) * 96 * U);
        ctx.lineTo(cx + Math.cos(nd.a) * 119 * U, cy + Math.sin(nd.a) * 119 * U); ctx.stroke();
        ctx.save(); ctx.translate(x, y); ctx.rotate(nd.a);
        ctx.drawImage(box, -s / 2, -s / 2, s, s); ctx.restore();
        var on = nd.alert > 0 ? nd.colour : GREEN;
        var level = nd.alert > 0 ? 1 : 0.45 + 0.4 * Math.sin(clock * 1.7 + nd.phase);
        stamp(on, x, y, bs * (nd.alert > 0 ? 0.55 : 0.32), level);
      }
    }
    // A bright arc running round outside the band, once in nine seconds.
    function drawRunner() {
      var head = clock * TAU / 9, len = 1.5, r = 116 * U;
      ctx.lineCap = "butt";
      for (var i = 0; i < 14; i++) {
        ctx.strokeStyle = css(rgb(MINT), 0.06 + 0.8 * Math.pow(i / 14, 2.4));
        ctx.lineWidth = Math.max(1, 1.6 * U);
        ctx.beginPath(); ctx.arc(cx, cy, r, head - len + len * i / 14, head - len + len * (i + 1) / 14 + 0.004); ctx.stroke();
      }
      var hx = cx + Math.cos(head) * r, hy = cy + Math.sin(head) * r;
      stamp(MINT, hx, hy, Math.max(4, 7 * U), 0.7);
      ctx.fillStyle = "#f0fff7"; ctx.beginPath(); ctx.arc(hx, hy, Math.max(1, 2 * U), 0, TAU); ctx.fill();
    }

    // The orb. Each row is read off the profile's keyframes at its own pace;
    // the dots near a landing are shaken, and those near the pointer lift.
    function orbRows() {
      var hits = signals.filter(function (s) { return s.p > SPARKS && s.p < SETTLED; }), rows = [];
      for (var j = 0; j < orb.length; j++) {
        var row = orb[j], pos = (clock / row.dur * KEYS) % KEYS, key = Math.floor(pos), part = pos - key;
        var from = key * row.n * 2, to = ((key + 1) % KEYS) * row.n * 2, pts = [];
        for (var k = 0; k < row.n; k++) {
          var x = row.keys[from + k * 2], y = row.keys[from + k * 2 + 1];
          x = cx + (x + (row.keys[to + k * 2] - x) * part) * U;
          y = cy + (y + (row.keys[to + k * 2 + 1] - y) * part) * U;
          for (var h = 0; h < hits.length; h++) {
            var d = Math.hypot(x - hits[h].ex, y - hits[h].ey) / U;
            if (d > 34) continue;
            var shake = (1 - d / 34) * at(hits[h].p, [SPARKS, 0, 0.617, 1, 0.635, 1, 0.68, 0.45, SETTLED, 0]) * 4.5 * U;
            x += Math.sin(clock * 31 + hash(k, j) * TAU) * shake * 0.5; y += Math.sin(clock * 37 + hash(j, k + 40) * TAU) * shake;
          }
          if (pointer) {
            var pdx = x - pointer[0], pdy = y - pointer[1];
            y -= Math.exp(-(pdx * pdx + pdy * pdy) / (R * R * 0.04)) * excite * R * 0.07;
          }
          pts.push([x, y]);
        }
        rows.push(pts);
      }
      return { rows: rows, hits: hits };
    }
    function drawOrb() {
      var now = orbRows(), rows = now.rows;
      ctx.save();
      ctx.beginPath(); ctx.arc(cx, cy, 97 * U, 0, TAU); ctx.clip();
      ctx.lineJoin = "round"; ctx.lineCap = "butt";
      for (var j = 0; j < rows.length; j++) {
        var pts = rows[j], f = j / (ROWS - 1), colour = orb[j].colour, i;
        // A wave from pulse(): it runs down through the rows in its colour.
        var boost = 0;
        for (var w = 0; w < waves.length; w++) {
          var d = f - waves[w].t * 1.3 + 0.15, hit = Math.exp(-d * d / 0.012);
          if (hit > boost) { boost = hit; colour = mix(orb[j].colour, waves[w].colour, hit * 0.9); }
        }
        // As bright as the profile's: most in the upper middle, less below.
        var bright = 1 - Math.min(1, Math.abs(j - 7) / (j < 7 ? 14 : 10));
        ctx.strokeStyle = css(colour, 0.21 + 0.16 * bright + 0.3 * boost); ctx.lineWidth = Math.max(0.7, 0.7 * U);
        ctx.beginPath();
        for (i = 0; i < pts.length; i++) { if (i) ctx.lineTo(pts[i][0], pts[i][1]); else ctx.moveTo(pts[i][0], pts[i][1]); }
        ctx.stroke();
        ctx.fillStyle = css(colour, 0.64 + 0.35 * bright + 0.2 * boost);
        var rr = Math.max(0.6, (0.69 + 0.15 * bright) * U) * (1 + boost * 0.6);
        ctx.beginPath();
        for (i = 0; i < pts.length; i++) { ctx.moveTo(pts[i][0] + rr, pts[i][1]); ctx.arc(pts[i][0], pts[i][1], rr, 0, TAU); }
        ctx.fill();
      }
      for (var h = 0; h < now.hits.length; h++) drawHit(now.hits[h], rows);
      ctx.restore();
    }
    // Where a signal landed: the rows there burn white in a green glow, from
    // the middle out and back, and an echo runs on across the whole orb.
    function drawHit(s, rows) {
      var glowing = rgb(s.glow), burn = at(s.p, [0.605, 0, 0.617, 1, 0.665, 0.85, 0.71, 0]);
      var wide = at(s.p, [0.605, 8, 0.637, 34, 0.66, 34, 0.71, 12]);
      var echo = at(s.p, [0.612, 20, 0.685, 175]), faint = at(s.p, [0.612, 0, 0.622, 0.5, 0.665, 0.28, 0.685, 0]);
      ctx.lineCap = "round";
      var near = [], ring = [];
      for (var j = 0; j < rows.length; j++) {
        for (var i = 1; i < rows[j].length; i++) {
          var a = rows[j][i - 1], b = rows[j][i], mx = (a[0] + b[0]) / 2, my = (a[1] + b[1]) / 2;
          var d = Math.hypot(mx - s.ex, my - s.ey) / U;
          if (d < wide) near.push([a, b, 1 - d / 36]);
          else if (Math.abs(d - echo) < 9 && hash(i, j) < 0.7) ring.push([a, b]);
        }
      }
      // Wide glow first, then the white line, so no glow covers a line.
      for (var pass = 0; pass < 2 && burn > 0; pass++) {
        for (var n = 0; n < near.length; n++) {
          var seg = near[n], force = seg[2] * burn;
          ctx.strokeStyle = pass ? css(s.hot, 0.8 * force) : css(glowing, 0.26 * force);
          ctx.lineWidth = pass ? Math.max(0.9, (0.8 + seg[2]) * U) : Math.max(2.4, (3 + 4 * seg[2]) * U);
          ctx.beginPath(); ctx.moveTo(seg[0][0], seg[0][1]); ctx.lineTo(seg[1][0], seg[1][1]); ctx.stroke();
        }
      }
      if (faint > 0 && ring.length) {
        // Drawn a little above its row, as if it ran over the top of it.
        ctx.strokeStyle = css(mix(glowing, s.hot, 0.5), faint); ctx.lineWidth = Math.max(0.8, U);
        ctx.beginPath();
        for (var r = 0; r < ring.length; r++) { ctx.moveTo(ring[r][0][0], ring[r][0][1] - 2.5 * U); ctx.lineTo(ring[r][1][0], ring[r][1][1] - 2.5 * U); }
        ctx.stroke();
      }
      var bloom = at(s.p, [0.68, 0, 0.7, 0.5, 0.73, 0]);
      if (bloom > 0) stamp(s.glow, s.ex, s.ey, 10 * U, bloom);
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
      moveSignals();
      for (var w = waves.length - 1; w >= 0; w--) { waves[w].t += dt / 1800; if (waves[w].t > 1) waves.splice(w, 1); }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      if (uctx) {
        // Only where something was drawn last time: the core and the comets.
        for (var dI = 0; dI < dirty.length; dI++) ctx.clearRect(dirty[dI][0], dirty[dI][1], dirty[dI][2], dirty[dI][3]);
      } else {
        ctx.setTransform(1, 0, 0, 1, 0, 0);
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        if (still) ctx.drawImage(still, 0, 0);
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      }
      marks = [[cx - R * 1.4, cy - R * 1.4, R * 2.8, R * 2.8]];
      drawComets(cableLength());
      drawTurning();
      drawRunner();
      drawNodes(dt);
      drawLandings();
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
        // In along the cable nearest the click, so it lands where you pointed.
        var want = Math.atan2(e.clientY - bx.top - cy, e.clientX - bx.left - cx), best = 0, gap = 9;
        for (var i = 0; i < collars.length; i++) {
          var off = Math.abs(Math.atan2(Math.sin(collars[i].a - want), Math.cos(collars[i].a - want)));
          if (off < gap) { gap = off; best = i; }
        }
        send(MINT, best);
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
    // A real alert: a signal comes in along a cable, a box on the rim lights,
    // and a wave runs down through the orb, all in the severity's colour.
    stop.pulse = function (level) {
      if (!alive) return;
      var colour = LEVEL[level] || LEVEL.info;
      send(colour);
      waves.push({ t: 0, colour: rgb(colour) });
      pings.push({ t: 0, colour: rgb(colour) });
      var nd = nodes[(Math.random() * nodes.length) | 0];
      nd.alert = 1; nd.colour = colour;
    };
    return stop;
  }

  // The rows, from the profile's drawing: seconds for one round, dots, eight
  // keyframes of x and y for each dot, and where the dots rest. Two DIGITS to
  // a number, in tenths of a unit from the middle.
  var ROW_DATA = [
    [3.39, 8, "W-K1WtKBWdJtWDK4VoJqVQK7V8JxV3KHW-K2WtKBWdJtWDK4VoJrVQK6V8JyV3KGWzKFWuJzWcK5WEJsVoK2VQJvV9KAV2K3WxKY"
     + "WvJhWbKNWEJZVpKLVPJcVBKSV1JnWyKMWuJsWbKCWEJlVpKAVPJnVAKHV2JyWzKCWtK0WcK2WEJvVoJ_VQJyV9K6V3K6WzK8WtK5"
     + "WcJzWEJ-VoJxVQK0V9K2V3KBW-K4WtK9WcJvWEK2VoJtVQK4V8J-V3KF",
     "V8K7VQKRVoKEWDKUWdKCWtKN"],
    [3.33, 8, "YoKiYgJzXtKHWuJsViJVUdKATgJrTIKcYpKdYdKAXwJxWuJwVjJgUcK5TiK3TDKGYrKYYcKDXyJkWtK4VjJkUcK0TjK6TAK4YvKH"
     + "YaKLXyJoWtK5VjJqUaJkTkKETBK8YzK1YWKeXxJvWuJqVjJxUYJTToKXTDKEYvKHYZKPXwJ_WwJXVjK6UaJkTlKITEKLYsKRYeK6"
     + "XvK4WvJiVjK0UbJuTiJ-TFKPYsKUYfK1XuK9WuJpVjJsUbJxThJvTGKU",
     "TEKaTfKWUdLEVjKsWtLJXwKwYhKP"],
    [3.39, 13, "apKiaaKgZzKvZNKSYXK6XVJiWJJvVAKQU2KET1KBS7K4ReKZRXLGaeL7aJLJa4KdZTK9YeJZXRKAWIKaV9K7T_JxSuJeSHKYRuLB"
     + "RQK-abLEaXKna9KPZUK4YUKLXRKHWJK1V7JuT-JrT4KPSJKeRhKgRKKmahK_akKGaGK3ZEKzYRKZXSK1WKJTV6JXU8KmT8KeSEKP"
     + "RUK8RCKSanKpaZKia0KnZOKPYWK8XUJpWJJxV9KHU2KBT1KCSAKCRfKbRUL8aeL7aLLEa4KcZSKBYdJfXRK9WIKVV8K6T_JySvJk"
     + "SHKXRsL7RQKzabLEaXKna9KOZVK3YUKLXQKHWJK1V7JtT-JqT5KQSJKfRhKgRKKmahL0afKSaCKFZIKjYTKPXSK2WJJgV7JkU5KW"
     + "T6KUSEKPRZKKRGKd",
     "RRLGRfLMS7LJT0LjU5MGV9M7WJL_XVLiYXLoZJM3a3LdaYLE"],
    [3.3, 18, "ciLMcFLfbqLbbGLTaTLYZpKuYvKOXoKGWeJtVPKBUJKmTEKsSMLIRVLOQXK_PzLAPWLDPKLMcfLRcULHc8L2bFLWaULUZkL6YlL3"
     + "XnKLWeJsVPK7UCK5TAKcSOLNRULLQoLYQBLZPTL7PNLRcQLpcULGc4L8bRL7ajKyZlL4YmKzXlKaWcKVVQKFUDK8T9KXSAKlRNL4"
     + "QoLXQALXPmLdPcLpcNLucQLMc4L9beKjaoKnZmL1YoKsXiKxWbKoVQKHUEKIT5KIS2KNRML2QkLOQDLeP_M0PfLucEM6c7Ltc5L6"
     + "bkKXarKeZyKUYqKjXfLBWaKtVRKmUHKdT1K2S0KIRCKhQVKxQJLoQ4M8PoM6c8MHc2L_bzLLbTL3asKba0KGYtKaXlKdWbKlVSL1"
     + "UIKiT9KYS7KcR5KRQSKsQ7LRPpLjPuMHcBMBc7LsbmLibKLMarKeZyKTYxKJXpKCWbKhVSKrUJKpTGL0S9KiR9KaQUKuPtL0PiLX"
     + "PrMBcRLncDLjbkLnbKLMahL1ZsKlYyKEXoKEWcKOVQKRUKKsTGK_SDKtRLL1QVKwPsK-PgLUPbLn",
     "PnM9QCMaQmMuRZNJSDN4T7MxUEM_VOMnWdN1XjNNYoNIZgNQaXNBbVMUc3MBcWLl"],
    [3.44, 22, "eIMZd-MYdLMmcjMpcDMWbcMAalM2ZoLyYsLYXqKxWeKbVOKhUBKuS_KwRtK_Q_LRQPM7PtMcPFMkOkMpOWN5OTNOddNKdWN5dOMi"
     + "d3MLcUM6bnLsb1LTa7L3Z1KwXpL1WcL7VQL7UFLDTALXSDLuRHM2QMM2PYM6OzMKOVMXO3MaNoMddsN2duMfddMOdGM3cqLac8LE"
     + "b8LDZ_LOYuLRXmLMWbLQVSLhULLtTELmS5LZR2LYQALjPMLqObLpO1LxNuMMO1Mue8Mke7MOd-LydULmcdLubhM1aoLyZtLlYoLl"
     + "XhLsWaLlVRLNUDL1T1L1RyLCQvLFPvLFPALXOoM6OdMhORM_OJNCeCMgdxMbdPMhcqMfcJMNbfM4aoLxZrLqYtLVXpL1WeKmVPKr"
     + "UCK_T1L2RwL7R0LUQLM1PmMRP9MbOfMjOQM_OMNHdONadHNNdGMsc_MQcQMCblLwb4LLaEKmZ6KcXrKqWdL1VPL1UEL9TCLeSKMB"
     + "RRMMQSMEPcMCP1MQOYMaN-MTNZMMdoN7dyMbdhMKdOLud5LAcSKgbKKqa1LJYtLVXlLRWbLcVTM8USMTTLMAS7LeR0LUQ8LfPFLf"
     + "OILPNdLPNbL_NzMqe2Mrd-MXdoMBdKLzcbLxblLwatLoZwLdYsLZXkLbWbLWVQLJUEL9T4LBR_LKQ-LQQ2LVPJLlOrM9OYMaOJMt"
     + "ODN5",
     "OKNOOCNCOSNDP8NXP_NsQtN_RtO7T4OSUJOuVSP8WaP4XjOwYnOuZoOpasOSb_NucyNSdWNIdsNAeAMs"],
    [2.77, 26, "fbO1fNNuetNueINtdmNidFNQcbN8blM_apMvZsMiYuMMXpL_WdLqVPLuUEM1T4M6RxM9QvMIQ3MfPPN6OrNUOFNhNgNpNGN_N6OH"
     + "N2OYf3OUezOFeqNxeYNde5NNdTN9clMxbzMfb4MOa3MCYxM9XnMBWbMCVRMCUGMFT9MPS8MdRBMqQFMzPMN2OaNANxNNNSNbN2No"
     + "MiNxMXO6fCOMfHN-f4NjekNSeMN4duMfdAMMcBMJb3MQZxMVYsMSXkMOWaMTVSMhUNMtTIMtSAMjR3MbQ3MfPCMqOPMzNcN0MwN4"
     + "MWNJMUNlMgODfRO9fONtfFNYewNGeJN7dXN5cgN2boMwauMlZuMeYoMdXhMdWaMYVRMMUGMCT5MAR_MHQzMQPzMWP2McOHMqNmNA"
     + "NRNbNCNxM_OBMvOQfeN-fPNtesNveENxdiNndBNUcZNCbjN2anMyZrMlYuMLXpLxWdLlVPLpUDLzT3M3RwM5QtMFQ2MePRN9OvNZ"
     + "OJNmNjNtNJO2N9OKN6ObeUOyeLOneOOLeKNrdyNVdLNJchN0c4MUbLLuaLLYZ6LcXqLtWcM2VQM2UFM7TBMUSIN1RWNSQdNYPeNP"
     + "OkNLO4NWNbNkN3NoMQNhLyNdfCOMfHNzf4NjekNSeMN4dvMedBMLcCMIb3MQZxMVYsMTXkMPWaMUVSMiUOMvTJMuSAMkR3MbQ2Me"
     + "PCMqOPMzNbM_MvN3MVNIMTNkMgODfcO0fcNhfZNGfFMxeXMudYN3cYNCbgN8aoMxZpMqYjMvXdM_WZMrVRMSUEM4T1LyRvM4QtME"
     + "PpMHOoMHO0MVNcN0NVNeNOO6NCONN4OZ",
     "M-OgMwOiN3OmNXOyOFPFP4PVPxPgQuPoRzPzT9QDUKQSVSQZWaQXXiQRYoQNZqQJaqQAbtPvcwPXdrPCeUOzevOpfDOcfUOJ"],
    [3.6, 29, "goPZgBPefiPbfYPFf0P5eyOUeVO2daNzckNjbTN_aKO7ZLNvYENvXCNQW0N9UpNITcNGSeNnRiO7QeO6PnOKOZO4NXO2MzONMIOY"
     + "MMP9MKPbL-PkM0Q1g1Q1foPuepQBfPPLfjOYfHOCfDNNdgNscFOKbFOJZwOrZIO0YPNHXEN6W0MQUoNBTnNvSmO5S6OrQjOEPINk"
     + "OHNnMpNNMrOHM_P4MjPQNDQBM7PqLFPafXQKfhPyfsPUfkP6gAOCfMO7eNOAdQO7bxOibCOOaON_ZQNkYXMtXFN0W0NIUrNUTvOJ"
     + "SoOBReN_QXNyO-NLOCNiNfOAN8OXNSPQMqPUMAPULnPbKkPGfuQ6foPugTP4gFOlfrOSfHOCdtOed2OYcAORbFOJagNUZbNIYRNA"
     + "XEN6W0NpUvNwTpO0SmO5RMNUQFNXPCNdOHNnO9OeNbOwN7PAMjPQLZP4LEPGL5PUgIPtgOPWgVP3gSOcfUOkenOddsOfcuOicQO6"
     + "bZNragNTZgN7YMNVXANbW0NqUwO5TkNhSZNdRMNTQ7NMPTNxOiOEOAOfNnP4MlOuM9P0LXP3L1P7LWPkgSPnh0P7gWP2gBOofLOr"
     + "eEP4drOgd5OUcWN_bvNLahNSZaNMYJNdX6O5W0NrUuNsThNZSMN6RLNSQHNaPZO3P8OiOBOgNYOtMdOoLZObLWP2LJPJLfPqgXPj"
     + "gcPNgJPBfiP8fGOvebOne0OWdSO5caNwbhNgabNdZPNmYINhX9NmW0NgUrNRTgNUSVNRRRNdQZN-PcO7OsOPO0OWN6OVMXOkLyOt"
     + "LjPBLqPdLlPthYP7gYPQgFPEevPieMPceeOle3OTe2NTdCN9bfNjaZNgZ7ORY4OWX9NjW0NdUlMlTSMgSWNURTNgQ_OeQFOvOpOM"
     + "NzOTMONvLdO1L_OvLnPEMfQ9MmQU",
     "LXPzLRQ3LwQOMIQaNLR4OFRQOtRXPnRlQPRfRJRfSURqTcRsUtS6W0SFX8SAYESAZVRtajRfbiRbckRPdFRTdnRQeZR9f0Q-fzQT"
     + "gbQ3gePu"],
    [4.55, 31, "h4RYhPR7hEQsh2QYh5Q2gwPYg6PNenPWdVPgcVPcbXPTaMPZZ8PqY4PvX5PaW0P7UpOvTdOxSQOwR5OiPjOYOhOnO7PKNhPsN4Q8"
     + "MTQMMFQlMORFMKRZLjRbKyRYhpRFhuQwi0QVhhQEgiQFfWQOebQMdyQ8dAPyc8Pzb6PzaHPhZUP9YTOkXGOdW0OgUmObTTORSDOW"
     + "RFOyQXPWPnPsOtPzO3Q7NbQTNBQnMSQrLMQkKTQiKAQxKDRFiNR0hiQ_gPRFfLROe_RAevQlePQVdZQQcyQ8cgPRcDOfbDOIZsOO"
     + "YYOWXIOPW0OKUnOjTpPSS-Q0S0Q4QtPwPwP_PDQGOJQJMsP-LGPeKKPiK9Q8K8QZJqQnJfR0gGRtg7RggLRGgQQsg3QbfZQMfEPy"
     + "eyPPeIO_dBOxbuP2aiP3ZaOzYNO_X8PIW0PeUyPiTqPVSePKRYPNQVPTPJPONzPCMpPCM9PXLrP-LVQLL2QaKvQvLGROLmRthDRU"
     + "hGRBh5QwgqQfgXQLg6Q1fQPqeVPkdXPfcbPWbcPNaXPKZOPKYGPJXAPBW0P2UqO-TfP0SVP3RKP3QBP6PBPGONPYNfPqMyQ2MKQG"
     + "LtQYLdQsLOR8L4RKKpRUi3R8iBQniRQIi6Q0guQ9fOQSeMQWdlQHc_Q6bwQBatQFa8PvZTPAYWOaXIORW0OWUkOPTNOAS5OERAOq"
     + "QbPbPyQ0P2Q7OGQGNuQgNcR1MmR0LNQkKEQcJuQpJzR8hlRGhRR6glR4g7Q_fkQmfOQSepQEe1Q4dHPscePTbuP1atOpZfOpYROq"
     + "XEOlW0OiUpOuTkPESkPWRhPbQcPbPdPiOoPvNxQ1MuP_LqP-L6Q8KpQSKdQnKOR0KHRGgSRogKRbgTRDgTQqg6QZfbQKfDPyerPT"
     + "eAP6d4P1brP5ahP5ZZO-YNP0X9PFW0PWUxPaToPQSdPIRWPLQUPSPKPPO3PHMyPJMHPcLwQ1LXQML5QbKwQwLBRMLaRo",
     "KdReKoRvK-S6KxSBL6SILwSaNFSzOXTJPXTVQVTeRgTqSuU1TyU7UxU4W0TyXDTtYPTqZcTkaxTXcJTJdLTAdvT9eLT7eySzfZSm"
     + "fnSefeScfiSTgJS3"],
    [3.43, 33, "iMT7icSninSPi8SFgwSGf_SCfTRzeiRqdeRqcsRgcRRDboQnalQdZcQXYVQIXIQ8W0QMUtQlTpQySjQ-RlR9QzRRPzRUOaRHNHRD"
     + "MTRPLiRcKhRhK0RuKCSLKjSqKmT7KfTMjESwiDStgcT1ftSyfwScfXSNeiSIeSRyelRDeUQedKQXc4QXb2QHZqQCYLQfX3REW0RK"
     + "UyR8TwRDS-RORlR9Q3QdOaQSNjQlMvR0LoR5LDRPLlS5MMSiM1SvLOT0LRTILXTZgHTcgDTOgnSzgpSfgOSRgUS0gvRMgXQyfDQy"
     + "dwQ_cyQqbmQpaFRBYzRWY2RMX6Q_W0QwUvQwTfQbS9Q7QqQ6PyQXP6QrO5Q-NWRLNeR-NcSQMkSTLhSSLFSgKsSsJjSsIaSshfTH"
     + "hsSzhjSjhpSLhyRvhPRfgERefARceMRRdNRLc7RSb2RSaHRAZQQpYLQgXBQcW0QNUlQ9TWQGSUQdRVQtQSQ-PdREP6RdORRrNJRp"
     + "MBRpLWR_KvSBJzSGJFSPJNSmJzTBi5TBiBSuiBSahkSNgxSFgES6fgRueyRie1RcdCRRcWR9biQtaeQkZXQfYPQWXEQPW0QWUsQi"
     + "TlQqSeQsRcQ_QhRBPhRHOXRGNTRJMgRVLxRiL8RsKZS4KSSQKYSnKUT2KOTIiIT8hxSyhJSqguSdgeSMgAS7fVRyeyRieWRLdqR2"
     + "cqQwblQqaiQgZaQbYKQhX8QrW0QsUuQpTmQsSiQyRZQxQJQsP9QuOFR4NPRHMXRRLtRgLdS2LTSOL5SdKiSqKbT4KbTLg8Teg4TQ"
     + "giS_gmSggLSTgUS0g-RKgeQufIQwdyQzc-QpbnQoaERDYwRaY0RQX5R1W0QxUwQxTfQaS7Q4QnQ2PvQUP4QqO3QzNVRKNiS0NkST"
     + "MqSVLkSULJShKvStJgSrIRSqhdTIhtSzhkSihuSKi7RshZRbgIRcf9RceMRRdLRMc1RWayRYaERDZQQqYLQgXBQcW0QKUjQ3TUQB"
     + "STQbRVQtQSQ-PgRGPDRiOaRwNORsMCRpLWR_KtSBJrSEJ2SMJDSkJwTB",
     "L0TfLXTzLTU7L0UDL5UOLlUdMNUpMtU-NqVAPGVNQdVXRhVeSjVkTtVoUzVqW0VqXCVpYRVmZbViapVcc8VTd7VLdcVEe2V6enUw"
     + "fPUkfbUbfwUPguU4hyThiMTN"],
    [4.09, 33, "iAV4inUmiQUWiBUFhkT_gUTvfdTmf8TWeGTNdhT7dFSlcCScb3SWZySOYdSWXOSfWISaVAScU2ScSjSPRTSQQRSaPGSgOWSwO9TH"
     + "NKTSMbTdM3TrKtTxJvU5JmUOJQUeJSUwjVU-ihUmiWUVhAUOfkULfvU1fiTkfBTVfUS-esSgdJSjcDSbarSfZIS-YMSsXPScWISb"
     + "V5SFThR-SaSGRVSRQUSdQET8PZTMOBTINOTTM3TVKBTRJvTmK1U7JhUNKkUnLXV5i3V5hUUufaUsftUahAU5gsTqhFTNhWStfWSz"
     + "doT4cmSzazTIZxTIZdShYfSTXZSEWNRiV0RxTzSSSsSZSCS_RmTPQ7T5OaSyNVT3LMSsKNT3LETgL4T-LNUKMgUnLYUtJtUygyVA"
     + "gnUyi1UZiJUEhwTzi3TbgxTSf5TXeGTNdETIc3THblSsb8STZzSOYvS7XeS4WISUVBSeU5ShTDSyR-SqQOSZPHSgO0SjMkSoMlTH"
     + "MlTgM5TsMCUBLhUNJxUPJKUdJ4UuiAV4ixUliYUViJUEhsT-gPTwfUTof2TYe9TPdeT8dKSjcGSab6SUZ_SLYdSWXNSiWIScVBSe"
     + "U3SeSiSORQSNQOSYPBSdOUSwOFTJNRTTMhTfMBTtKrTxJlU4JfUNJHUdJMUvilV1iMUoiBUYhSUMgcUCgPTwfzTgfMTSf2T7eHSu"
     + "d5Sqc2ShasSfZZSlYWSfXSSWWISVV6SMTrSGSjSPRdSXQZSgPtSzP1T8NxTCN7TOM8TWKyTcKXTtKKUAJ_UQKJUkKbV0i6V5hmUs"
     + "gfUkghUThDU5gqTrglTVgbT7f9T5dpT3cqSxbPT2aMS_ZhSdYeSUXXSKWLS1V3S9TzSTSrSYR-SpRFT5PuSzOcSzNcT5M3T4LCTH"
     + "LNTiL2TzK_UGLYUdKrUoJtUyhIV9h9Uwh_UZi7UFhkT_hiTggjTVfCTVeOTKdPTDcJTAboSqb3SWZvSRYqSEXbSBWJSTVASaU3Sd"
     + "T6SqRvSmQSSbPNSjOBSoN0SuMoTHMbTdLxTqLsU7LMUKK0UQJWUeJJUv",
     "KKVEKdVVKfVkL9VzL6WCK_WSLlWgMXWtNLX4OmXAPzXGQqXPRwXUSwXbTuXmV5XpWJXoXZXoYfXhZZXWafXSbfXLccXCe1X8fBW-"
     + "frWmghWZh2WKgmW4h5VrhUVchUVN"],
    [2.2, 33, "hwWxizWkjBWUk2WDheVyf_VkfBVYdXVReIV8eQUrdYUfd7ULbAUQZVUYYQUVXBUfWHURV4UBTpUCSBU3RJUKQ_UgQ4UoQ4V4OdV6"
     + "MJV8LUVLJZVXJgVpLHW3L1WIMBWTLVWjiNWzjqWnitWTi4WChAVyfHVmfJVYf9VJejV5evUndYUfc7UaavUWZHUeYNUXXQUNWJUJ"
     + "V1U5TlU9SjUKRdURRGUkQKUrOvUuNxV1LwV5L0VJL9VbKhVqLjW3LhWHKSWYKFWoirW_iyWkiZWTg-WBgdVyg2VkfbVXf-VFfEV2"
     + "eMUsdLUhbeUiaZUcZXUXYTUTXYUFWKUBV4UCTqUDSxUSR-UaQxUfQ4UoOQUpNBUxMQV8LRVLLmVcLlVrLAW3L8WIJqWaJ1WtjoX4"
     + "i7WhhhWRgVWAfhVyghVjgOVUgLVDfzUzdzUvcnUobQUla8UkZhUTYhUKXbUBWMU1V6UFU0UNT2UVSMUiQrUdPTUgOBUmMTUsMUV9"
     + "MPVPM6VdMgVsLCW3JzWKJQWbI2WxitW_hfWggUWOgzWBgbVyh3VihRVRg4VFfDV2diUxc3UwbXUjaaUcZoUPYyU9XaUCWKUCV8UI"
     + "UDUXT3UWRyUZQgUaOrUYO3UlNHUyMmVANJVTMPVeLbVrKqW3IxWLIxWcJEWsgoWrgxWdfiWMgoWAiVVxhoVhi2VPgKVDdnVBd6V1"
     + "bhU-bIUnbMUMa7UHZ5U4XfU6WHUTVDUTUJUcTFUcRKUKQ6UROaUUNaUgOPV5NpVGNgVUNAVgKEVpJPW4IWWMI0WfKbWmgjWrgxWd"
     + "hqWRhiWBiXVxhuVhgIVUfUVHdnVBc-V2cqUnbvUebLUNaCUFYhUKXUUJWHUSVFUWU0UNSrUPRLULPyUOPSUgObUqONV4O6VIMTVP"
     + "LdVcKFVpJ1W4JpWKJuWZKcWmhLWuhCWeihWTisWCi0VxhcVhfdVXeUVMe8V9dDV0dDUjcZUUbBUQa4UIYYUQXJUVWIUPVCUSTwUI"
     + "STUCRQUNQAUSPhUjPTUzOIV4NhVGM9VOKMVZKEVpJbW4K8WJLKWVKlWm",
     "JAX8JBXQI9XsItY5LaXyMEY8NqY5OMYHNMZ0O9ZFObZiPjZuRsZIT1ZHUHZ1VIYyWJZiXaZpY_a1aTa6anZKbXZ2c0YjcKYPemYp"
     + "g8YnhPYhivYchLXzgrXbgbXIffWz"],
    [2.73, 33, "hUYihZYUi2YNinYIhpXxggXcf-XNePX3dNWrdDWmcTWdbjWWb5WSZmWLYNWGXCWDW0WBU_WBTqWFSeWJRSWPPpWZOlWiOIWpNTW-"
     + "NKX5NQXBMEXTLHXmKiY1JFYWIuYqJnYtimY_kVZ6k0YlhAY0gKXif5XNdHW_eCX1etX0e1WrdyWmcuWdabWPZFWIY4WEWtWAW0WA"
     + "UoWETZWGRyWNQMWVQDWXPrWcPAWjPiWkOSWyLpXPKyXfJMY4HkYZJaYSKyYOL3Yaj_ZIhfYVg2Xzg8Xqe_XUfDXOgqXUgJXIfTX4"
     + "eyWxckWfarWRa3WMYtWGX_WDXGWEW0WEUjWFTGWISOWKS3WMR2WSQSWYPlWgNFW_LcXJL3XVJcXsK5XyL-XpLlY0LuYBMIYIhFYe"
     + "hJYRhIYDh0X-hFXrh2XfgAXOfUXBeUWzdAWlcIWcbRWVaPWOZWWKYSWGXDWDW0WDUqWDToWFSlWIRcWOQdWVPOWeO4WqNKW_MaXB"
     + "LwXOLwXWLeXiK_X-KoYCKFYXJYYxhhYlhhYWhrYKi2YAhNXtgZXbfwXMeoX6dvWvdOWncXWebfWWapWQZcWKYMWGXBWDW0WCUwWC"
     + "TmWFScWJRTWPQ7WXP6WgOPWoNZWzN4X7MnXGLuXXLAXnKhY1JrYOJaYgJ-YqiRYwjXYvj9YahEY0gZXkfbXReDX7eZX4eiW_drWq"
     + "dTWjcQWaaaWPZKWJYAWEW-WBW0WBUpWDTcWGSAWMQmWTQIWWPhWcOwWlOyWpNtX1LxXOLAXdJ-X-IoYNJtYOKhYRKkYfj0Z3hjYW"
     + "gnY7giXwfwXdfoXTgOXQfnXDezX1eIWtcgWfbCWTaIWNZ8WIY8WEXDWDW0WDUnWETTWHSTWKRoWNQmWUPzWbPAWjNRW-MBXELaXR"
     + "KWXkKYXuLNXwL7Y8L6YLLJYXhIYfhMYRhKYDh2X-hDXrg_Xfg9XOfTXBeUWzdCWmcKWcbSWVaPWOZVWKYSWGXDWDW0WDUqWDToWF"
     + "SkWIRbWOQcWVPOWeO6WqNLW_MbXBLxXOLuXXLcXjK-X-KmYDKFYXJbYw",
     "JzZ6KpZBM6Z5LvZVLnZxMGaBM4aoMdbBOBa-PIb2QYazS1aZSuaoTlbCUtbHW0blXKc2YSbcZXbNaWb8a-aWbwaRdLageEaXffaf"
     + "h8amh8aGhAZshOZYgUYzgTYi"],
    [1.89, 31, "hFaZi3aehfaHhia9gjZif5Z6eaYxdiYhd0YYcyYic1YcavYUZpYQYJY7X6XzW0X-UyXwTjY7SHYORAYSPuYfP0YjOxYaOBYkNaYu"
     + "N3Z3LOZhKXa4KJaJJmajKkaagpaNgna8haaGi4aHgtZmg9ZTe_Z4dMYZcyYXcOYUbYYPb3YZZsYSYRYFXEYBW0XzU-XtTnY3SgY8"
     + "RIYOPgYlOyYlOCYrNdYxNyYmN9Z1M6ZRLbZiK2aPJYaoKIaleoZZenZNhOaBhWa5i0a9iJaCfOZDdjYhcfYQasXub2YBayYVZoYQ"
     + "YwYhXPYWW0X_UwXzU7XlTNXhRPYKPyYdOTYxMSZTN5Z6NdYtNEZ0OOYeMtZFKFaKJyaeIHbZgBa7gPZ_gBZlg8Zch5ZrgcZdfkZK"
     + "f1Z8dDYdb-YKbIYHaCY7ZVYEYbYNXGYGW0YHUoYCTuXzSpY2RmY9QmYHO-YkNnY_N6Z6M9ZNMUZGMnZCL-ZZLwZjL1aEJfb0hMac"
     + "g_aEgEZmgKZggDZYfpZMfiZKeqZ4ddYmcgYbbNYKaHYAZRYBYLY8XDYBW0YGUoYBTfYBSaYCRlY9QeYKPSYZOUYkNAZ5MLZJM8ZN"
     + "LfZbLjZfLnZmL3aDKraXjLbPg_aEfwZffZZOeGYsfJZBg3ZRf8ZBeyZFdNYtb9YEaBY7YyXuXzXpXFYDW0YJUhYOTDYaSUYGRvY4"
     + "QxYCQhY4P5YWMrZCM6ZOKaZvKGa4M2ZYM0ZhMNZjMpZkitbCi9aghwaNfdZQeaYzexZ3eFYqekZ2euZEdIYqcBYgagYMYwXsY3Xu"
     + "X5XxW0XzUhYOTJYVSFYPR0YXQoYGQZY7P9YVOTYeMpZ9KYZwKaZzKKa9KWaEMVZfMLZwhVafiAaghhaIggZogBZXf5Z6eOYteKYv"
     + "dcYmcyYic9YfaiYNZTYDYIY6X5XxW0Y0UqY8TeYBSGYPR6YUQOYRPSYZOwYaONYgN2Z4MBZMLLZiKJa9KbaCKvaHK-aT",
     "LgaSLdanMHarM8bLLbcBMMcNMzciNxcrPjcEQmcERlcMSrcHTed4UldXW0dRXIdgYPd7ZEcOaKcQb9c6cFcBd_cnewccfocSgZcG"
     + "fybNfyaxgLamg9aN"],
    [2.1, 29, "hOcqfSbTegaue_b0f1b3gHbsetbFe3b3bxa4akZha8ZqZKZxYjahXHaLW0aLUyZeU2ZRStZlRga1PZb0OyasNzb3ObaPOVaINRao"
     + "MZbHKCcgKlcWKecqi2dCgIbyfsbZe6aXemavewb5ezbJeWbLcTaRbOaBZkZSZDZqYMa3XIaOW0aaUsZzTmZvTBZNRoZwQQaMOtav"
     + "NWbLNwaoNTatOIaKMrb7LmboKdcbJ-dChOcphrcrgSbvefaqeQajddaLeqbDe3b3dRb6bjaRZ-ZhZ5ZgY0ZUXHaJW0aKUhaZTda8"
     + "S-ZcRzZmREZkO-aqNzb3MibWMybANmadNCawNFayKpcUKecpgicPjHdghDcKgfbxdRaAc-Z-dQaOdZaleLbjc7amavaYYkZFXrZB"
     + "X4ZdW0a4UWb6TSaRSIaRSRZKReZQQ6a3OTalLacBMHbZLsbhOEaLN-aXMcbSLKcPg7c3g-cLhxckhVcQeqaxe4accCZgdAaVcuak"
     + "cWb3bIavZFZrY8ZhWvZ1W0ZsUnaDTIajR_anRnZxQyZyR5ZOOsaVNOb6LgbvL2c8Mob9MkbFO9aYLvc3fmbrfmbegzcBgQbpg6bf"
     + "efaxdRaPcvaLc8aDb-afaoaRZjaPYHZyX4ZeW0ZjUwZmTWaLSNaLR9aWQaaEQ5a4P7aLOLaYMVbQM4bZLRbvM3bdMabTMGbrepbH"
     + "fKbOfxbcgRbqgyc7f5bBeDascEZwbsa0bQaDaoaSa1amYPa9XBa0W0ZMUzZbTlZxSNaLQlauQJaSPTaVPoZwOhaLNPawM4baKZcO"
     + "LYbvLac1NDbHfybzftbifIbFf-bZfkbSfTbPeVb1d2aQcCaFb4ZyabaFZaaFYVaJXEa9W0ZoUvZoTvZhSXa9RKaLQ4adPFafO-aQ"
     + "OGabNzabMVbKLqbhL7c9LEcEM4bz",
     "MabwNMbmN1cOM_cyLlegN9eLNzeaQ5dJRIczRudaSie3TJfrUlfFW0fJX4dlX-dDZ9dfaMdzcTfVd4eke3eadRc-dXcMebccfTcj"
     + "hqdrhHd4"],
    [2.54, 26, "fBdffjdufldreDcfd5bvdvcvdZd5blb_acbaZqbiZ0c6XxcLWZbRVWa-UBc2SscQS6brRNbeQTbpOxcfNddKOKcPOUc6MfdYL_e9"
     + "Medqfhe4fgdseUcqe9cceXd5drcrcgcGbhbxarbsa9cCZ1c8XfbQWZbQVPbyUCb-T9bpSEbgRFbnPocVOtcjOwcBOIcRN9dCMhdW"
     + "MhdbN9dPfueFdncKeScpfWdiehdDdQcTc1bfbcbsbkcyaDcIYTa-XfbQWec8VOcAUFbqTWb4SJbYQGc-PkcZQ6bYOzc9NYd3Mcde"
     + "MjdVO7cQNMdEdUcEe_dJfudzfVdidycdc3bHcmcLdFdZa-c2ZJawYlbZXtc9WgcUVRbgUfaXT9bpRDdAQ_c5QvbMPkbvOCcqMYdu"
     + "NPc-P3bcMqdUKyfEfCdgfadofYdheKcldNc7dpcpdMcvboc2aibhZsblY-c1XucBWabVVUbAUDbzSxcGS6bsRHblQNbvP0caNsd7"
     + "ODcVOCcLMmdTMCd-Mgdofhe4ffdreVcre9cceXd5drcqcgcGbibyarbsa8cBZ1c7XfbRWZbQVPbyUCb-T9bpSEbgRFboPpcVOuci"
     + "OwcCOHcRN9dBMidWMhdbN8dPfje5eCcfeccxfFdVeWd5dRcUcFbsbibybWcha8cBYabDXhbWWdc0VPc1UGbpTPbISFbfQVciPrcS"
     + "PtbnOrcGNeczMqdSMpdQNlckNBdNdDc0ezdIg1e4fddpdxcbbrb5cmcLdSdna_c2ZCanYkbXXucDWhcbVRbgUiaLT9bpR5dMQ_c5"
     + "R0bEPobrO9ctMLe3NPc-PMbNMqdUKhfT",
     "NKdZNodYM-euMsfqOweSQ2e3PxfZQggARxfvTIfBUSejVPgFWgh1XgfEYaefZ_fgbIg2cHfscSehcddseZfAfjfYecdueNdH"],
    [2.71, 22, "dreye4f4e4f7d0e9bxdKbwe1bIeFa0dfYpdDXfcuWddTVNe1UHdETKcxS6dTQwdyPqePPbdxPYdXOJeiNefQN_fAd_f7eMfNdpeq"
     + "cVdZcKdpcCePb7d-ZxdVYjczXjd8Wfd_VPdaUNcuTEdBS1ddQleDQ1e8Q3dMP7e1Nyf7Nvf7O9e-eKfWeSfUd6e1cXdbcreSc9eL"
     + "b2drZndBYhctXudqWfdzVSd0UMcxTAdJRsdxQheJQZdPQ1dOOZehN_f2O2ezOVecebfpdqeoctdld7eIcweXc0e9audcZecxYvdS"
     + "Xxe3WcdMVScxUJd6T5dYRkeBR5diQmd8PUe4OUemOBerOHehOmeJe_gHcDczcgdXdwfDdKf2c7eIa3cKZRcYZWe_X-eGWYcYVVcT"
     + "ULc-SceoRXeaS6c6QvcxOmezO1fIO3e_PbdDPAdrdGeJcXdKdpepdrf7dAesbOdIa1cGaIeBZOeiXjd9WYcdVUceU7dwSaerSOcx"
     + "RvcQQ1e7OqetOCf5P0dwPfd9NRfpdIeKdheddqeqdWekcce9bJdCatdaaIeAYzdbXjd8WaczVQdGU5e0T4daSNcyRAdZQ1e8P8eV"
     + "OqeOP6dpOJefNTfndTeXdyexd-e_dWekc5dWbOdJbHeEaCd_YsdLXhc-WaczVNdsU7dwTKcxSHd7R0dqPveIP8eVPOdjP0dwNffP"
     + "Nefa",
     "ORf1OyexOlf_OsgzQJg2RQfhS6gRT1g_U8hSVRgaWYfmXpgxZ6hPa0ggaog5bRfZcggDdpgkdRfOdIeg"],
    [2.75, 18, "d6hJcngibAeNaueVbPgYaFfzYSdeXbd-WgfsVNfXURe1TPeCR_fSQwf-QafTQeekQ3fQOwhJcagTbQeYbnfNc6gcasfUZTe7Ylec"
     + "XtfRWdfBVSeSUOeDT9ezRpfuREfNREeKQFfOOwhDPSgTbkf7cKf-cQgQbVfXaSeiZieiYyfFXtfQWbeYVUdxUEe_SrfxSFesRue5"
     + "QUfdPNgoPtfjQIf7cKg4crgocKgFazecaCeCaCftZGgDXadxWVdKVMfiT-gGTTe0SldiQxfyPwgcQKfFQPetPig4cyh3cggXbLef"
     + "b0eibFgFa9fmYXdwXde9WffdVOfMUOeCTMeLS2fMQ_fqQafSQWexP-fXP4h3cRgFc1fWbvfabdfmamfIZkenYqeqXoe_WceuVReh"
     + "UJeeTAewS4fHRHfGQnf6Q7faPWgHPbgFbzfWcJfycFg8bTfVaYeuZmeqYwf7XqfCWbeeVTeFUFexSzfYSEexRgeWQXfYPegMPqfn"
     + "Q3fWcMg6cZgMc8fzbBf0aSeia1fTZ3faXgeMWYe1VOfFU7fZTKeSSTeMR7fbQFg1QCfSQ5fNPgg6",
     "PFhFQsfFR8fpQdihRniPTafnURgOVMizWfiXXbgSYdgUa1hmb6i0bSgxbOfebzfv"],
    [2.11, 13, "aKgBagh5aUhUZJfzYKfPXVgMWJgEVBfTT_gGSoh4SNg2S4fgRFhDadgtagh5a8gcZHftYUg2XVgNWJf_V9fpT_gGT0gKSNg0RjgX"
     + "RChJagg_aohMZtfxZ9fXYigvXZgpWIfLVAfbTwgcT6g0SUflROhKR0hkalhAacgyZyg7ZRgMYfgkXRfxWIfNV8g6TygTT6f_SHgJ"
     + "RUh6RQgna-hiaZgrZxg5ZYghYbgTXLfIWIfdV4gnTzgNTCffSDgTRXg_RdgJbCiEaFg4ZtfvZegzYTfyXKf5WKgfV1hBUAfNTLfD"
     + "S0h1RYgzRjg5aih2a8fpa6gXZcgtYRfsXQfrWKggV8g2UDf8T2gBRxhERigYRagQaNgHaJgCaNhCZYgiYOffXSg3WJgNVBfXU7fd"
     + "SrgwS3gwRxf-RWga",
     "R6hoRrgySHhVSsiYU4hbVDgwWJiQXai-YRhVZGhCaHh_aVhB"],
    [2.49, 8, "YphMYghZXtgrWwhLVkgYUXhUTogoT9hnYlh6YhhgXtgvWvh6VjgvUbh5TjhATDhVYnhEYghcXugzWug-Vjh8UegjTdhdTLg_Yvhn"
     + "Yah8XyhIWtgoVjhEUegfTchjTNgrZ3iOYPgRY3hyWrgHVihVUeggTfhVTIhCY-i3YUgnY0hiWrgRVihPUdgoTjhETAhgYuhjYdhL"
     + "Xvh1Wvh4VjgtUah9Tlh0T8hpYshYYghYXsglWxhTVkgSUXhXTogoT9hn",
     "THhWTihzUaiEVjh-WviRXthnYgi3"],
    [2.2, 8, "Wvh8WxiXWbhGWEhvVphRVPhrV8i3V7h8WyhhWuhyWbhQWEiBVph5VPh_V9hrV4hhW_iEWsheWbhTWEi6VphIVPh-VAhTV1iEX1iX"
     + "WshVWchoWEhbVohcVOi9VCh1U_iXW_iEWrhGWfiTWDg_VohqVPi1VBhMV1iEWzhuWshZWdh-WDhTVohoVQhZV8hvV3huWzhoWthk"
     + "WchlWDhXVoi1VRhDV7i7V3hoWyhbWvi8WbhTWEhcVohxVRhRV8h_V4hb",
     "V5ikVRhaVoiJWDhqWdiAWuiF"]
  ];

  root.ShadowfaxCore = { start: start, rows: ROWS };
})(typeof window !== "undefined" ? window : this);
