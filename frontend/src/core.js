// The frequency core (v1.42; drawn to the profile's detail and made light on
// the computer in v1.42.1), the mark from the JHinfosec profile drawn live: a
// machine of metal rings with segmented cables running out of it, and in the
// middle an orb made of twenty rows of signal. Since v1.54 the rows move exactly
// as they do on the profile (ROW_DATA, its own keyframes), and signals do what
// they do there: one comes in along a cable, its plug lights and jolts, light
// runs both ways round the rim, a spark jumps the gap, and the orb is stirred
// where it lands, with an echo running on through the rows. An alert is a
// signal in its severity's colour, with a wave of it down through the orb.
// Since v1.55 the machine itself is a brushed metal bezel with its words
// engraved, a glass dome over the orb, and braided cables in steel ferrules. Plain script, no library, the same file in the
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
//   world     the sign-in: the machine and its room are pictures rendered in 3D
//             (scene/), laid out by the page; only what moves is drawn here,
//             with the threads and readouts in the air
//   art       {ring, dome}: addresses of those two pictures, for a small core;
//             {inside, see}, with world: the cables lit from within, and the
//             piece of the scene it shows (left, top, width, in ring radii)
//   onPlace   told where the core sits: (x, y, radius)
//   onFrame   told the time in seconds, each frame that's drawn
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
  var ORB = 0.86;     // the orb under its glass, to the profile's size
  // RUN: how much of the time before it lands a signal is on the move.
  var RUN = 0.317, LANDS = 0.56, SPARKS = 0.605, SETTLED = 0.735;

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
  // Smooth noise, and the same added up at smaller and smaller sizes: scuffs,
  // brushing, the grain of a strand.
  function noise(x, y) {
    var xi = Math.floor(x), yi = Math.floor(y), fx = x - xi, fy = y - yi;
    fx = fx * fx * (3 - 2 * fx); fy = fy * fy * (3 - 2 * fy);
    var a = hash(xi, yi), b = hash(xi + 1, yi), c = hash(xi, yi + 1), d = hash(xi + 1, yi + 1);
    return a + (b - a) * fx + (c - a) * fy + (a - b - c + d) * fx * fy;
  }
  function rough(x, y) { return noise(x, y) * 0.5 + noise(x * 2.1, y * 2.1) * 0.27 + noise(x * 4.3, y * 4.3) * 0.15 + noise(x * 8.7, y * 8.7) * 0.08; }
  function smooth(a, b, x) { var f = Math.max(0, Math.min(1, (x - a) / (b - a))); return f * f * (3 - 2 * f); }
  function bump(x, at2, wide) { var d = (x - at2) / wide; return Math.exp(-d * d); }
  // A picture worked out pixel by pixel: paint(x, y) gives [r, g, b, a].
  function shade(w, h, paint) {
    var c = layer(w, h), g = c.getContext("2d"), im = g.createImageData(c.width, c.height), d = im.data, i = 0;
    for (var y = 0; y < c.height; y++) {
      for (var x = 0; x < c.width; x++, i += 4) {
        var p = paint(x, y);
        if (p) { d[i] = p[0]; d[i + 1] = p[1]; d[i + 2] = p[2]; d[i + 3] = p[3] == null ? 255 : p[3]; }
      }
    }
    g.putImageData(im, 0, 0);
    return c;
  }
  // The one steel everything here is made of: how bright, and how much of the
  // rack's warm light is on it. Cold and a little teal, as the room is.
  function steel(l, warm, alpha) {
    l = Math.max(0, l); warm = warm || 0;
    var hot = Math.max(0, l - 0.78) * 0.9;
    return [Math.min(255, l * (182 + 46 * warm) + hot * 60), Math.min(255, l * (214 - 44 * warm) + hot * 38), Math.min(255, l * (219 - 88 * warm) + hot * 34), alpha == null ? 255 : alpha];
  }
  // Light across a round bar, v from -1 (the lit side) to 1.
  function across(v) { return 0.1 + 0.62 * bump(v, -0.38, 0.2) + 0.3 * bump(v, -0.1, 0.42) + 0.17 * bump(v, 0.86, 0.1); }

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
    var lanes = Math.min(opts.world ? 8 : opts.calm ? 3 : 6, nCables);
    if (calmer) { pace = pace * 0.6; lanes = Math.ceil(lanes / 2); fps = Math.min(fps, 20); }
    var anchor = opts.anchor || null, under = opts.under || null, uctx = under ? under.getContext("2d") : null;
    var W = 0, H = 0, R = 0, cx = 0, cy = 0, dpr = 1, raf = 0, alive = true, last = 0, drawn = 0, clock = 0, U = 1, O = 1;
    var art = {}, lamps = null, lens = null;
    var cables = [], nodes = [], collars = [], signals = [], waves = [], pings = [];
    var pointer = null, excite = 0, frames = 0, shown = true, held = false, dirty = [], marks = [];
    var orb = ROW_DATA.map(function (r, j) {
      return { dur: r[0], n: r[1], keys: numbers(r[2]), rest: numbers(r[3]), colour: mix(rgb(ROW_COLOUR[j]), [120, 246, 224], 0.42) };
    });
    var still = null, fins = null, glass = null, box = null, fibres = [], dust = [], yaw = 0, pitch = 0, bits = [], flares = null, skins = null, glows = {};

    // The cables: each leaves the rim at its own angle and bends a little as
    // it runs out, some in pairs. Fixed at the start, so the picture holds.
    for (var c = 0; c < nCables; c++) {
      var base = (c + 0.5) / nCables * TAU + (hash(c, 1) - 0.5) * 0.18;
      cables.push({ a: base, bend: (hash(c, 2) - 0.5) * 0.55, w: 0.055 + hash(c, 3) * 0.035, braid: hash(c, 4) < 0.62,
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

    // Where the canvas lies on the page. On the sign-in the whole room tilts
    // as you look round, so it's measured from what holds the room.
    function home() {
      var room = opts.world && canvas.closest ? canvas.closest("[data-room]") : null;
      return (room || canvas).getBoundingClientRect();
    }
    function size() {
      var box2 = home();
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
      drawn = 0;
      U = R / UNIT; O = U * (real() ? 0.81 : ORB);
      if (opts.onPlace) opts.onPlace(cx, cy, R);
      if (art.inside) {
        // At the canvas's own size once, so a signal only has to copy from it.
        var see = opts.art.see || [-7.4, -2.7, 11.6];
        lamps = layer(canvas.width, canvas.height);
        lamps.getContext("2d").drawImage(art.inside, (cx + see[0] * R) * dpr, (cy + see[1] * R) * dpr, see[2] * R * dpr, see[2] * R * dpr * art.inside.height / art.inside.width);
      }
      if (R < 12) { still = fins = glass = box = null; dirty = []; return; }
      build();
    }
    // Is the machine a picture? Then its parts sit where the 3D camera saw
    // them: what stands off the wall looks a little bigger.
    function real() { return opts.world || (art.ring && art.dome); }
    function far() {
      // To the furthest corner, so the cables run off the canvas.
      return Math.max(Math.hypot(cx, cy), Math.hypot(W - cx, cy), Math.hypot(cx, H - cy), Math.hypot(W - cx, H - cy));
    }
    function cableLength() { return opts.world ? R * 4.56 : reach ? R * reach : far() - R; }
    // A point along cable k, t from 0 (the rim) to 1 (its far end).
    function along(k, t, length) {
      var cb = cables[k], ang = cb.a + cb.bend * Math.pow(t, 1.4), r = R * 1.02 + t * length;
      return [cx + Math.cos(ang) * r, cy + Math.sin(ang) * r];
    }
    // How far out a signal starts: off the edge of the screen.
    function outside(length) { return opts.world ? Math.min(1.6, (far() - R) / length) : 1; }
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
      bits = [];
      if (opts.world && W > 900) drawWorld(g);
      for (var s = 0; s < nStars; s++) {
        g.fillStyle = css(rgb(MINT), 0.1 + 0.3 * hash(s, 9));
        g.beginPath(); g.arc(hash(s, 7) * W, hash(s, 8) * H, 0.6 + hash(s, 10), 0, TAU); g.fill();
      }
      var length = cableLength();
      collars = [];
      if (!opts.world) drawHalo(g);
      if (opts.world) for (var kc = 0; kc < cables.length; kc++) placeCollar(kc, length);
      else for (var k = 0; k < cables.length; k++) drawCable(g, k, length);
      if (!opts.world) for (var k2 = 0; k2 < cables.length; k2++) drawCollar(g, k2, length);
      if (!real()) { drawHousing(g); fins = drawFins(); glass = drawGlass(); }
      else if (!opts.world) g.drawImage(art.ring, cx - 1.12 * R, cy - 1.12 * R, 2.24 * R, 2.24 * R);
      drawLabels(g);
      box = drawBox();
      fibres = [drawFibres(0), drawFibres(1)];
      dust = makeDust();
      flares = drawFlares();
      if (uctx) { uctx.setTransform(1, 0, 0, 1, 0, 0); uctx.clearRect(0, 0, under.width, under.height); uctx.drawImage(still, 0, 0); still = null; }
    }

    // The cables' skins, worked out once: a braid of steel wire, an armoured
    // sleeve, a plain ferrule and a knurled plug. Drawn along each cable a
    // slice at a time.
    function makeSkins() {
      var h = 48, rope = shade(108, h, function (x, y) {
        x %= 96; var v = (y + 0.5) / h * 2 - 1, round = Math.asin(Math.max(-1, Math.min(1, v))) / (Math.PI / 2);
        // Strands laid two over, two under, long and thin like a hose's braid.
        var a = x / 16 + round * 2.1, b = x / 16 - round * 2.1, over = (Math.floor(a) + Math.floor(b)) & 1;
        var side = over ? a - Math.floor(a) : b - Math.floor(b), run = over ? b - Math.floor(b) : a - Math.floor(a);
        var high = Math.pow(Math.sin(Math.PI * side), 0.7), wires = 0.7 + 0.3 * Math.abs(Math.sin(side * Math.PI * 3));
        var dip = 0.42 + 0.58 * Math.sin(Math.PI * Math.min(1, run * 1.05));
        return steel((0.05 + 0.92 * across(v)) * (0.14 + 0.98 * high * dip) * wires * (over ? 1.1 : 0.8) * (0.86 + 0.28 * hash(x, y)));
      });
      var sleeve = shade(108, h, function (x, y) {
        x %= 96; var v = (y + 0.5) / h * 2 - 1, joint = Math.min(x, 96 - x), l = across(v) * 0.56 * (0.84 + 0.32 * noise(Math.abs(x - 48) * 0.12, y * 1.7));
        return steel(l * (joint < 3 ? 0.06 : joint < 5 ? 1.8 : joint < 8 ? 0.8 : 1));
      });
      var ferrule = shade(108, h, function (x, y) {
        x %= 96; var v = (y + 0.5) / h * 2 - 1, l = across(v) * 0.72 * (0.84 + 0.3 * noise(Math.abs(x - 48) * 0.07, y * 2.3)) * (0.94 + 0.12 * hash(x, y));
        return steel(l * (x < 3 || x > 93 ? 1.5 : 1));
      });
      var plug = shade(96, h, function (x, y) {
        var v = (y + 0.5) / h * 2 - 1, u = x / 96, l = across(v), round = Math.asin(Math.max(-1, Math.min(1, v)));
        var band = u < 0.29 || u > 0.7 || (u > 0.38 && u < 0.61), edge = Math.min(Math.abs(u - 0.29), Math.abs(u - 0.38), Math.abs(u - 0.61), Math.abs(u - 0.7));
        if (!band) return steel(l * 0.14);
        if (edge < 0.012) l *= 1.5;
        if (u > 0.38 && u < 0.61) return steel(0.05 + l * 1.12 * (0.86 + 0.28 * noise(x * 0.1, y * 2)));
        var a = x / 4.2 + round * 7, b = x / 4.2 - round * 7, fa = a - Math.floor(a), fb = b - Math.floor(b);
        return steel((0.14 + l * 1.4) * Math.max(0.16, 0.4 + 1.05 * Math.min(fa, fb, 1 - fa, 1 - fb) * 2 + 0.4 * (fa - fb)));
      });
      return { rope: rope, sleeve: sleeve, ferrule: ferrule, plug: plug };
    }
    // A skin laid along points [x, y, angle], `from` and `to` in pixels.
    function lay(g, skin, pts, from, to, width, repeat) {
      // A thin cable uses a smaller copy, so its strands blur together the way
      // they do at a distance and don't sparkle.
      if (width * dpr < 26) {
        if (!skin.thin) { var mid2 = layer(27, 12), mg = mid2.getContext("2d"); mg.imageSmoothingQuality = "high"; mg.drawImage(skin, 0, 0, 27, 12); skin.thin = layer(54, 24); skin.thin.getContext("2d").drawImage(mid2, 0, 0, 54, 24); }
        g.imageSmoothingQuality = "high";
      }
      var pic = width * dpr < 26 ? skin.thin : skin, half2 = pic === skin ? 1 : 0.5;
      var gone = 0, step = Math.max(1, Math.min(3, width * 0.16)), scale = 96 / repeat, next = from;
      for (var b = 1; b < pts.length && next < to; b++) {
        var dx = pts[b][0] - pts[b - 1][0], dy = pts[b][1] - pts[b - 1][1], d = Math.hypot(dx, dy) || 1;
        gone += d;
        while (gone >= next && next < to) {
          var f = (gone - next) / d, sx = ((next - from) * scale) % 96, sw = Math.min(step * scale + 0.6, 108 - sx);
          var flip = Math.cos(pts[b][2]) - 0.25 * Math.sin(pts[b][2]) < 0 ? -1 : 1;       // the lit side stays up
          g.save(); g.translate(pts[b][0] - dx * f, pts[b][1] - dy * f); g.rotate(pts[b][2]); g.scale(1, flip);
          g.drawImage(pic, sx * half2, 0, Math.max(0.5, sw * half2), pic.height, -0.3, -width / 2, Math.max(0.5, sw) / scale + 0.9, width);
          g.restore(); next += step;
        }
      }
    }
    function drawCable(g, k, length) {
      var cb = cables[k], w = Math.max(4, R * cb.w), offs = cb.twin ? [-w * 0.6, w * 0.6] : [0];
      if (!skins) skins = makeSkins();
      for (var o = 0; o < offs.length; o++) {
        var ww = cb.twin ? w * 0.74 : w, pts = [], steps = 260, i;
        for (i = 0; i <= steps; i++) {
          var p = along(k, i / steps, length), q = along(k, Math.min(1.01, i / steps + 0.004), length);
          var ang = Math.atan2(q[1] - p[1], q[0] - p[0]);
          pts.push([p[0] - Math.sin(ang) * offs[o], p[1] + Math.cos(ang) * offs[o], ang]);
        }
        g.lineCap = "butt"; g.lineJoin = "round";
        // Its shadow on the wall behind, soft at the edge.
        [[1.9, 0.1, 0.95], [1.4, 0.16, 0.8], [1, 0.26, 0.66]].forEach(function (s) {
          g.strokeStyle = "rgba(0,0,0," + s[1] + ")"; g.lineWidth = ww * s[0]; g.beginPath();
          for (var j = 0; j < pts.length; j++) g[j ? "lineTo" : "moveTo"](pts[j][0] + ww * s[2] * 0.7, pts[j][1] + ww * s[2]);
          g.stroke();
        });
        g.strokeStyle = "#030404"; g.lineWidth = ww + 1.6; g.beginPath();
        for (i = 0; i < pts.length; i++) g[i ? "lineTo" : "moveTo"](pts[i][0], pts[i][1]);
        g.stroke();
        var total = length * 1.15, start2 = R * 0.15;
        // Next to its plug a cable has two or three ferrules; past them the
        // braid, or armour the whole way, with a light in some of the joints.
        var parts = 2 + (hash(k, 14) < 0.4 ? 1 : 0), each = ww * (1.05 + hash(k, 15) * 0.5), at2 = start2;
        if (cb.braid) {
          lay(g, skins.rope, pts, start2 + parts * each, total, ww, ww * 2.7);
          for (i = 0; i < parts; i++, at2 += each) {
            lay(g, skins.ferrule, pts, at2, at2 + each - ww * 0.14, ww * (i ? 1.03 : 1.1), ww * 4);
          }
        } else {
          lay(g, skins.sleeve, pts, start2, total, ww, ww * 1.9);
          if (cb.lit) seams(g, pts, ww, k * 7 + o, start2);
        }
      }
    }
    function seams(g, pts, ww, seed, from) {
      var gone = 0, next = from + ww * 0.95, n = 0;
      for (var b = 1; b < pts.length; b++) {
        var d = Math.hypot(pts[b][0] - pts[b - 1][0], pts[b][1] - pts[b - 1][1]) || 1;
        for (gone += d; gone >= next; next += ww * 1.9, n++) {
          if (hash(n, seed) > 0.42) continue;
          g.save(); g.translate(pts[b][0], pts[b][1]); g.rotate(pts[b][2]);
          g.lineCap = "round"; g.strokeStyle = "rgba(60,240,180,0.25)"; g.lineWidth = Math.max(2, ww * 0.3);
          g.beginPath(); g.moveTo(-ww * 0.34, 0); g.lineTo(ww * 0.34, 0); g.stroke();
          g.strokeStyle = "rgba(170,255,225,0.95)"; g.lineWidth = Math.max(0.8, ww * 0.075); g.stroke(); g.restore();
        }
      }
    }
    // Where each cable plugs in: a knurled steel plug with a light in it.
    function placeCollar(k, length) {
      var cb = cables[k], w = Math.max(4, R * cb.w) * (cb.twin ? 2.1 : 1);
      var t0 = R * (0.135 + hash(k, 11) * 0.05) / length, p = along(k, t0, length), q = along(k, t0 + 0.01, length);
      var ang = Math.atan2(q[1] - p[1], q[0] - p[0]), cw = w * (cb.twin ? 1.2 : 1.55), cl = Math.max(w * (cb.twin ? 0.98 : 1.5), 6);
      collars[k] = { t: t0, x: p[0], y: p[1], ang: ang, w: cw, l: cl, a: Math.atan2(p[1] - cy, p[0] - cx) };
      return w;
    }
    function drawCollar(g, k, length) {
      var w = placeCollar(k, length), cb = cables[k], p = [collars[k].x, collars[k].y], ang = collars[k].ang, cw = collars[k].w, cl = collars[k].l;
      g.save(); g.translate(p[0], p[1]); g.rotate(ang);
            g.fillStyle = "rgba(0,0,0,0.55)"; roundRect(g, -cl / 2 + cw * 0.08, -cw / 2 + cw * 0.2, cl, cw, w * 0.2); g.fill();
      g.save(); roundRect(g, -cl / 2, -cw / 2, cl, cw, w * 0.17); g.clip();
      g.scale(1, Math.cos(ang) - 0.25 * Math.sin(ang) < 0 ? -1 : 1);
      g.drawImage(skins.plug, -cl / 2, -cw / 2, cl, cw); g.restore();
      roundRect(g, -cl / 2, -cw / 2, cl, cw, w * 0.17); g.strokeStyle = "rgba(0,0,0,0.7)"; g.lineWidth = 0.9; g.stroke();
      if (hash(k, 12) < 0.72) {
        g.fillStyle = "rgba(120,255,205,0.8)"; g.fillRect(-cl * 0.19, -cw * 0.24, Math.max(0.8, cl * 0.035), cw * 0.34);
        g.drawImage(glow(MINT), -cl * 0.02 - w * 0.36, cw * 0.12 - w * 0.36, w * 0.72, w * 0.72);
      }
      g.restore();
    }

    // The machine, worked out pixel by pixel in the profile's units: a wide
    // brushed bezel, silver at the top, scuffed on the left, copper on the
    // right where the rack's light falls; a recessed channel with clips; the
    // turned rings the glass sits in; and the dark well.
    function light(a) {            // how bright the bezel is at angle a, and how warm
      var d = Math.atan2(Math.sin(a), Math.cos(a));
      var l = 0.21 + 0.66 * bump(d, -1.6, 0.42) + 0.6 * bump(d, -2.28, 0.3) + 0.32 * bump(d, 0.0, 0.42) + 0.27 * bump(d, 1.5, 0.36)
            + 0.2 * bump(d, 2.75, 0.2) - 0.07 * bump(d, 2.15, 0.24) - 0.05 * bump(d, 0.85, 0.24) + 0.07 * bump(d, 3.1, 0.3) + 0.07 * bump(d, -3.1, 0.3);
      return [l, 0.92 * bump(d, 0.05, 0.6) + 0.34 * bump(d, -0.78, 0.3)];
    }
    function drawHalo(g) {
      var halo = g.createRadialGradient(cx, cy, R * 0.94, cx, cy, R * 1.9);
      halo.addColorStop(0, "rgba(44,214,176,0.66)"); halo.addColorStop(0.08, "rgba(30,160,130,0.32)"); halo.addColorStop(0.28, "rgba(22,112,92,0.15)"); halo.addColorStop(1, "rgba(20,90,80,0)");
      g.fillStyle = halo; g.beginPath(); g.arc(cx, cy, R * 1.9, 0, TAU); g.fill();
    }
    function drawHousing(g) {
      var drop = g.createRadialGradient(cx + R * 0.03, cy + R * 0.06, R * 0.92, cx + R * 0.03, cy + R * 0.06, R * 1.13);
      drop.addColorStop(0, "rgba(0,0,0,0.9)"); drop.addColorStop(1, "rgba(0,0,0,0)");
      g.fillStyle = drop; g.beginPath(); g.arc(cx, cy, R * 1.2, 0, TAU); g.fill();
      // Two hairlines of light round the outside.
      g.lineWidth = 0.8; g.strokeStyle = "rgba(90,255,200,0.4)"; g.beginPath(); g.arc(cx, cy, 131 * U, 0, TAU); g.stroke();
      g.strokeStyle = "rgba(90,255,200,0.18)"; g.beginPath(); g.arc(cx, cy, 134.5 * U, 2.1, 5.4); g.stroke();
      var px = U * dpr, size5 = Math.ceil(256 * px), mid = size5 / 2, fine = R >= 60;
      var metal2 = shade(size5, size5, function (x, y) {
        var dx = (x + 0.5 - mid) / px, dy = (y + 0.5 - mid) / px, r = Math.hypot(dx, dy);
        if (r > 127.6) return null;
        var a = Math.atan2(dy, dx), lw = light(a), l = lw[0], warm = lw[1], alpha = 255 * smooth(127.6, 127, r), i, f;
        if (r > 102.5) {
          // Brushing runs round it; a scuff takes the shine off in patches.
          if (fine) l *= 0.84 + 0.2 * noise(r * 3.1, a * 9) + 0.14 * noise(r * 9, a * 26) ;
          var scuff = fine ? rough(dx * 0.23 + 9, dy * 0.23 + 5) : 0, where = 0.6 * bump(a, -2.4, 0.34) + 0.34 * bump(a, 0.06, 0.16) + 0.16 * bump(a, -0.75, 0.2);
          var eaten = smooth(0.7 - where * 0.34, 0.84 - where * 0.26, scuff);
          if (eaten > 0) l *= 1 - eaten * (0.2 + 0.42 * noise(dx * 2.3, dy * 2.3));
          // Its edges are turned over, so they catch the light from the upper left, or lose it.
          var toward = -(dx * 0.5 + dy * 0.86) / r;
          l += toward * (0.75 * smooth(124.2, 126.6, r) - 0.55 * bump(r, 103.6, 0.9)) + 0.12 * bump(r, 123.9, 0.4);
          l *= 1 - 0.55 * bump(r, 105.4, 0.45) - 0.35 * bump(r, 122.9, 0.35);
          if (r > 126.6) l *= 0.5;
          l = Math.max(0.03, l);
          return steel(l * 1.06, warm, alpha);
        }
        if (r > 95.4) {
          // The channel: grey, in the bezel's shadow, a clip every so often.
          l = (0.1 + l * 0.42) * (0.55 + 0.45 * smooth(102.5, 99, r)) * (fine ? 0.85 + 0.3 * noise(r * 5, a * 30) : 1);
          f = a / TAU * 22; f = Math.abs(f - Math.round(f)) * TAU / 22 * r;
          if (f < 1.9 && r > 96.6 && r < 101.4) l = f > 1.3 || r < 97.2 ? 0.5 : bump(r, 99, 0.7) * bump(f, 0, 0.6) * 0.5;
          var dash = a / TAU * 44 + 0.5; dash = Math.abs(dash - Math.round(dash)) * TAU / 44 * r;
          if (dash < 0.9 && Math.abs(r - 99) < 0.32) return [120, 255, 205];
          if (r > 101.9 && Math.abs(Math.atan2(Math.sin(a + 3.1), Math.cos(a + 3.1))) < 1.25) return [128, 92, 66];
          l = Math.max(0.015, l); return steel(l * 0.86, warm * 0.7);
        }
        if (r > 88) {
          // Turned glass: ring upon ring, each with its own bright side.
          var teal = 0.05;
          for (i = 0; i < 7; i++) {
            f = 94.9 - i * 1.02;
            teal += (0.3 + 0.55 * hash(i, 61)) * bump(r, f, 0.13 + 0.1 * hash(i, 62)) * (0.14 + 1.35 * bump(Math.atan2(Math.sin(a - 1.6 + i * 0.12), Math.cos(a - 1.6 + i * 0.12)), 0, 0.95)
                    + 0.75 * bump(Math.atan2(Math.sin(a + 1.75 - i * 0.1), Math.cos(a + 1.75 - i * 0.1)), 0, 0.7));
          }
          var copper = 0.6 * bump(r, 92.6, 0.5) * bump(a, -0.35, 0.5);
          var white = Math.pow(Math.min(1, teal), 2.2); teal *= 0.62;
          return [6 + teal * 96 + white * 150 + copper * 200, 13 + teal * 214 + white * 78 + copper * 130, 15 + teal * 206 + white * 84 + copper * 84];
        }
        l = smooth(90, 20, r); return [3 + l * 7, 10 + l * 27, 12 + l * 27];
      });
      g.drawImage(metal2, cx - 128 * U, cy - 128 * U, size5 / dpr, size5 / dpr);
    }

    // The fins round the orb: thin steel blades, a picture turned slowly.
    function drawFins() {
      var s = 186 * U, c2 = layer(s * dpr, s * dpr), g = c2.getContext("2d"), count = R < 60 ? 60 : 108;
      g.setTransform(dpr, 0, 0, dpr, 0, 0); g.translate(s / 2, s / 2);
      for (var i = 0; i < count; i++) {
        var w = 1.3 * U, r1 = 77 * U, long = 12.5 * U;
        g.save(); g.rotate(i / count * TAU);
        g.fillStyle = "rgba(0,0,0,0.6)"; roundRect(g, r1 + 0.4 * U, -w / 2 + 0.9 * U, long, w, w / 2); g.fill();
        var m = g.createLinearGradient(0, -w / 2, 0, w / 2);
        m.addColorStop(0, "#93a5a6"); m.addColorStop(0.35, "#566667"); m.addColorStop(1, "#151d1e");
        g.fillStyle = m; g.globalAlpha = 0.72 + 0.28 * hash(i, 71); roundRect(g, r1, -w / 2, long, w, w / 2); g.fill();
        g.restore();
      }
      return c2;
    }
    // Inside the orb: sheaves of fine threads that leave its middle together
    // and spread, up, down and to the sides.
    function drawFibres(set) {
      var s = 200 * O, c2 = layer(s * dpr, s * dpr), g = c2.getContext("2d"), small = R < 110;
      g.setTransform(dpr, 0, 0, dpr, 0, 0); g.translate(s / 2, s / 2); g.globalCompositeOperation = "lighter";
      for (var n = 0; n < (small ? 14 : 34); n++) {
        var a = hash(n, 80 + set) * TAU, spread = 0.1 + 0.3 * hash(n, 81 + set), bend = (hash(n, 82 + set) - 0.5) * 1.5, full = 48 + 40 * hash(n, 83 + set);
        var warm = Math.cos(a - 0.1) > 0.35 && hash(n, 84 + set) < 0.5;
        for (var i = 0; i < (small ? 7 : 26); i++) {
          var off = (hash(i, n * 3 + set) - 0.5) * 2, b = a + off * spread, r = full * (0.72 + 0.32 * hash(i, n * 3 + 1 + set)) * O;
          g.strokeStyle = warm ? "rgba(255,150,84," + (0.05 + 0.15 * hash(i, n)) + ")" : "rgba(104,226,204," + (0.03 + 0.12 * hash(i, n)) + ")";
          g.lineWidth = Math.max(0.3, 0.34 * O);
          var in2 = (9 + 17 * hash(i, n * 3 + 2 + set)) * O, ia = a + off * 0.75;
          g.beginPath(); g.moveTo(Math.cos(ia) * in2, Math.sin(ia) * in2);
          g.quadraticCurveTo(Math.cos(a + bend) * r * 0.42, Math.sin(a + bend) * r * 0.42, Math.cos(b) * r, Math.sin(b) * r); g.stroke();
        }
      }
      return c2;
    }
    // Dust, in the round (v1.56): points on and in a sphere that turns, and
    // turns toward the pointer; the near side bright and big, the far side dim.
    function makeDust() {
      var n = R < 110 ? 260 : 1500, out = [];
      for (var i = 0; i < n; i++) {
        var z = hash(i, 91) * 2 - 1, a = hash(i, 92) * TAU, s = Math.sqrt(1 - z * z), r = (hash(i, 93) < 0.74 ? 0.97 + 0.04 * hash(i, 94) : 0.25 + 0.7 * hash(i, 94)) * 88;
        out.push([Math.cos(a) * s * r, z * r, Math.sin(a) * s * r, 0.3 + 0.9 * Math.pow(hash(i, 95), 4), hash(i, 97) < 0.07 ? 1 : 0]);
      }
      return out;
    }
    function drawDust() {
      yaw += (((pointer ? (pointer[0] - cx) / R : 0) * 0.9) - yaw) * 0.06; pitch += (((pointer ? (pointer[1] - cy) / R : 0) * 0.5) - pitch) * 0.06;
      var spin = clock * 0.11 + yaw, c1 = Math.cos(spin), s1 = Math.sin(spin), c2 = Math.cos(0.32 + pitch), s2 = Math.sin(0.32 + pitch), sets = [[], [], [], []];
      for (var i = 0; i < dust.length; i++) {
        var d = dust[i], x = d[0] * c1 + d[2] * s1, z = d[2] * c1 - d[0] * s1, y = d[1] * c2 - z * s2; z = z * c2 + d[1] * s2;
        var near = 1 + z / 520, k = d[4] ? 3 : z < -20 ? 0 : z < 45 ? 1 : 2;
        sets[k].push(cx + x * near * O, cy + y * near * O, Math.max(0.3, d[3] * (0.6 + 0.5 * (z + 88) / 176) * O));
      }
      ["rgba(70,190,165,0.4)", "rgba(120,240,210,0.7)", "rgba(224,255,246,0.95)", "rgba(255,166,92,0.8)"].forEach(function (c, n) {
        ctx.fillStyle = c; ctx.beginPath(); var p = sets[n];
        for (var i = 0; i < p.length; i += 3) {
          if (p[i + 2] > 0.75) { ctx.moveTo(p[i] + p[i + 2], p[i + 1]); ctx.arc(p[i], p[i + 1], p[i + 2], 0, TAU); }
          else ctx.rect(p[i] - p[i + 2], p[i + 1] - p[i + 2], p[i + 2] * 2, p[i + 2] * 2);
        }
        ctx.fill();
      });
    }
    // Copper streaks: short bundles of sparks in the lower right and upper
    // right, a picture that flickers.
    function drawFlares() {
      var s = 200 * O, c2 = layer(s * dpr, s * dpr), g = c2.getContext("2d");
      g.setTransform(dpr, 0, 0, dpr, 0, 0); g.translate(s / 2, s / 2); g.globalCompositeOperation = "lighter"; g.lineCap = "round";
      [[-0.75, 54, -1.1], [-0.55, 66, -0.9], [0.95, 66, -0.8], [1.2, 74, 1.2], [1.75, 72, 1.05], [0.75, 74, -0.7], [3.02, 62, 0.03], [2.0, 66, -1.2], [0.1, 62, 0.4]].forEach(function (f, n) {
        for (var i = 0; i < 20; i++) {
          var x = (Math.cos(f[0]) * f[1] + (hash(i, n + 201) - 0.5) * 13) * O, y = (Math.sin(f[0]) * f[1] + (hash(i, n + 202) - 0.5) * 12) * O;
          var long = (4 + 17 * hash(i, n + 203)) * O, a = f[2] + (hash(i, n + 204) - 0.5) * 0.4;
          g.strokeStyle = "rgba(255," + (130 + 60 * hash(i, n + 205) | 0) + ",70," + (0.1 + 0.42 * hash(i, n + 206)) + ")"; g.lineWidth = Math.max(0.35, (0.25 + 0.5 * hash(i, n + 207)) * O);
          g.beginPath(); g.moveTo(x, y); g.lineTo(x + Math.cos(a) * long, y + Math.sin(a) * long); g.stroke();
        }
      });
      return c2;
    }
    // The dome, over the orb: a window reflected up on the left with a hard
    // edge at its frame, the warm rack beside it, a lamp low down, and the
    // glass turning teal and bright toward its rim.
    function drawGlass() {
      var px = U * dpr, s = Math.ceil(190 * px), mid = s / 2;
      return shade(s, s, function (x, y) {
        var dx = (x + 0.5 - mid) / px, dy = (y + 0.5 - mid) / px, r = Math.hypot(dx, dy);
        if (r > 92) return null;
        var a = Math.atan2(dy, dx), R0 = 0, G0 = 0, B0 = 0, A0 = 0;
        function over(cr, cg, cb, al) { al = Math.max(0, Math.min(1, al)); R0 = R0 * (1 - al) + cr * al; G0 = G0 * (1 - al) + cg * al; B0 = B0 * (1 - al) + cb * al; A0 = A0 + al * (1 - A0); }
        var rim = smooth(66, 91.5, r);
        over(96, 224, 208, 0.13 * rim * rim + 0.3 * bump(r, 90.8, 0.45) + 0.16 * bump(r, 86.8, 0.45) * (0.5 + 0.5 * Math.cos(a - 1.7)));
        // The window: a crescent, thick at the top, cut off by its frame.
        var pane = smooth(78, 88, Math.hypot(dx - 3, dy - 27)) * smooth(90, 87.5, r) * smooth(-2.92, -2.6, a);
        if (a < 0) {
          over(188, 220, 228, 0.7 * pane * smooth(-1.17, -1.2, a) * (0.3 + 0.7 * smooth(64, 88, r)) * (0.72 + 0.28 * noise(dx * 0.05, dy * 0.05)) * (Math.abs(a + 2.02) < 0.016 ? 0.35 : 1));
          var rack = smooth(78, 90, Math.hypot(dx + 17, dy - 17)) * smooth(90, 87, r) * smooth(-1.12, -1.08, a) * smooth(-0.3, -0.42, a);
          over(214, 150 - 26 * noise(dx * 0.05, dy * 0.05), 96, 0.62 * rack * (0.35 + 0.65 * smooth(70, 90, r)) * (0.8 + 0.3 * noise(dx * 0.07 + 3, dy * 0.07)) * (Math.abs(a + 0.62) < 0.012 ? 0.5 : 1));
        }
        over(255, 214, 176, 0.62 * bump(a, -0.2, 0.09) * smooth(80, 83, r) * smooth(90, 88, r));
        // The lamp: a small bent pane, and the light it throws along the rim.
        var lx = dx + 6 + (dy - 79) * 0.1, ly = dy - 79.5 + dx * 0.05;
        over(176, 240, 226, 0.66 * smooth(9.6, 8.8, Math.abs(lx)) * smooth(4.6, 3.9, Math.abs(ly)));
        over(150, 255, 230, 0.4 * bump(r, 88.6, 1.1) * bump(a, 1.5, 0.75));
        return [R0 / (A0 || 1) * (A0 ? 1 : 0), G0 / (A0 || 1) * (A0 ? 1 : 0), B0 / (A0 || 1) * (A0 ? 1 : 0), A0 * 255];
      });
    }
    // One mount: a rounded steel block with a square socket and a screw deep
    // in it, stamped round the rim.
    function drawBox() {
      var bs = Math.max(7, 15 * U), s = Math.ceil(bs * 1.6 * dpr), half = bs / 2 * dpr, mid = s / 2;
      return shade(s, s, function (x, y) {
        var dx = (x + 0.5 - mid) / half, dy = (y + 0.5 - mid) / half, q = Math.pow(Math.pow(Math.abs(dx), 5) + Math.pow(Math.abs(dy), 5), 0.2);
        var sx = dx - 0.1, sy = dy - 0.2, sh = Math.pow(Math.pow(Math.abs(sx), 5) + Math.pow(Math.abs(sy), 5), 0.2);
        if (q > 1) return [0, 0, 0, 190 * smooth(1.3, 0.95, sh)];
        var up = -(dx * 0.55 + dy * 0.83) / Math.max(0.2, Math.hypot(dx, dy)), l = 0.46 - 0.12 * dy - 0.1 * dx + 0.1 * noise(x * 0.5, y * 0.09);
        l = l * 0.92 + up * 0.26 * smooth(0.8, 0.95, q) - up * 0.24 * bump(q, 0.6, 0.05);
        if (q < 0.56) {
          var r = Math.hypot(dx, dy); l = 0.045 + 0.05 * smooth(0.56, 0.45, q);
          l += 0.3 * bump(r, 0.38, 0.035) * (0.5 + up * 0.5) + 0.14 * bump(r, 0.24, 0.03) * (0.5 - up * 0.5);
        }
        return steel(Math.max(0.01, l), 0, 255 * smooth(1, 0.97, q));
      });
    }

    // In the air of the room (v1.56): threads, specks, small marks and
    // readouts, over the rendered picture of it. What the readouts say is true
    // of every Shadowfax, and nothing about this one: nobody has signed in yet.
    function drawWorld(g) {
      var i, x, y, post = Math.min(W * 0.95, cx + R * 1.72), wide = W > 1150;
      g.lineWidth = 0.8;
      for (var net = 0; net < 6; net++) {
        var nx = [0.27, 0.46, 0.08, 0.42, 0.88, 0.62][net] * W, ny = [0.62, 0.1, 0.92, 0.88, 0.86, 0.06][net] * H, web = [];
        for (i = 0; i < 9; i++) web.push([nx + (hash(i, 110 + net) - 0.5) * W * 0.2, ny + (hash(i, 115 + net) - 0.5) * H * 0.34]);
        g.strokeStyle = "rgba(80,230,180,0.15)"; g.beginPath();
        for (i = 0; i < 9; i++) for (var j = i + 1; j < 9; j++) if (hash(i * 9 + j, 120 + net) < 0.36) { g.moveTo(web[i][0], web[i][1]); g.lineTo(web[j][0], web[j][1]); }
        g.stroke();
        for (i = 0; i < 9; i++) g.drawImage(glow(MINT), web[i][0] - 3, web[i][1] - 3, 6, 6);
      }
      var ink = "rgba(132,240,214,";
      function text(s, tx, ty, size6, al, align) {
        g.font = "500 " + size6.toFixed(1) + 'px "JetBrains Mono", ui-monospace, Consolas, monospace';
        g.textAlign = align || "left"; g.textBaseline = "alphabetic"; g.fillStyle = ink + al + ")"; g.fillText(s, tx, ty);
      }
      // Specks and marks in the air.
      for (i = 0; i < 260; i++) {
        x = W * hash(i, 301); y = H * hash(i, 302);
        if (x > post - 8) continue;
        g.fillStyle = ink + (0.12 + 0.6 * Math.pow(hash(i, 303), 2)) + ")"; var d = 0.8 + 1.7 * Math.pow(hash(i, 304), 3); g.fillRect(x, y, d, d);
        if (hash(i, 305) > 0.9) g.drawImage(glow(MINT), x - 4, y - 4, 9, 9);
      }
      for (i = 0; i < 64; i++) {
        var ma = hash(i, 311) * TAU, md = R * (1.4 + hash(i, 312) * 1.9), z = 7 + hash(i, 313) * 6;
        x = cx + Math.cos(ma) * md; y = cy + Math.sin(ma) * md;
        if (x < W * 0.3 || x > post - 26 || y < 12 || y > H - 26) continue;
        mark(g, x, y, z, i, ink + (0.35 + 0.5 * hash(i, 314)) + ")");
        if (i % 3 === 0) bits.push({ kind: "mark", x: x + z * 1.7, y: y, n: i, size: 1.3 + hash(i, 143) });
      }
      // The readouts, each with a thread back to the machine.
      var fs = Math.max(6.2, R * 0.029), room = post - (cx + R * 1.1);
      if (wide && room > R * 0.42) {
        var pw = Math.min(R * 0.4, room * 0.74), px2 = post - pw - 14;
        panel(px2, cy - R * 1.13, pw, R * 0.25, "SIGNAL", 0); panel(px2 + pw * 0.05, cy - R * 0.1, pw * 0.95, R * 0.3, "PULSE", 1); panel(px2, cy + R * 0.62, pw, R * 0.32, "ORDER", 2);
      }
      if (cx - R * 1.78 > W * 0.44) {
        x = cx - R * 1.72; y = cy - R * 1.02; bracket(x, y, R * 0.42, R * 0.24);
        ["LEDGER  SHA-256", "RULES   FIXED", "MODELS  EXPLAIN", "EVENTS  CHAINED", "MIT LICENSE"].forEach(function (s, n) { text(s, x + 6, y + fs * 1.7 + n * fs * 1.36, fs, 0.85); });
      }
      function bracket(bx, by, w, h) {
        g.strokeStyle = ink + "0.6)"; g.lineWidth = 1; g.beginPath();
        [[bx, by, 1, 1], [bx + w, by, -1, 1], [bx, by + h, 1, -1], [bx + w, by + h, -1, -1]].forEach(function (q) { g.moveTo(q[0] + q[2] * 8, q[1]); g.lineTo(q[0], q[1]); g.lineTo(q[0], q[1] + q[3] * h * 0.4); });
        g.stroke();
      }
      function panel(bx, by, w, h, name, kind) {
        g.strokeStyle = ink + "0.3)"; g.lineWidth = 0.8; g.beginPath(); g.moveTo(bx, by + h); g.lineTo(bx - R * 0.14, by + h + (kind === 2 ? -h : R * 0.14)); g.stroke();
        g.fillStyle = "rgba(4,26,23,0.78)"; g.fillRect(bx, by, w, h);
        g.strokeStyle = ink + "0.32)"; g.strokeRect(bx + 0.5, by + 0.5, w, h); bracket(bx, by, w, h);
        text(name, bx + 6, by + fs * 1.45, fs, 0.9);
        for (var n = 0; n < 3; n++) { g.fillStyle = ink + "0.5)"; g.fillRect(bx + w - 8 - n * 5, by + fs * 0.8, 2.4, 2.4); }
        g.fillStyle = ink + "0.25)"; g.fillRect(bx + 5, by + fs * 2, w - 10, 0.8);
        if (kind === 0) {
          for (n = 0; n < 4; n++) bits.push({ kind: "bar", x: bx + 7, y: by + h * (0.36 + n * 0.14), w: w * 0.5, h: Math.max(2, h * 0.075), n: n + 3 });
          g.strokeStyle = ink + "0.4)"; g.strokeRect(bx + w * 0.68, by + h * 0.34, w * 0.24, h * 0.5);
          bits.push({ kind: "level", x: bx + w * 0.75, y: by + h * 0.4, w: w * 0.1, h: h * 0.38, n: 4 });
          text("CABLE 01-22", bx + 7, by + h - 4, fs * 0.8, 0.6);
        } else if (kind === 1) {
          bits.push({ kind: "dial", x: bx + w * 0.58, y: by + h * 0.6, r: h * 0.26 });
          for (n = 0; n < 12; n++) { g.fillStyle = ink + (0.12 + 0.6 * hash(n, 131)) + ")"; g.fillRect(bx + 6, by + h * 0.3 + n * h * 0.055, w * (0.06 + 0.08 * hash(n, 132)), Math.max(1, h * 0.03)); }
          for (n = 0; n < 40; n++) { var ta = 2.4 + 4.6 * n / 39, tr = h * 0.33; g.strokeStyle = ink + (n % 5 ? "0.3)" : "0.75)"); g.beginPath(); g.moveTo(bx + w * 0.58 + Math.cos(ta) * tr, by + h * 0.6 + Math.sin(ta) * tr); g.lineTo(bx + w * 0.58 + Math.cos(ta) * tr * 1.08, by + h * 0.6 + Math.sin(ta) * tr * 1.08); g.stroke(); }
        } else {
          bits.push({ kind: "wave", x: bx + 6, y: by + h * 0.24, w: w - 12, h: h * 0.26, n: 7 });
          ["DENY FIRST", "THEN ALLOW", "THEN ALERT"].forEach(function (s, m) {
            text(s, bx + 7, by + h * (0.64 + m * 0.135), fs * 0.82, 0.75);
            bits.push({ kind: "bar", x: bx + w * 0.55, y: by + h * (0.605 + m * 0.135), w: w * 0.36, h: Math.max(1.6, h * 0.035), n: 20 + m });
          });
        }
      }
    }
    // A small mark: a boxed sign, a cluster, a bracketed square.
    function mark(g, x, y, z, n, colour) {
      var kind = n % 5, i; g.strokeStyle = colour; g.fillStyle = colour; g.lineWidth = 0.9;
      if (kind === 0) { g.strokeRect(x, y, z, z); g.beginPath(); g.moveTo(x + z / 2, y); g.lineTo(x + z / 2, y + z); g.moveTo(x, y + z * 0.4); g.lineTo(x + z, y + z * 0.4); g.stroke(); }
      else if (kind === 1) { for (i = 0; i < 20; i++) if (hash(i, n + 320) < 0.55) g.fillRect(x + (i % 5) * z * 0.24, y + Math.floor(i / 5) * z * 0.27, z * 0.17, z * 0.19); }
      else if (kind === 2) { g.setLineDash([2, 1.6]); g.strokeRect(x, y, z * 1.5, z * 1.1); g.setLineDash([]); }
      else if (kind === 3) { g.beginPath(); g.moveTo(x, y); g.lineTo(x + z, y + z); g.moveTo(x + z, y); g.lineTo(x, y + z); g.stroke(); [[0, 0], [1, 0], [0, 1], [1, 1], [0.5, 0.5]].forEach(function (q) { g.fillRect(x + q[0] * z - 1.2, y + q[1] * z - 1.2, 2.4, 2.4); }); }
      else { for (i = 0; i < 4; i++) { g.strokeRect(x + (i % 2) * z * 0.72, y + (i >> 1) * z * 0.72, z * 0.42, z * 0.42); } }
    }
    // The readouts' own small movements.
    function drawBits() {
      for (var i = 0; i < bits.length; i++) {
        var b = bits[i], j;
        if (b.kind === "dial") {
          marks.push([b.x - b.r - 3, b.y - b.r - 3, b.r * 2 + 6, b.r * 2 + 6]);
          var turn = 0.62 + 0.22 * Math.sin(clock * 0.7);
          ctx.lineCap = "butt"; ctx.lineWidth = Math.max(1.5, b.r * 0.16);
          ctx.strokeStyle = "rgba(90,255,200,0.16)"; ctx.beginPath(); ctx.arc(b.x, b.y, b.r, 2.4, 2.4 + 4.6); ctx.stroke();
          ctx.strokeStyle = "rgba(110,255,205,0.85)"; ctx.beginPath(); ctx.arc(b.x, b.y, b.r, 2.4, 2.4 + 4.6 * turn); ctx.stroke();
          ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(b.x, b.y); ctx.lineTo(b.x + Math.cos(2.4 + 4.6 * turn) * b.r * 0.66, b.y + Math.sin(2.4 + 4.6 * turn) * b.r * 0.66); ctx.stroke();
        } else if (b.kind === "bar") {
          marks.push([b.x - 1, b.y - 1, b.w + 2, b.h + 2]);
          var full = 0.35 + 0.3 * hash(b.n, 151) + 0.28 * Math.sin(clock * (0.5 + hash(b.n, 152)) + b.n);
          ctx.fillStyle = "rgba(90,255,200,0.14)"; ctx.fillRect(b.x, b.y, b.w, b.h);
          ctx.fillStyle = "rgba(110,255,205,0.75)"; ctx.fillRect(b.x, b.y, b.w * Math.max(0.05, Math.min(1, full)), b.h);
        } else if (b.kind === "level") {
          marks.push([b.x - 1, b.y - 1, b.w + 2, b.h + 2]);
          var up2 = 0.5 + 0.35 * Math.sin(clock * 0.8) + 0.1 * Math.sin(clock * 2.3);
          ctx.fillStyle = "rgba(90,255,200,0.12)"; ctx.fillRect(b.x, b.y, b.w, b.h);
          ctx.fillStyle = "rgba(110,255,205,0.7)"; ctx.fillRect(b.x, b.y + b.h * (1 - up2), b.w, b.h * up2);
        } else if (b.kind === "wave") {
          marks.push([b.x - 1, b.y - 2, b.w + 2, b.h + 4]);
          ctx.strokeStyle = "rgba(120,255,210,0.8)"; ctx.lineWidth = 1; ctx.beginPath();
          for (j = 0; j <= 30; j++) ctx[j ? "lineTo" : "moveTo"](b.x + b.w * j / 30, b.y + b.h * (0.5 + 0.42 * (noise(j * 0.45 + clock * 1.6, 5) - 0.5) * 2));
          ctx.stroke();
        } else {
          // It changes shape now and then, and blinks as it does.
          var beat = clock * 0.35 + hash(b.n, 153) * 9, shape = Math.floor(beat), a = Math.min(1, (beat - shape) * 8) * (0.35 + 0.4 * hash(b.n, 154));
          marks.push([b.x - 1, b.y - 1, b.size * 12 + 2, b.size * 5 + 2]);
          ctx.fillStyle = css([110, 255, 205], a);
          for (j = 0; j < 40; j++) if (j % 5 !== 4 && hash(j + shape * 41, b.n) < 0.42) ctx.fillRect(b.x + (j % 10) * b.size * 1.2, b.y + Math.floor(j / 10) * b.size * 1.2, b.size, b.size);
        }
      }
    }

    // Words round the rim, each letter turned to the circle.
    function drawLabels(g) {
      if (!labels.length || R < 90) return;
      // Engraved in the bezel: the cut dark, its lower lip catching light.
      // A word to each gap between the mounts: the first label over the top
      // and to the right, the second from the lower left along the bottom.
      var size2 = 11.4 * U, r = 114.2 * U;
      g.font = "400 " + size2.toFixed(1) + 'px "JetBrains Mono", ui-monospace, Consolas, monospace';
      g.textAlign = "center"; g.textBaseline = "middle";
      var words = [];
      labels.slice(0, 2).forEach(function (label, l) {
        label.split(" ").slice(0, 2).forEach(function (word, n) { words.push([word, l ? (n ? 0.25 : 0.375) : (n ? -0.125 : -0.25), l ? -1 : 1]); });
      });
      for (var l = 0; l < words.length && !real(); l++) {
        var text = words[l][0], dir = words[l][2], per = Math.min(size2 * 0.9 / r, 0.58 / text.length);
        var a = words[l][1] * TAU - dir * per * (text.length - 1) / 2;
        for (var i = 0; i < text.length; i++, a += dir * per) {
          g.save(); g.translate(cx + Math.cos(a) * r, cy + Math.sin(a) * r); g.rotate(a + dir * Math.PI / 2);
          g.fillStyle = "rgba(225,248,248,0.42)"; g.fillText(text[i], 0.4 * U, 0.55 * U);
          g.fillStyle = "rgba(0,8,10,0.4)"; g.fillText(text[i], -0.3 * U, -0.4 * U);
          g.fillStyle = "rgba(34,46,48,0.86)"; g.fillText(text[i], 0, 0); g.restore();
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
        s.ex = cx + Math.cos(col.a) * 69 * O; s.ey = cy + Math.sin(col.a) * 69 * O;
        s.glow = s.colour || MINT; s.hot = s.colour ? mix(rgb(s.colour), [255, 255, 255], 0.45) : [242, 255, 248];
      }
    }
    // A signal runs inside its cable (v1.57). All you see is what gets out:
    // through the joints, the slits and the braid. On the sign-in that's a
    // picture of its own (`art.inside`: the cables lit from within and nothing
    // else), and each signal shows the piece of it round itself. Drawn cables
    // light their own joints.
    function drawComets(length) {
      for (var i = 0; i < signals.length; i++) {
        var s = signals[i], run = RUN;
        if (s.p >= LANDS || s.p < LANDS * (1 - run)) continue;
        // It gathers speed on the way in.
        var gone = 1 - (LANDS - s.p) / (LANDS * run), eased = gone * (0.72 + 0.28 * gone);
        var end = collars[s.k].t, from2 = outside(length), t = from2 + (end - from2) * eased, tail = 135 * U / length;
        var line = [], n, wide = Math.max(3, R * cables[s.k].w) * (cables[s.k].twin ? 2.2 : 1), pad = wide * 2.6;
        for (n = 0; n <= 12; n++) line.push(along(s.k, Math.min(from2 + 0.12, t + tail * (n - 1.5) / 10.5), length));
        if (opts.world) glowInside(s, line, wide, pad);
        else glowJoints(s, line, wide / (cables[s.k].twin ? 2.2 : 1), t * length);
      }
    }
    function glowInside(s, line, wide, pad, strength) {
      if (!lamps) return;
      var x0 = 1e9, y0 = 1e9, x1 = -1e9, y1 = -1e9, n;
      for (n = 0; n < line.length; n++) { x0 = Math.min(x0, line[n][0]); y0 = Math.min(y0, line[n][1]); x1 = Math.max(x1, line[n][0]); y1 = Math.max(y1, line[n][1]); }
      x0 = Math.max(0, Math.floor(x0 - pad)); y0 = Math.max(0, Math.floor(y0 - pad)); x1 = Math.min(W, Math.ceil(x1 + pad)); y1 = Math.min(H, Math.ceil(y1 + pad));
      var w = x1 - x0, h = y1 - y0, pw = Math.ceil(w * dpr), ph = Math.ceil(h * dpr);
      if (w < 2 || h < 2) return;
      if (!lens) lens = layer(8, 8).getContext("2d");
      if (lens.canvas.width < pw || lens.canvas.height < ph) { lens.canvas.width = Math.max(pw, lens.canvas.width); lens.canvas.height = Math.max(ph, lens.canvas.height); }
      marks.push([x0 - 1, y0 - 1, w + 2, h + 2]);
      // The haze it throws on the wall as it goes by.
      for (n = 0; n < 8; n += 2) stamp(s.glow, line[n + 1][0], line[n + 1][1], wide * 2.4, 0.2 * (1 - n / 9));
      // Twice: its own colour over the whole stretch, then white hot at the head.
      for (var pass = 0; pass < 2; pass++) {
        lens.setTransform(1, 0, 0, 1, 0, 0); lens.globalCompositeOperation = "source-over"; lens.globalAlpha = 1;
        lens.clearRect(0, 0, pw + 1, ph + 1); lens.setTransform(dpr, 0, 0, dpr, 0, 0);
        for (n = 0; n < line.length; n++) {
          var back = Math.max(0, n - 1.5) / 10.5, r = pass ? wide * 1.5 : pad * (1 - back * 0.3);
          lens.globalAlpha = pass ? Math.max(0, 1 - Math.abs(n - 1.5) / 3.2) : Math.pow(1 - back, 1.5);
          if (lens.globalAlpha > 0.01) lens.drawImage(glow("#ffffff"), line[n][0] - x0 - r, line[n][1] - y0 - r, r * 2, r * 2);
        }
        lens.globalAlpha = 1; lens.setTransform(1, 0, 0, 1, 0, 0); lens.globalCompositeOperation = "source-in";
        lens.drawImage(lamps, x0 * dpr, y0 * dpr, pw, ph, 0, 0, pw, ph);
        lens.fillStyle = css(pass ? s.hot : mix(rgb(s.glow), s.hot, 0.08), 1); lens.fillRect(0, 0, pw, ph);
        ctx.globalAlpha = strength == null ? 1 : strength; ctx.drawImage(lens.canvas, 0, 0, pw, ph, x0, y0, w, h); ctx.globalAlpha = 1;
      }
    }
    // The same idea on a cable drawn here: its joints light as it passes, and
    // the sleeves between them only a little.
    function glowJoints(s, line, wide, at0) {
      var x0 = 1e9, y0 = 1e9, x1 = -1e9, y1 = -1e9, n, off = cables[s.k].twin ? wide * 0.6 : 0, step = wide * 0.95;
      for (n = 0; n < line.length; n++) { x0 = Math.min(x0, line[n][0]); y0 = Math.min(y0, line[n][1]); x1 = Math.max(x1, line[n][0]); y1 = Math.max(y1, line[n][1]); }
      marks.push([x0 - wide * 2, y0 - wide * 2, x1 - x0 + wide * 4, y1 - y0 + wide * 4]);
      ctx.lineCap = "butt";
      for (var side = off ? -1 : 0; side <= (off ? 1 : 0); side += 2) {
        for (n = 0; n < line.length - 1; n++) {
          var a = line[n], b = line[n + 1], dx = b[0] - a[0], dy = b[1] - a[1], dl = Math.hypot(dx, dy) || 1, back = Math.max(0, n - 1.5) / 10.5, lum = Math.pow(1 - back, 1.6), ox = -dy / dl * off * side, oy = dx / dl * off * side;
          ctx.beginPath(); ctx.moveTo(a[0] + ox, a[1] + oy); ctx.lineTo(b[0] + ox, b[1] + oy);
          ctx.strokeStyle = css(s.glow, 0.3 * lum); ctx.lineWidth = wide * 0.62; ctx.stroke();
          ctx.setLineDash([Math.max(1, step * 0.24), step * 0.76]); ctx.lineDashOffset = at0 + dl * (n - 1.5);
          ctx.strokeStyle = css(mix(rgb(s.glow), s.hot, lum), 0.95 * lum); ctx.lineWidth = wide * 0.92; ctx.stroke(); ctx.setLineDash([]);
        }
      }
    }
    // It lands: the plug lights and jolts, light runs both ways round the rim,
    // the band and the scale light there, and the nearest box with them.
    function shine(x, y, rx, ry, turn, glow, hot, a) {
      ctx.save(); ctx.translate(x, y); ctx.rotate(turn); ctx.scale(rx, ry); ctx.globalCompositeOperation = "lighter"; ctx.globalAlpha = a;
      var g = ctx.createRadialGradient(0, 0, 0, 0, 0, 1);
      g.addColorStop(0, css(hot, 0.95)); g.addColorStop(0.16, css(mix(glow, hot, 0.45), 0.7)); g.addColorStop(0.42, css(glow, 0.3)); g.addColorStop(1, css(glow, 0));
      ctx.fillStyle = g; ctx.fillRect(-1, -1, 2, 2); ctx.restore();
    }
    function glowArc(r, a0, a1, wide, glow, hot, a) {
      ctx.save(); ctx.globalCompositeOperation = "lighter"; ctx.lineCap = "round"; ctx.beginPath(); ctx.arc(cx, cy, r, a0, a1);
      [[1, 0.07], [0.66, 0.1], [0.38, 0.17], [0.2, 0.3]].forEach(function (q) { ctx.strokeStyle = css(glow, q[1] * a); ctx.lineWidth = wide * q[0]; ctx.stroke(); });
      ctx.strokeStyle = css(hot, 0.85 * a); ctx.lineWidth = Math.max(0.8, wide * 0.07); ctx.stroke(); ctx.restore();
    }
    function drawLandings() {
      for (var i = 0; i < signals.length; i++) {
        var s = signals[i], p = s.p;
        if (p < LANDS || p > SETTLED) continue;
        var col = collars[s.k], glowing = rgb(s.glow), a = col.a;
        var lit = at(p, [0.56, 0, 0.57, 1, 0.61, 0.7, 0.72, 0]);
        if (lit > 0 && real()) {
          if (lamps) {
            // Still inside: it fills the plug, and what's behind it dies away.
            var stub = [], len2 = cableLength(), thick = Math.max(3, R * cables[s.k].w) * (cables[s.k].twin ? 2.2 : 1);
            for (var q2 = 0; q2 <= 12; q2++) stub.push(along(s.k, Math.max(0, col.t + (q2 - 3) * 7 * U / len2), len2));
            glowInside(s, stub, thick, thick * 2.6, lit);
          }
          shine(col.x, col.y, col.l * 1.9, col.w * 1.5, col.ang, glowing, s.hot, lit * (lamps ? 0.4 : 0.9));
          shine(col.x - Math.cos(a) * col.l * 0.75, col.y - Math.sin(a) * col.l * 0.75, col.w * 0.7, col.w * 1.5, a, glowing, s.hot, lit);
        } else if (lit > 0) {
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
        if (runs > 0 && real()) glowArc(128.6 * U, a - run, a + run, 17 * U, glowing, s.hot, runs);
        else if (runs > 0) {
          ctx.lineCap = "round";
          ctx.beginPath(); ctx.arc(cx, cy, (real() ? 128.6 : 126) * U, a - run, a + run);
          ctx.strokeStyle = css(glowing, 0.3 * runs); ctx.lineWidth = Math.max(2, 6 * U); ctx.stroke();
          ctx.strokeStyle = css(s.hot, runs); ctx.lineWidth = Math.max(0.9, 1.4 * U); ctx.stroke();
        }
        var ring = at(p, [0.575, 0, 0.62, 1, 0.69, 0]);
        if (ring > 0) {
          if (real()) glowArc(94 * U, a - 0.16, a + 0.16, 15 * U, glowing, s.hot, ring);
          ctx.lineCap = "butt"; ctx.strokeStyle = css(mix(glowing, s.hot, 0.3), 0.75 * ring); ctx.lineWidth = 4.5 * U;
          if (!real()) for (var b = -1; b <= 1; b++) {
            ctx.beginPath(); ctx.arc(cx, cy, (real() ? 101.3 : 97.5) * U, a + b * 0.096 - 0.04, a + b * 0.096 + 0.04); ctx.stroke();
          }
          ctx.strokeStyle = css(s.hot, ring); ctx.lineWidth = Math.max(0.9, 1.6 * U);
          ctx.beginPath();
          for (var m = -6; m <= 6; m++) {
            var am = a + m * TAU / 120;
            ctx.moveTo(cx + Math.cos(am) * (real() ? 79 : 80) * U, cy + Math.sin(am) * (real() ? 79 : 80) * U);
            ctx.lineTo(cx + Math.cos(am) * (real() ? 90 : 91) * U, cy + Math.sin(am) * (real() ? 90 : 91) * U);
          }
          ctx.stroke();
          var near = nodes[((Math.round(a / TAU * 8 - 0.5) % 8) + 8) % 8].a;
          if (real()) { shine(cx + Math.cos(near) * 125.2 * U, cy + Math.sin(near) * 125.2 * U, 17 * U, 17 * U, near, glowing, s.hot, ring); drawSpark(s, a); continue; }
          ctx.save(); ctx.translate(cx, cy); ctx.rotate(near); ctx.globalAlpha = ring;
          roundRect(ctx, (real() ? 116.2 : 113) * U, -9 * U, 18 * U, 18 * U, 3 * U);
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
        var f = i / 10 * got, r = 96 * U - (96 * U - 69 * O) * f, off = i ? (hash(i, shape) - 0.5) * 9 * U : 0;
        var x = cx + Math.cos(a) * r + nx * off, y = cy + Math.sin(a) * r + ny * off;
        if (i) ctx.lineTo(x, y); else ctx.moveTo(x, y);
      }
      ctx.lineJoin = "round"; ctx.lineCap = "round";
      ctx.strokeStyle = css(rgb(s.glow), 0.35 * seen2); ctx.lineWidth = Math.max(1.6, 3 * U); ctx.stroke();
      ctx.strokeStyle = css(s.hot, 0.75 * seen2); ctx.lineWidth = Math.max(0.7, 0.7 * U); ctx.stroke();
    }
    function picture(p, size4, angle, alpha) {
      ctx.save(); ctx.translate(cx, cy); ctx.rotate(angle); ctx.globalAlpha = alpha;
      ctx.drawImage(p, -size4 / 2, -size4 / 2, size4, size4); ctx.restore();
    }
    function drawTurning() {
      if (fins && !real()) picture(fins, 186 * U, clock * TAU / 260, 1);
      ctx.globalCompositeOperation = R < 110 ? "source-over" : "lighter";
      stamp("#2aa892", cx, cy, 112 * O, 0.13 + 0.03 * Math.sin(clock * 0.9));
      // The sheaves sway more than they turn, so they keep their shape.
      picture(fibres[0], 200 * O, 0.16 * Math.sin(clock * 0.21), 0.9 + 0.1 * Math.sin(clock * 0.8));
      picture(fibres[1], 200 * O, -0.2 * Math.sin(clock * 0.17 + 1), 0.8 - 0.2 * Math.sin(clock * 0.8));
      drawDust();
      picture(flares, 200 * O, 0.05 * Math.sin(clock * 0.5), 0.55 + 0.25 * Math.sin(clock * 2.1) + 0.2 * Math.sin(clock * 5.3));
      ctx.globalCompositeOperation = "source-over";
    }
    function drawNodes(dt) {
      var bs = Math.max(7, 15 * U), s = bs * 1.6, rim = real() ? 125.2 : 122;
      for (var i = 0; i < nodes.length; i++) {
        var nd = nodes[i], x = cx + Math.cos(nd.a) * rim * U, y = cy + Math.sin(nd.a) * rim * U;
        nd.alert = Math.max(0, nd.alert - dt / 5000);
        if (!real()) { ctx.save(); ctx.translate(x, y); ctx.rotate(nd.a);
        ctx.drawImage(box, -s / 2, -s / 2, s, s); ctx.restore(); }
        var on = nd.alert > 0 ? nd.colour : GREEN;
        var level = nd.alert > 0 ? 1 : 0.45 + 0.4 * Math.sin(clock * 1.7 + nd.phase);
        stamp(on, x, y, bs * (nd.alert > 0 ? 0.6 : 0.2), level);
      }
    }
    // A bright arc running round outside the band, once in nine seconds.
    function drawRunner() {
      var head = clock * TAU / 9, len = 1.3, r = (real() ? 110.5 : 106.5) * U;
      ctx.lineCap = "butt";
      for (var i = 0; i < 14; i++) {
        ctx.strokeStyle = css(rgb(MINT), 0.06 + 0.8 * Math.pow(i / 14, 2.4));
        ctx.lineWidth = Math.max(1, 2 * U);
        ctx.beginPath(); ctx.arc(cx, cy, r, head - len + len * i / 14, head - len + len * (i + 1) / 14 + 0.004); ctx.stroke();
      }
      var hx = cx + Math.cos(head) * r, hy = cy + Math.sin(head) * r;
      stamp(MINT, hx, hy, Math.max(4, 9 * U), 0.8);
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
          x = cx + (x + (row.keys[to + k * 2] - x) * part) * O;
          y = cy + (y + (row.keys[to + k * 2 + 1] - y) * part) * 1.1 * O;
          for (var h = 0; h < hits.length; h++) {
            var d = Math.hypot(x - hits[h].ex, y - hits[h].ey) / O;
            if (d > 34) continue;
            var shake = (1 - d / 34) * at(hits[h].p, [SPARKS, 0, 0.617, 1, 0.635, 1, 0.68, 0.45, SETTLED, 0]) * 4.5 * O;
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
      ctx.beginPath(); ctx.arc(cx, cy, 97 * O, 0, TAU); ctx.clip();
      ctx.lineJoin = "round"; ctx.lineCap = "butt"; // Light adds up on the big one; on a small one, or while an alert's
      // colour runs through, it would only wash out to white.
      ctx.globalCompositeOperation = R < 110 || waves.length ? "source-over" : "lighter";
      drawEdge();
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
        // Threads down to the row below, so the surface hangs together.
        if (j + 1 < rows.length && R >= 60) {
          var below = rows[j + 1];
          ctx.strokeStyle = css(colour, 0.13 + 0.1 * boost); ctx.lineWidth = Math.max(0.5, 0.45 * O); ctx.beginPath();
          for (i = 0; i < pts.length; i++) {
            if (hash(i, j + 170) < 0.3) continue;
            var to = below[Math.min(below.length - 1, Math.max(0, Math.round((i + 0.5) / pts.length * below.length - 0.5 + (hash(i, j + 160) - 0.5) * 2)))];
            ctx.moveTo(pts[i][0], pts[i][1]); ctx.lineTo(to[0], to[1]);
          }
          ctx.stroke();
        }
        ctx.beginPath();
        for (i = 0; i < pts.length; i++) { if (i) ctx.lineTo(pts[i][0], pts[i][1]); else ctx.moveTo(pts[i][0], pts[i][1]); }
        // A soft glow under each row, then the row itself.
        ctx.strokeStyle = css(mix(colour, [60, 255, 190], 0.5), 0.13 + 0.1 * boost); ctx.lineWidth = Math.max(1.6, 4 * O); ctx.stroke();
        ctx.strokeStyle = css(colour, 0.42 + 0.25 * bright + 0.3 * boost); ctx.lineWidth = Math.max(0.7, 0.62 * O); ctx.stroke();
        ctx.fillStyle = css(colour, 0.64 + 0.35 * bright + 0.2 * boost);
        var rr = Math.max(0.6, (0.82 + 0.22 * bright) * O) * (1 + boost * 0.6);
        ctx.beginPath();
        for (i = 0; i < pts.length; i++) { ctx.moveTo(pts[i][0] + rr, pts[i][1]); ctx.arc(pts[i][0], pts[i][1], rr, 0, TAU); }
        ctx.fill();
      }
      drawHot(rows);
      for (var h = 0; h < now.hits.length; h++) drawHit(now.hits[h], rows);
      drawEmbers(rows);
      ctx.globalCompositeOperation = "source-over"; ctx.restore();
      if (glass && !real()) picture(glass, 190 * U, 0, 1);
      else if (!opts.world) picture(art.dome, 1.6 * R, 0, 1);
    }
    // The orb's edge: points strung round it, never quite still.
    function drawEdge() {
      if (R < 40) return;
      for (var pass = 0; pass < 2; pass++) {
        var n = 130, pts = [], i;
        for (i = 0; i <= n; i++) {
          var a = (i % n) / n * TAU + pass * 0.02, r = (89.5 - pass * 3.4 + (noise((i % n) * 0.9 + pass * 50, clock * 0.9) - 0.5) * 7) * O;
          pts.push([cx + Math.cos(a) * r, cy + Math.sin(a) * r * 1.0]);
        }
        ctx.beginPath();
        for (i = 0; i <= n; i++) if (hash(i, 220 + pass) < 0.86) ctx.lineTo(pts[i][0], pts[i][1]); else ctx.moveTo(pts[i][0], pts[i][1]);
        ctx.strokeStyle = "rgba(60,240,190," + (pass ? 0.07 : 0.12) + ")"; ctx.lineWidth = 5 * O; ctx.stroke();
        ctx.strokeStyle = "rgba(130,255,220," + (pass ? 0.22 : 0.45) + ")"; ctx.lineWidth = Math.max(0.6, 0.6 * O); ctx.stroke();
        ctx.fillStyle = "rgba(225,255,246,0.9)"; ctx.beginPath();
        for (i = 0; i < n; i++) { var q = (0.35 + 0.8 * Math.pow(hash(i, 222 + pass), 3)) * O; ctx.moveTo(pts[i][0] + q, pts[i][1]); ctx.arc(pts[i][0], pts[i][1], q, 0, TAU); }
        ctx.fill();
      }
    }
    // One place on the orb always runs hot: the rows there crackle, white in a
    // green glow, and it wanders slowly round the upper half.
    function drawHot(rows) {
      if (R < 110) return;
      var a = -2.45 + 0.75 * Math.sin(clock * 0.13), hx = cx + Math.cos(a) * 62 * O, hy = cy + Math.sin(a) * 58 * O, tick = Math.floor(clock * 9), beat = 0.75 + 0.25 * Math.sin(clock * 3.1);
      stamp("#35d8b4", hx, hy, 46 * O, 0.62 * beat);
      for (var j = 0; j < rows.length; j++) {
        for (var i = 1; i < rows[j].length; i++) {
          var p = rows[j][i - 1], q = rows[j][i], d = Math.hypot((p[0] + q[0]) / 2 - hx, (p[1] + q[1]) / 2 - hy) / O;
          if (d > 38) continue;
          var force = Math.min(1, 1.35 * (1 - d / 38)) * beat, off = (hash(i, j + tick * 3) - 0.5) * 11 * force * O, mx = (p[0] + q[0]) / 2 + off, my = (p[1] + q[1]) / 2 - off;
          ctx.beginPath(); ctx.moveTo(p[0], p[1]); ctx.lineTo(mx, my); ctx.lineTo(q[0], q[1]);
          if (hash(i, j + 230) < 0.35 && rows[j + 1]) { var z = rows[j + 1][Math.min(rows[j + 1].length - 1, i)]; ctx.moveTo(mx, my); ctx.lineTo(z[0], z[1]); }
          ctx.strokeStyle = "rgba(70,255,200," + (0.36 * force).toFixed(3) + ")"; ctx.lineWidth = 5.5 * O; ctx.stroke();
          ctx.strokeStyle = "rgba(225,255,246," + (0.95 * force).toFixed(3) + ")"; ctx.lineWidth = Math.max(0.8, (0.6 + 0.9 * force) * O); ctx.stroke();
        }
      }
    }
    // Embers: amber points that flare on the lower rows and go out.
    function drawEmbers(rows) {
      if (R < 60) return;
      for (var i = 0; i < 16; i++) {
        var beat = clock * (0.35 + 0.4 * hash(i, 181)) + hash(i, 182) * 7, turn = Math.floor(beat), f = beat - turn;
        var row = rows[9 + Math.floor(hash(i, turn + 183) * 10)], p = row[Math.floor(hash(i, turn + 184) * row.length)];
        stamp("#ff9a4a", p[0], p[1], (2 + 4 * hash(i, 185)) * O, 0.85 * Math.sin(Math.PI * f));
      }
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
          var d = Math.hypot(mx - s.ex, my - s.ey) / O;
          if (d < wide) near.push([a, b, 1 - d / 36]);
          else if (Math.abs(d - echo) < 9 && hash(i, j) < 0.7) ring.push([a, b]);
        }
      }
      // Wide glow first, then the white line, so no glow covers a line.
      for (var pass = 0; pass < 2 && burn > 0; pass++) {
        for (var n = 0; n < near.length; n++) {
          var seg = near[n], force = seg[2] * burn;
          ctx.strokeStyle = pass ? css(s.hot, 0.8 * force) : css(glowing, 0.34 * force);
          ctx.lineWidth = pass ? Math.max(0.9, (0.9 + 1.2 * seg[2]) * O) : Math.max(2.4, (4 + 5 * seg[2]) * O);
          ctx.beginPath(); ctx.moveTo(seg[0][0], seg[0][1]); ctx.lineTo(seg[1][0], seg[1][1]); ctx.stroke();
        }
      }
      if (faint > 0 && ring.length) {
        // Drawn a little above its row, as if it ran over the top of it.
        ctx.strokeStyle = css(mix(glowing, s.hot, 0.5), faint); ctx.lineWidth = Math.max(0.8, U);
        ctx.beginPath();
        for (var r = 0; r < ring.length; r++) { ctx.moveTo(ring[r][0][0], ring[r][0][1] - 2.5 * O); ctx.lineTo(ring[r][1][0], ring[r][1][1] - 2.5 * O); }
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
      if (!shown || (held && drawn) || !box || (typeof document !== "undefined" && document.hidden)) { last = now; return; }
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
      drawBits();
      drawTurning();
      drawRunner();
      drawNodes(dt);
      drawLandings();
      drawOrb();
      drawPings(dt);
      dirty = marks;
      if (opts.onFrame) opts.onFrame(clock);
    }

    var listeners = [];
    function on(target, type, fn, options) { target.addEventListener(type, fn, options); listeners.push([target, type, fn, options]); }
    if (opts.interactive) {
      canvas.style.cursor = "crosshair";
      on(canvas, "pointermove", function (e) {
        var bx = home(), x = e.clientX - bx.left, y = e.clientY - bx.top;
        pointer = Math.hypot(x - cx, y - cy) < R * 0.8 ? [x, y] : null;
      });
      on(canvas, "pointerleave", function () { pointer = null; });
      on(canvas, "click", function (e) {
        var bx = home();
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
    // The two pictures, when they've come, take the drawn machine's place.
    if (opts.art) (opts.world ? ["inside"] : ["ring", "dome"]).forEach(function (name) {
      var im = new Image(); im.onload = function () { art[name] = im; if (alive && real()) size(); }; im.src = opts.art[name];
    });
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
      still = fins = glass = box = flares = skins = null; fibres = []; dust = []; glows = {};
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
    // Hold it still (the sign-in's MOTION switch), and let it go again.
    stop.hold = function (on2) { held = !!on2; };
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
