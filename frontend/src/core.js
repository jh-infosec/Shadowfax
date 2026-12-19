// The frequency core (v1.42), the mark from the JHinfosec profile drawn live:
// a dark machine of rings with cables running out of it, and in the middle an
// orb made of frequency lines, rows of dots that jitter like a signal. Data
// runs along the cables as green packets; an alert sends a packet in, in its
// severity's colour, and a wave of that colour runs down through the orb.
// Plain script, no library, the same file in the dashboard and the desktop
// app; it puts `ShadowfaxCore` on window.
//
//   const stop = ShadowfaxCore.start(canvas, { speed: 1, cables: 22, labels: ["AGENTS WATCHED"] });
//   stop.pulse("critical");    // a real alert, in its colour
//
// Options:
//   speed     how lively it is (1 is the sign-in's pace)
//   cables    how many cables run out of it (0 for none)
//   reach     how far they run, in core radii; 0 means to the canvas edge
//   labels    words set around the rim, read clockwise (none on a small core)
//   calm      packets stay green, so a warm one only ever means a real alert
//   interactive  the orb's lines lift toward the pointer, a click sends a ping
//   anchor    an element marking where the core sits and how big it is, when
//             the canvas itself is bigger (the whole sign-in screen)
//   stars     specks drifting in the dark around it
//
// With reduced motion asked for (Windows: Animation effects off) it doesn't
// freeze, it goes calmer: 60% of the pace and fewer packets.
(function (root) {
  "use strict";
  var TAU = Math.PI * 2;
  var GREEN = "#2fd18a", MINT = "#7dffc0", PALE = "#e6fff3", SOFT = "#9fffd0";
  var LEVEL = { critical: "#ef4a52", high: "#f0964a", medium: "#e8c14a", low: "#5bb6d6", info: "#90969d" };
  var ROWS = 17;

  function rgb(hex) {
    var n = parseInt(hex.slice(1), 16);
    return [n >> 16, (n >> 8) & 255, n & 255];
  }
  function mix(a, b, t) {
    return [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t];
  }
  function css(c, a) {
    return "rgba(" + (c[0] | 0) + "," + (c[1] | 0) + "," + (c[2] | 0) + "," + a.toFixed(3) + ")";
  }
  // A steady pseudo-random number for (i, j): the same each frame, so the
  // cables and the jitter don't shimmer.
  function hash(i, j) {
    var h = Math.sin(i * 127.1 + j * 311.7) * 43758.5453;
    return h - Math.floor(h);
  }

  function start(canvas, opts) {
    opts = opts || {};
    var ctx = canvas.getContext("2d");
    if (!ctx) return function () {};
    var pace = opts.speed == null ? 1 : opts.speed;
    var nCables = opts.cables == null ? 22 : opts.cables;
    var reach = opts.reach || 0;
    var labels = opts.labels || [];
    var nStars = opts.stars == null ? 40 : opts.stars;
    var calmer = typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
    var packetEvery = 520 / pace;
    if (calmer) { pace = pace * 0.6; packetEvery = packetEvery * 1.8; }
    var anchor = opts.anchor || null;
    var W = 0, H = 0, R = 0, cx = 0, cy = 0, dpr = 1, raf = 0, alive = true, last = 0, clock = 0, sent = 0;
    var cables = [], nodes = [], packets = [], waves = [], stars = [], pings = [];
    var pointer = null, excite = 0, frames = 0;

    // The cables: each leaves the rim at its own angle and bends a little
    // as it runs out, some in pairs. Fixed at the start, so the picture holds.
    for (var c = 0; c < nCables; c++) {
      var base = (c + 0.5) / nCables * TAU + (hash(c, 1) - 0.5) * 0.18;
      cables.push({ a: base, bend: (hash(c, 2) - 0.5) * 0.55, w: 0.045 + hash(c, 3) * 0.035,
                    sway: hash(c, 4) * TAU, lit: hash(c, 5) < 0.35, twin: hash(c, 6) < 0.3 });
    }
    // Boxes on the rim where some of the cables plug in.
    for (var n = 0; n < 8; n++) nodes.push({ a: (n + 0.25) / 8 * TAU, alert: 0, colour: GREEN });
    for (var s = 0; s < nStars; s++) stars.push({ x: hash(s, 7), y: hash(s, 8), p: hash(s, 9) * TAU, r: 0.6 + hash(s, 10) });

    function size() {
      dpr = Math.min(2, root.devicePixelRatio || 1);
      var box = canvas.getBoundingClientRect();
      W = Math.max(1, box.width); H = Math.max(1, box.height);
      canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      if (anchor) {
        var a = anchor.getBoundingClientRect();
        cx = a.left - box.left + a.width / 2; cy = a.top - box.top + a.height / 2;
        R = Math.max(20, Math.min(a.width, a.height) * 0.42);
      } else {
        cx = W / 2; cy = H / 2;
        // Room for the labels and a stretch of cable inside the canvas.
        R = Math.min(W, H) * (labels.length ? 0.36 : 0.40);
      }
    }
    function far() {
      // To the furthest corner, so the cables run off the canvas.
      return Math.max(Math.hypot(cx, cy), Math.hypot(W - cx, cy), Math.hypot(cx, H - cy), Math.hypot(W - cx, H - cy));
    }
    // A point along cable k, t from 0 (the rim) to 1 (its far end).
    function along(k, t, length) {
      var cb = cables[k];
      var sway = 0.025 * Math.sin(clock * 0.35 + cb.sway) * t * t;
      var ang = cb.a + cb.bend * Math.pow(t, 1.4) + sway;
      var r = R * 1.02 + t * length;
      return [cx + Math.cos(ang) * r, cy + Math.sin(ang) * r];
    }
    function cablePath(k, length, offset) {
      ctx.beginPath();
      for (var i = 0; i <= 24; i++) {
        var p = along(k, i / 24, length);
        if (offset) {
          var q = along(k, Math.min(1, i / 24 + 0.01), length);
          var dx = q[0] - p[0], dy = q[1] - p[1], d = Math.hypot(dx, dy) || 1;
          p = [p[0] - dy / d * offset, p[1] + dx / d * offset];
        }
        if (i) ctx.lineTo(p[0], p[1]); else ctx.moveTo(p[0], p[1]);
      }
    }
    function send(colour, inward) {
      if (!cables.length) return;
      var k = (Math.random() * cables.length) | 0;
      packets.push({ k: k, t: inward ? 1 : 0, dir: inward ? -1 : 1, colour: rgb(colour),
                     speed: (inward ? 0.55 : 0.28 + Math.random() * 0.2) * Math.max(0.6, pace), big: inward });
    }

    function drawCables(length) {
      ctx.lineCap = "butt";
      for (var k = 0; k < cables.length; k++) {
        var cb = cables[k], w = Math.max(3, R * cb.w);
        var offs = cb.twin ? [-w * 0.62, w * 0.62] : [0];
        for (var o = 0; o < offs.length; o++) {
          var ww = cb.twin ? w * 0.7 : w;
          // The sleeve, its edge, the segments, and a seam down the middle.
          cablePath(k, length, offs[o]);
          ctx.setLineDash([]);
          ctx.strokeStyle = "#2a2f33"; ctx.lineWidth = ww + 2; ctx.stroke();
          ctx.strokeStyle = "#0b0d0e"; ctx.lineWidth = ww; ctx.stroke();
          ctx.setLineDash([ww * 0.95, ww * 0.22]);
          ctx.strokeStyle = "#252a2e"; ctx.lineWidth = ww - 2; ctx.stroke();
          ctx.strokeStyle = "#30363a"; ctx.lineWidth = Math.max(1, ww * 0.3); ctx.stroke();
          ctx.setLineDash([ww * 0.5, ww * 0.67]);
          ctx.strokeStyle = cb.lit ? "rgba(47,209,138,0.45)" : "rgba(144,150,157,0.22)";
          ctx.lineWidth = Math.max(1, ww * 0.12); ctx.stroke();
        }
      }
      ctx.setLineDash([]);
      // A plug on each cable a little way out from the rim, a light in it.
      for (var pk2 = 0; pk2 < cables.length; pk2++) {
        var t0 = 0.02 + hash(pk2, 11) * 0.05, a2 = along(pk2, t0, length), b2 = along(pk2, t0 + 0.012, length);
        var ang2 = Math.atan2(b2[1] - a2[1], b2[0] - a2[0]), pw = Math.max(4, R * cables[pk2].w * 1.5), ph = pw * 0.8;
        ctx.save(); ctx.translate(a2[0], a2[1]); ctx.rotate(ang2);
        ctx.fillStyle = "#2b3135"; ctx.strokeStyle = "#555d62"; ctx.lineWidth = 1;
        roundRect(-ph / 2, -pw / 2, ph, pw, pw * 0.18); ctx.fill(); ctx.stroke();
        ctx.strokeStyle = "#171a1c"; ctx.beginPath(); ctx.moveTo(0, -pw / 2); ctx.lineTo(0, pw / 2); ctx.stroke();
        if (hash(pk2, 12) < 0.6) {
          ctx.fillStyle = css(rgb(GREEN), 0.55 + 0.4 * Math.sin(clock * 2 + pk2));
          ctx.beginPath(); ctx.arc(ph * 0.22, pw * 0.22, Math.max(1, pw * 0.08), 0, TAU); ctx.fill();
        }
        ctx.restore();
      }
      // Packets running along them.
      for (var j = packets.length - 1; j >= 0; j--) {
        var pk = packets[j];
        if (pk.t < -0.02 || pk.t > 1.02) { packets.splice(j, 1); continue; }
        var p = along(pk.k, Math.max(0, Math.min(1, pk.t)), length);
        var rr = Math.max(2.5, R * (pk.big ? 0.05 : 0.03));
        var g = ctx.createRadialGradient(p[0], p[1], 0, p[0], p[1], rr * 3);
        g.addColorStop(0, css(pk.colour, 0.9)); g.addColorStop(1, css(pk.colour, 0));
        ctx.fillStyle = g; ctx.beginPath(); ctx.arc(p[0], p[1], rr * 3, 0, TAU); ctx.fill();
        ctx.fillStyle = css(mix(pk.colour, [255, 255, 255], 0.6), 0.95);
        ctx.beginPath(); ctx.arc(p[0], p[1], rr * 0.45, 0, TAU); ctx.fill();
      }
    }

    function drawBody(rotA, rotB) {
      // The housing, a soft green glow round it.
      var halo = ctx.createRadialGradient(cx, cy, R * 0.9, cx, cy, R * 1.35);
      halo.addColorStop(0, "rgba(47,209,138,0.10)"); halo.addColorStop(1, "rgba(47,209,138,0)");
      ctx.fillStyle = halo; ctx.beginPath(); ctx.arc(cx, cy, R * 1.35, 0, TAU); ctx.fill();
      ctx.fillStyle = "#0a0c0d"; ctx.beginPath(); ctx.arc(cx, cy, R, 0, TAU); ctx.fill();
      ctx.strokeStyle = "#3c4043"; ctx.lineWidth = Math.max(1, R * 0.008); ctx.stroke();
      // The segmented band, a green tick in each segment, turning slowly.
      var segs = 36, r1 = R * 0.84, r2 = R * 0.95, gap = 0.012;
      for (var i = 0; i < segs; i++) {
        var a0 = rotA + i / segs * TAU + gap, a1 = rotA + (i + 1) / segs * TAU - gap;
        ctx.beginPath(); ctx.arc(cx, cy, r2, a0, a1); ctx.arc(cx, cy, r1, a1, a0, true); ctx.closePath();
        ctx.fillStyle = i % 9 === 0 ? "#22272a" : "#16191b"; ctx.fill();
        ctx.strokeStyle = "#2c3134"; ctx.lineWidth = 1; ctx.stroke();
        var am = (a0 + a1) / 2, rm = (r1 + r2) / 2, tl = R * 0.018;
        ctx.strokeStyle = "rgba(47,209,138,0.7)"; ctx.lineWidth = Math.max(1, R * 0.008);
        ctx.beginPath();
        ctx.moveTo(cx + Math.cos(am) * (rm - tl), cy + Math.sin(am) * (rm - tl));
        ctx.lineTo(cx + Math.cos(am) * (rm + tl), cy + Math.sin(am) * (rm + tl));
        ctx.stroke();
      }
      // The well the orb sits in, and the fine scale round it, turning the
      // other way.
      ctx.fillStyle = "#050607"; ctx.beginPath(); ctx.arc(cx, cy, R * 0.82, 0, TAU); ctx.fill();
      ctx.strokeStyle = "#25292c"; ctx.lineWidth = 1; ctx.stroke();
      var ticks = R < 60 ? 60 : 150;
      ctx.beginPath();
      for (var t = 0; t < ticks; t++) {
        var a = rotB + t / ticks * TAU, long = t % 5 === 0;
        var ra = R * 0.80, rb = R * (long ? 0.765 : 0.785);
        ctx.moveTo(cx + Math.cos(a) * ra, cy + Math.sin(a) * ra);
        ctx.lineTo(cx + Math.cos(a) * rb, cy + Math.sin(a) * rb);
      }
      ctx.strokeStyle = "rgba(191,214,205,0.28)"; ctx.lineWidth = 1; ctx.stroke();
    }

    function drawNodes(dt) {
      var bs = Math.max(5, R * 0.085);
      for (var i = 0; i < nodes.length; i++) {
        var nd = nodes[i], x = cx + Math.cos(nd.a) * R, y = cy + Math.sin(nd.a) * R;
        nd.alert = Math.max(0, nd.alert - dt / 5000);
        // The stem into the band.
        ctx.strokeStyle = "#4a5155"; ctx.lineWidth = Math.max(1, R * 0.008);
        ctx.beginPath(); ctx.moveTo(x, y);
        ctx.lineTo(cx + Math.cos(nd.a) * R * 0.86, cy + Math.sin(nd.a) * R * 0.86); ctx.stroke();
        ctx.save(); ctx.translate(x, y); ctx.rotate(nd.a + Math.PI / 4 * 0);
        ctx.fillStyle = "#1b1f21"; ctx.strokeStyle = nd.alert > 0 ? css(rgb(nd.colour), 0.5 + nd.alert * 0.5) : "#4f575c";
        ctx.lineWidth = Math.max(1, R * 0.007);
        roundRect(-bs / 2, -bs / 2, bs, bs, bs * 0.2); ctx.fill(); ctx.stroke();
        ctx.fillStyle = "#090b0c"; roundRect(-bs * 0.3, -bs * 0.3, bs * 0.6, bs * 0.6, bs * 0.1); ctx.fill();
        var on = nd.alert > 0 ? nd.colour : GREEN, glow = nd.alert > 0 ? 1 : 0.55 + 0.35 * Math.sin(clock * 1.7 + i);
        ctx.fillStyle = css(rgb(on), glow); ctx.shadowColor = on; ctx.shadowBlur = bs * 0.6;
        ctx.beginPath(); ctx.arc(0, 0, Math.max(1.2, bs * 0.11), 0, TAU); ctx.fill();
        ctx.shadowBlur = 0; ctx.restore();
      }
    }
    function roundRect(x, y, w, h, r) {
      ctx.beginPath();
      ctx.moveTo(x + r, y); ctx.lineTo(x + w - r, y); ctx.quadraticCurveTo(x + w, y, x + w, y + r);
      ctx.lineTo(x + w, y + h - r); ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
      ctx.lineTo(x + r, y + h); ctx.quadraticCurveTo(x, y + h, x, y + h - r);
      ctx.lineTo(x, y + r); ctx.quadraticCurveTo(x, y, x + r, y); ctx.closePath();
    }

    // The orb: rows of dots at the latitudes of a sphere, each row a signal
    // line that jitters, rougher toward the top, paler at the top and greener
    // and fainter toward the bottom.
    var pale = rgb(PALE), soft = rgb(SOFT), green = rgb(GREEN);
    function drawOrb() {
      var r0 = R * 0.70, step = Math.max(4, R * 0.045);
      var tick = Math.floor(clock * 9);                 // the jitter changes nine times a second
      var low = R < 60;
      var prevRow = null;
      for (var j = 0; j < ROWS; j++) {
        var f = j / (ROWS - 1);
        var lat = (78 - f * 158) * Math.PI / 180;
        var hw = r0 * Math.cos(lat), yc = cy - r0 * Math.sin(lat) * 0.96;
        var count = Math.max(4, Math.round(hw * 2 / step));
        var colour = f < 0.5 ? mix(pale, soft, f * 2) : mix(soft, green, (f - 0.5) * 2);
        var alpha = 0.95 - 0.5 * f;
        // A wave from pulse(): it runs down through the rows in its colour.
        var boost = 0;
        for (var w = 0; w < waves.length; w++) {
          var d = f - waves[w].t * 1.3 + 0.15, hit = Math.exp(-d * d / 0.012);
          if (hit > boost) { boost = hit; colour = mix(colour, waves[w].colour, hit * 0.9); }
        }
        var rough = 0.016 + 0.034 * Math.max(0, 1 - f * 2.0) + 0.03 * boost;
        var row = [];
        for (var i = 0; i <= count; i++) {
          var u = i / count, x = cx - hw + u * hw * 2;
          var edge = Math.sin(Math.PI * u);           // quiet at the ends, where the row meets the sphere's edge
          var sig = Math.sin(u * 9 + clock * 1.6 * Math.max(0.5, pace) + j * 0.9) * 0.55
                  + Math.sin(u * 23 - clock * 2.3 * Math.max(0.5, pace) + j * 1.7) * 0.25
                  + (hash(i + j * 97, tick) - 0.5) * 0.9;
          var lift = 0;
          if (pointer) {
            var pdx = x - pointer[0], pdy = yc - pointer[1];
            lift = Math.exp(-(pdx * pdx + pdy * pdy) / (R * R * 0.04)) * excite;
          }
          var y = yc + sig * R * rough * edge - lift * R * 0.06;
          row.push([x, y]);
        }
        ctx.strokeStyle = css(colour, alpha * 0.55); ctx.lineWidth = Math.max(0.6, R * 0.004);
        ctx.beginPath();
        for (var p = 0; p < row.length; p++) { if (p) ctx.lineTo(row[p][0], row[p][1]); else ctx.moveTo(row[p][0], row[p][1]); }
        ctx.stroke();
        if (!low) {
          ctx.fillStyle = css(colour, alpha);
          ctx.beginPath();
          var dot = Math.max(0.9, R * 0.0085) * (1 + boost * 0.6);
          for (var q = 0; q < row.length; q++) { ctx.moveTo(row[q][0] + dot, row[q][1]); ctx.arc(row[q][0], row[q][1], dot, 0, TAU); }
          ctx.fill();
        }
        // In the lower half the rows are knitted together, a mesh going dim.
        if (prevRow && f > 0.55 && !low) {
          ctx.strokeStyle = css(colour, 0.18 * (1 - f) + 0.05); ctx.lineWidth = 0.6;
          ctx.beginPath();
          for (var m = 0; m < row.length; m += 2) {
            if (hash(m + j * 31, Math.floor(clock * 2)) < 0.45) continue;
            var o2 = prevRow[Math.min(prevRow.length - 1, Math.round(m / row.length * prevRow.length))];
            ctx.moveTo(row[m][0], row[m][1]); ctx.lineTo(o2[0], o2[1]);
          }
          ctx.stroke();
        }
        prevRow = row;
      }
    }

    // A bright arc running round inside the rim, a dot at its head.
    function drawRunner() {
      var head = clock * 0.55 * Math.max(0.5, pace), len = 0.75, r = R * 0.975;
      for (var i = 0; i < 18; i++) {
        var a0 = head - len + len * i / 18, a1 = head - len + len * (i + 1) / 18;
        ctx.strokeStyle = css(rgb(MINT), 0.06 + 0.7 * Math.pow(i / 18, 2));
        ctx.lineWidth = Math.max(1.5, R * 0.018); ctx.lineCap = "round";
        ctx.beginPath(); ctx.arc(cx, cy, r, a0, a1); ctx.stroke();
      }
      ctx.lineCap = "butt";
      var hx = cx + Math.cos(head) * r, hy = cy + Math.sin(head) * r;
      ctx.fillStyle = "#e6fff3"; ctx.shadowColor = MINT; ctx.shadowBlur = R * 0.06;
      ctx.beginPath(); ctx.arc(hx, hy, Math.max(1.5, R * 0.016), 0, TAU); ctx.fill(); ctx.shadowBlur = 0;
    }

    // Words round the rim, each letter turned to the circle.
    function drawLabels() {
      if (!labels.length || R < 90) return;
      var size2 = Math.max(9, R * 0.045), r = R * 1.16;
      ctx.font = "500 " + size2.toFixed(1) + 'px "JetBrains Mono", ui-monospace, Consolas, monospace';
      ctx.fillStyle = "rgba(125,255,192,0.72)"; ctx.textAlign = "center"; ctx.textBaseline = "middle";
      var spots = [-1.05, 2.55, 0.95, -2.3];
      for (var l = 0; l < labels.length && l < spots.length; l++) {
        var text = labels[l], per = size2 * 1.05 / r, a = spots[l] - per * (text.length - 1) / 2;
        for (var i = 0; i < text.length; i++, a += per) {
          ctx.save(); ctx.translate(cx + Math.cos(a) * r, cy + Math.sin(a) * r); ctx.rotate(a + Math.PI / 2);
          ctx.fillText(text[i], 0, 0); ctx.restore();
        }
      }
    }

    function drawStars() {
      for (var i = 0; i < stars.length; i++) {
        var st = stars[i];
        var x = st.x * W + Math.sin(clock * 0.12 + st.p) * 14, y = st.y * H + Math.cos(clock * 0.1 + st.p) * 10;
        ctx.fillStyle = css(rgb(MINT), 0.12 + 0.25 * (0.5 + 0.5 * Math.sin(clock * 0.8 + st.p)));
        ctx.beginPath(); ctx.arc(x, y, st.r, 0, TAU); ctx.fill();
      }
    }

    function drawPings(dt) {
      for (var i = pings.length - 1; i >= 0; i--) {
        var pg = pings[i]; pg.t += dt / 1200;
        if (pg.t >= 1) { pings.splice(i, 1); continue; }
        ctx.strokeStyle = css(pg.colour, 0.8 * (1 - pg.t)); ctx.lineWidth = Math.max(1, R * 0.012);
        ctx.beginPath(); ctx.arc(cx, cy, R * (0.2 + pg.t * 0.62), 0, TAU); ctx.stroke();
      }
    }

    function draw(now) {
      if (!alive) return;
      var dt = last ? Math.min(64, now - last) : 16;
      last = now;
      clock += dt / 1000 * (0.6 + 0.4 * pace);
      excite += ((pointer ? 1 : 0) - excite) * Math.min(1, dt / 250);
      frames += 1;
      canvas.dataset.frames = String(frames);
      canvas.dataset.excite = excite.toFixed(2);
      if (now - sent > packetEvery) { sent = now; send(opts.calm ? GREEN : (Math.random() < 0.8 ? GREEN : MINT), false); }
      for (var p = 0; p < packets.length; p++) packets[p].t += packets[p].dir * packets[p].speed * dt / 1000;
      for (var w = waves.length - 1; w >= 0; w--) { waves[w].t += dt / 1800; if (waves[w].t > 1) waves.splice(w, 1); }
      ctx.clearRect(0, 0, W, H);
      if (stars.length) drawStars();
      var length = reach ? R * reach : far() - R;
      drawCables(length);
      drawBody(clock * 0.05, -clock * 0.08);
      drawRunner();
      drawNodes(dt);
      drawOrb();
      drawPings(dt);
      drawLabels();
      raf = root.requestAnimationFrame(draw);
    }

    var listeners = [];
    function on(target, type, fn, options) { target.addEventListener(type, fn, options); listeners.push([target, type, fn, options]); }
    if (opts.interactive) {
      canvas.style.cursor = "crosshair";
      on(canvas, "pointermove", function (e) {
        var box = canvas.getBoundingClientRect(), x = e.clientX - box.left, y = e.clientY - box.top;
        pointer = Math.hypot(x - cx, y - cy) < R * 0.8 ? [x, y] : null;
      });
      on(canvas, "pointerleave", function () { pointer = null; });
      on(canvas, "click", function (e) {
        var box = canvas.getBoundingClientRect();
        if (Math.hypot(e.clientX - box.left - cx, e.clientY - box.top - cy) > R * 1.05) return;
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
    raf = root.requestAnimationFrame(draw);
    function stop() {
      alive = false;
      root.cancelAnimationFrame(raf);
      listeners.forEach(function (l) { l[0].removeEventListener(l[1], l[2], l[3]); });
      if (watcher) watcher.disconnect();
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
