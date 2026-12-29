import React, { forwardRef, useEffect, useImperativeHandle, useRef } from "react";

// v1.66.6: light running outwards from the core through the cables, two rings at
// a time, as on the JHinfosec site. `lit` is the picture of the cables lit from
// inside (white, as strong as the light is): each ring shows only where there's
// a cable to carry it. The core tells it where it sits (place). It keeps its own
// time, at the screen's own pace: at the core's 30 frames a second a ring this
// quick is seen to step. `hold` stands it still.
const EVERY = 2.5;        // seconds from the rim to the far end
const REACH = 4.6;        // how far that is, in core radii
const WIDE = [7.4, 2.7, 11.6];     // where the core sits in the picture, and the picture's width, in radii

export default forwardRef(function Ripple({ lit, slow = false, hold = false }, ref) {
  const canvas = useRef(null);
  const at = useRef({ x: 0, y: 0, r: 0, k: 1, mask: null, picture: null, clock: 0 });

  const shape = () => {
    const a = at.current;
    const c = canvas.current;
    if (!c || !a.r || !a.picture || !a.picture.naturalWidth || !c.width) return;
    const mask = document.createElement("canvas");
    mask.width = c.width;
    mask.height = c.height;
    const g = mask.getContext("2d");
    const wide = WIDE[2] * a.r * a.k;
    g.drawImage(a.picture, (a.x - WIDE[0] * a.r) * a.k, (a.y - WIDE[1] * a.r) * a.k, wide, (wide * a.picture.naturalHeight) / a.picture.naturalWidth);
    g.globalCompositeOperation = "source-in";
    g.fillStyle = "#6bffcf";
    g.fillRect(0, 0, mask.width, mask.height);
    // The light gets out of the cable a little: a soft copy under the sharp
    // one, made once here so no frame has to blur anything.
    const lamp = document.createElement("canvas");
    lamp.width = c.width;
    lamp.height = c.height;
    const l = lamp.getContext("2d");
    l.globalCompositeOperation = "lighter";
    l.filter = `blur(${Math.max(2, a.r * a.k * 0.035)}px)`;
    l.drawImage(mask, 0, 0);
    l.drawImage(mask, 0, 0);
    l.filter = "none";
    l.drawImage(mask, 0, 0);
    l.drawImage(mask, 0, 0);
    // Where the picture of the cables fades out (styles.css), so does this.
    const up = (a.y - WIDE[1] * a.r) * a.k;
    const tall = 5.7 * a.r * a.k;
    const fade = l.createLinearGradient(0, up, 0, up + tall);
    [[0.005, 0], [0.09, 1], [0.88, 1], [0.995, 0]].forEach(([where, much]) => fade.addColorStop(where, `rgba(0,0,0,${much})`));
    l.globalCompositeOperation = "destination-in";
    l.fillStyle = fade;
    l.fillRect(0, 0, lamp.width, lamp.height);
    a.mask = lamp;
  };

  const draw = () => {
    const a = at.current;
    const c = canvas.current;
    if (!c || !a.mask) return;
    const g = c.getContext("2d");
    g.globalCompositeOperation = "source-over";
    g.clearRect(0, 0, c.width, c.height);
    for (let i = 0; i < 2; i += 1) {
      const t = (a.clock / (slow ? EVERY * 2 : EVERY) + i / 2) % 1;
      const r = a.r * (1 + REACH * t) * a.k;
      const strong = 0.43 * Math.min(1, 0.35 + t / 0.2) * Math.min(1, t / 0.05) * Math.min(1, (1 - t) / 0.35);
      const ring = g.createRadialGradient(a.x * a.k, a.y * a.k, r * 0.62, a.x * a.k, a.y * a.k, r);
      ring.addColorStop(0, "rgba(255,255,255,0)");
      ring.addColorStop(0.65, `rgba(255,255,255,${strong})`);
      ring.addColorStop(1, "rgba(255,255,255,0)");
      g.fillStyle = ring;
      g.beginPath();
      g.arc(a.x * a.k, a.y * a.k, r, 0, 7);
      g.fill();
    }
    g.globalCompositeOperation = "source-in";
    g.drawImage(a.mask, 0, 0);
  };

  useEffect(() => {
    if (hold) return undefined;
    let raf = 0;
    let last = 0;
    const tick = (now) => {
      raf = requestAnimationFrame(tick);
      const gone = now - last;
      if (gone < 14) return;      // 60 a second is plenty, whatever the screen can do
      last = now;
      at.current.clock += Math.min(gone, 100) / 1000;
      draw();
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [hold, slow]);

  useEffect(() => {
    const picture = new Image();
    picture.onload = shape;
    at.current.picture = picture;
    picture.src = lit;
    return () => { picture.onload = null; };
  }, [lit]);

  useImperativeHandle(ref, () => ({
    place(x, y, r) {
      const c = canvas.current;
      if (!c) return;
      const w = c.clientWidth;
      const h = c.clientHeight;
      // It's a glow, so a small canvas stretched over the screen looks the same.
      const k = Math.min(1, 900 / Math.max(1, w));
      Object.assign(at.current, { x, y, r, k });
      c.width = Math.round(w * k);
      c.height = Math.round(h * k);
      shape();
      draw();
    },
  }));

  return <canvas ref={canvas} className="sc-ripple" aria-hidden="true" />;
});
