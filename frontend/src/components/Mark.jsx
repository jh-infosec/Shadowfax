import React, { useEffect, useRef } from "react";
import { usePref } from "../prefs.js";

// v1.62: Shadowfax's mark, cut through the bar's steel. v1.66.1: teal liquid
// runs slowly under it. The steel is a picture and so is the hole in it, walls
// and all (con-mark.webp, scene/bar.py); this draws the liquid: a surface that
// folds and swirls as it drifts right, lit from the upper left like the rest
// of the metal, so its swells catch the light and its hollows go dark. A small
// canvas, 24 times a second, and nothing while the page is hidden. When the
// computer asks for less motion it runs at half speed, as the orb does (v1.66.2:
// it stood still, and looked broken beside it); Motion off in Settings stops it.
const W = 84, H = 76;
const DEEP = [4, 104, 106], TEAL = [18, 186, 176], LIT = [96, 250, 232], GLINT = [226, 255, 250];
const height = new Float32Array((W + 1) * (H + 1));

export function liquid(out, t) {
  // The surface. Each fold is bent by a slower one under it, which is what
  // makes it roll like something thick instead of sliding past like stripes.
  for (let y = 0, i = 0; y <= H; y++) {
    for (let x = 0; x <= W; x++, i++) {
      const u = x * 0.125 - t * 0.5, v = y * 0.15;
      const bx = Math.sin(v * 1.35 + t * 0.53) + 0.6 * Math.sin(u * 0.9 - v * 0.7 + t * 0.31);
      const by = Math.sin(u * 1.15 - t * 0.37) + 0.6 * Math.sin(v * 1.6 + u * 0.5 + t * 0.47);
      const fold = Math.sin(u * 1.5 + bx * 1.25) * Math.cos(v * 1.4 + by * 1.15);
      height[i] = fold + 0.38 * Math.sin((u + v) * 2.3 + by * 1.7 - t * 0.6) + 0.2 * Math.sin((u - v) * 4.1 + bx * 2.1 + t * 0.8);
    }
  }
  for (let y = 0, o = 0; y < H; y++) {
    for (let x = 0; x < W; x++, o += 4) {
      const i = y * (W + 1) + x, h = height[i];
      const dx = height[i + 1] - h, dy = height[i + W + 1] - h;
      const facing = (dx * 0.62 + dy * 0.78) * 3.1;                  // towards the light
      const depth = 0.55 + h * 0.27 + facing * 0.42;
      const k = depth < 0 ? 0 : depth > 1 ? 1 : depth;
      const [p, q, m] = k < 0.5 ? [DEEP, TEAL, k * 2] : [TEAL, LIT, k * 2 - 1];
      const shine = facing > 0.6 ? Math.min(0.85, (facing - 0.6) * 1.1) ** 1.6 : 0;
      out[o] = p[0] + (q[0] - p[0]) * m + (GLINT[0] - LIT[0]) * shine;
      out[o + 1] = p[1] + (q[1] - p[1]) * m + (GLINT[1] - p[1]) * shine * 0.6;
      out[o + 2] = p[2] + (q[2] - p[2]) * m + (GLINT[2] - p[2]) * shine * 0.6;
      out[o + 3] = 255;
    }
  }
}

// The liquid's own light on the steel round it: the same picture, very small,
// so each part of the walls takes the colour of what runs beside it, and shown
// only where that light would land (con-spill.webp).
export default function Mark() {
  const ref = useRef(null);
  const near = useRef(null);
  const [motion] = usePref("motion");
  useEffect(() => {
    const ctx = ref.current && ref.current.getContext("2d");
    if (!ctx) return undefined;
    const lit = near.current && near.current.getContext("2d");
    const img = ctx.createImageData(W, H);
    const less = window.matchMedia("(prefers-reduced-motion: reduce)");
    let raf = 0, last = 0, at = 6;
    const draw = (t) => { liquid(img.data, t); ctx.putImageData(img, 0, 0); if (lit) lit.drawImage(ref.current, 0, 0, 14, 12); };
    const step = (now) => {
      if (now - last > 40) { at += Math.min(0.2, (now - last) / 1000) * (less.matches ? 0.8 : 1.6); last = now; draw(at); }
      raf = requestAnimationFrame(step);
    };
    const start = () => { cancelAnimationFrame(raf); if (motion === "off") draw(6); else raf = requestAnimationFrame(step); };
    start();
    less.addEventListener("change", start);
    return () => { cancelAnimationFrame(raf); less.removeEventListener("change", start); };
  }, [motion]);
  return <span className="brand-mark" aria-hidden="true"><canvas ref={near} className="mark-spill" width={14} height={12} /><canvas ref={ref} className="mark-liquid" width={W} height={H} /></span>;
}
