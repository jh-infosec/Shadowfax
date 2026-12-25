import React, { useEffect, useRef } from "react";
import { usePref } from "../prefs.js";

// v1.62: Shadowfax's mark, cut through the bar's steel, with light under it
// that moves like water, from left to right. The steel is a picture; so is the
// light under it (con-mark.webp, scene/bar.py), walls and all, and this only
// says how bright each part of that is. A canvas of 56 by 50, 24 times a
// second, nothing while the page is hidden, and still when less motion is
// asked for.
const W = 56, H = 50;
const DEEP = [2, 30, 26], MID = [38, 206, 160], CREST = [226, 255, 245];

export function water(out, t) {
  for (let y = 0, i = 0; y < H; y++) {
    for (let x = 0; x < W; x++, i += 4) {
      // The surface drifts right and sways as it goes; where its ripples
      // cross, the light gathers in thin bright lines, as on a pool's floor.
      const u = x * 0.215 - t * 1.9;
      const sway = Math.sin(y * 0.24 + t * 0.7) * 0.9 + Math.sin(u * 0.55 + y * 0.16) * 0.8;
      const a = Math.sin(u + sway), b = Math.sin(u * 1.5 + y * 0.31 - t * 0.4 + sway * 1.2);
      const line = (1 - Math.abs(a * 0.6 + b * 0.4)) ** 4;
      const swell = 0.5 + 0.5 * Math.sin(u * 0.5 - y * 0.05 + 1.1);
      const v = Math.min(1, 0.16 + 0.40 * swell + 0.62 * line * (0.45 + 0.55 * swell));
      const [p, q, k] = v < 0.62 ? [DEEP, MID, v / 0.62] : [MID, CREST, (v - 0.62) / 0.38];
      out[i] = p[0] + (q[0] - p[0]) * k;
      out[i + 1] = p[1] + (q[1] - p[1]) * k;
      out[i + 2] = p[2] + (q[2] - p[2]) * k;
      out[i + 3] = 255;
    }
  }
}

export default function Mark() {
  const ref = useRef(null);
  const [motion] = usePref("motion");
  useEffect(() => {
    const ctx = ref.current && ref.current.getContext("2d");
    if (!ctx) return undefined;
    const img = ctx.createImageData(W, H);
    const less = window.matchMedia("(prefers-reduced-motion: reduce)");
    let raf = 0, last = 0;
    const draw = (t) => { water(img.data, t); ctx.putImageData(img, 0, 0); };
    const step = (now) => {
      if (now - last > 40) { last = now; draw(now / 1000); }
      raf = requestAnimationFrame(step);
    };
    const start = () => { cancelAnimationFrame(raf); if (less.matches || motion === "off") draw(2.4); else raf = requestAnimationFrame(step); };
    start();
    less.addEventListener("change", start);
    return () => { cancelAnimationFrame(raf); less.removeEventListener("change", start); };
  }, [motion]);
  return <span className="brand-mark" aria-hidden="true"><canvas ref={ref} width={W} height={H} /></span>;
}
