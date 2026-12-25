import React, { useEffect, useRef } from "react";
import { getPref } from "../prefs.js";

// v1.57: the wall the panels hang in front of. It moves a little against the
// pointer, so there is air between it and them, as on the sign-in. Only the
// wall moves: nothing you read or click does. Still when less motion is asked for.
export default function Room() {
  const ref = useRef(null);
  useEffect(() => {
    const still = window.matchMedia("(prefers-reduced-motion: reduce)");
    let raf = 0, last = 0, x = 0, y = 0, tx = 0, ty = 0;
    // At most 30 times a second, and nothing at all once it has settled.
    const step = (now) => {
      if (now - last < 31) { raf = requestAnimationFrame(step); return; }
      last = now;
      x += (tx - x) * 0.2;
      y += (ty - y) * 0.2;
      if (ref.current) ref.current.style.transform = `translate3d(${(-x * 16).toFixed(2)}px, ${(-y * 11).toFixed(2)}px, 0)`;
      raf = Math.abs(tx - x) + Math.abs(ty - y) > 0.01 ? requestAnimationFrame(step) : 0;
    };
    const move = (e) => {
      if (still.matches || getPref("motion") === "off") return;
      tx = (e.clientX / window.innerWidth) * 2 - 1;
      ty = (e.clientY / window.innerHeight) * 2 - 1;
      if (!raf) raf = requestAnimationFrame(step);
    };
    window.addEventListener("pointermove", move, { passive: true });
    return () => { window.removeEventListener("pointermove", move); cancelAnimationFrame(raf); };
  }, []);
  return <div className="room" ref={ref} aria-hidden="true" />;
}
