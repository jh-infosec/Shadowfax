import React, { useEffect, useRef } from "react";
// v1.35: the rotating world, made by make_globe.py. It is a plain script that
// puts ShadowfaxGlobe on window, so the desktop app's connect page can use the
// very same file.
import "../globe.js";

// Arcs leap between cities and light up where they land. With `calm` the
// ambient ones stay blue and only `pulse` ({level, at}, a new alert) sends a
// warm one. Decorative, so hidden from screen readers.
export default function Globe({ className = "", tilt = 18, speed = 6, centre = 15, every = 420, calm = false, pulse = null }) {
  const ref = useRef(null);
  const handle = useRef(null);
  useEffect(() => {
    const engine = window.ShadowfaxGlobe;
    if (!ref.current || !engine) return undefined;
    const stop = engine.start(ref.current, { tilt, speed, centre, every, calm });
    handle.current = stop;
    return () => { handle.current = null; stop(); };
  }, [tilt, speed, centre, every, calm]);
  useEffect(() => {
    if (!pulse || !handle.current || !handle.current.pulse) return;
    handle.current.pulse(pulse.level);
    // Counted on the canvas, so a test can see an alert reached the globe.
    if (ref.current) ref.current.dataset.pulses = String(Number(ref.current.dataset.pulses || 0) + 1);
  }, [pulse]);
  return <canvas ref={ref} className={`globe ${className}`.trim()} aria-hidden="true" data-globe="on" />;
}
