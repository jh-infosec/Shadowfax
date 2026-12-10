import React, { useEffect, useRef } from "react";
// v1.35: the rotating world, made by make_globe.py. It is a plain script that
// puts ShadowfaxGlobe on window, so the desktop app's connect page can use the
// very same file.
import "../globe.js";

// Arcs leap between cities and light up where they land. With `calm` the
// ambient ones stay blue and only `pulse` ({level, at}, a new alert) sends a
// warm one. `interactive` (v1.36): drag to turn, wheel or pinch to zoom,
// double-click to put it back. `anchor` (a ref) and `zoomMax` (v1.37): a canvas
// bigger than the globe, the anchor marking where it sits. Decorative, so
// hidden from screen readers.
export default function Globe({ className = "", tilt = 18, speed = 6, centre = 15, every = 420, calm = false,
                                pulse = null, interactive = false, sparks = 18, anchor = null, zoomMax }) {
  const ref = useRef(null);
  const handle = useRef(null);
  useEffect(() => {
    const engine = window.ShadowfaxGlobe;
    if (!ref.current || !engine) return undefined;
    const stop = engine.start(ref.current, { tilt, speed, centre, every, calm, interactive, sparks,
                                             anchor: anchor ? anchor.current : null, zoomMax });
    handle.current = stop;
    return () => { handle.current = null; stop(); };
  }, [tilt, speed, centre, every, calm, interactive, sparks, anchor, zoomMax]);
  useEffect(() => {
    if (!pulse || !handle.current || !handle.current.pulse) return;
    handle.current.pulse(pulse.level);
    // Counted on the canvas, so a test can see an alert reached the globe.
    if (ref.current) ref.current.dataset.pulses = String(Number(ref.current.dataset.pulses || 0) + 1);
  }, [pulse]);
  return <canvas ref={ref} className={`globe ${className}`.trim()} aria-hidden="true" data-globe="on"
                 title={interactive ? "Drag to turn, scroll to zoom, double-click to reset" : undefined} />;
}
