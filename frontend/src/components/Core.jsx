import React, { useEffect, useRef } from "react";
// v1.42: the frequency core, the JHinfosec mark drawn live (core.js). It is a
// plain script that puts ShadowfaxCore on window, so the desktop app's
// connect page can use the very same file.
import "../core.js";

// Packets run along the cables; with `calm` they stay green and only `pulse`
// ({level, at}, a new alert) sends a warm one in, with a wave of its colour
// down through the orb. `interactive`: the orb's lines lift toward the
// pointer and a click sends a ping. `anchor` (a ref): a canvas bigger than
// the core, the anchor marking where it sits. Decorative, so hidden from
// screen readers.
export default function Core({ className = "", speed = 1, cables = 22, reach = 0, labels = null, calm = false,
                               pulse = null, interactive = false, anchor = null, stars = 40 }) {
  const ref = useRef(null);
  const handle = useRef(null);
  const words = labels ? labels.join("|") : "";
  useEffect(() => {
    const engine = window.ShadowfaxCore;
    if (!ref.current || !engine) return undefined;
    const stop = engine.start(ref.current, { speed, cables, reach, calm, interactive, stars,
                                             labels: words ? words.split("|") : [],
                                             anchor: anchor ? anchor.current : null });
    handle.current = stop;
    return () => { handle.current = null; stop(); };
  }, [speed, cables, reach, words, calm, interactive, anchor, stars]);
  useEffect(() => {
    if (!pulse || !handle.current || !handle.current.pulse) return;
    handle.current.pulse(pulse.level);
    // Counted on the canvas, so a test can see an alert reached the core.
    if (ref.current) ref.current.dataset.pulses = String(Number(ref.current.dataset.pulses || 0) + 1);
  }, [pulse]);
  return <canvas ref={ref} className={`core ${className}`.trim()} aria-hidden="true" data-core="on"
                 title={interactive ? "Point at the orb to stir it, click to send a ping" : undefined} />;
}
