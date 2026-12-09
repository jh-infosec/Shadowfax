import React, { useEffect, useRef, useState } from "react";

// The detection meter in the top bar (v1.32). Open alerts by severity, each
// with a level bar; the split between alerts about machines (AI agents,
// service accounts) and about people; and, when the engine raises something
// new, the tile for its severity lights, its number counts up, and a tone
// plays for critical, high and medium, which a switch turns off.
//
// "New" is a count that went up since the last refresh, for whatever reason:
// a filter in the table doesn't change it, and a reset (counts going down)
// is never news.

const LEVELS = [
  ["critical", "Critical"],
  ["high", "High"],
  ["medium", "Medium"],
  ["low", "Low"],
  ["info", "Info"],
];
const SOUND_KEY = "shadowfax.sound";
const HIT_MS = 2200;

function readSound() {
  try {
    return window.localStorage.getItem(SOUND_KEY) !== "off";
  } catch {
    return true;
  }
}

// Tones made here, not loaded: a pair for critical, one for high, a soft one
// for medium. Quiet, short, and never more than one cue at a time.
let audio = null;
function tone(ctx, freq, start, dur, gain, type) {
  const osc = ctx.createOscillator();
  const amp = ctx.createGain();
  osc.type = type;
  osc.frequency.setValueAtTime(freq, ctx.currentTime + start);
  amp.gain.setValueAtTime(0.0001, ctx.currentTime + start);
  amp.gain.exponentialRampToValueAtTime(gain, ctx.currentTime + start + 0.015);
  amp.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + start + dur);
  osc.connect(amp).connect(ctx.destination);
  osc.start(ctx.currentTime + start);
  osc.stop(ctx.currentTime + start + dur + 0.02);
}

export function playCue(severity) {
  try {
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (!Ctx) return false;
    audio = audio || new Ctx();
    if (audio.state === "suspended") audio.resume();
    if (severity === "critical") {
      tone(audio, 987.8, 0, 0.16, 0.07, "triangle");
      tone(audio, 740.0, 0.17, 0.24, 0.07, "triangle");
    } else if (severity === "high") {
      tone(audio, 740.0, 0, 0.2, 0.055, "triangle");
    } else if (severity === "medium") {
      tone(audio, 523.3, 0, 0.12, 0.035, "sine");
    } else {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

function useCountUp(value, active) {
  const [shown, setShown] = useState(value);
  const from = useRef(value);
  useEffect(() => {
    const start = from.current;
    from.current = value;
    const reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (!active || reduce || start === value) {
      setShown(value);
      return undefined;
    }
    let raf = 0;
    const t0 = performance.now();
    const step = (t) => {
      const k = Math.min(1, (t - t0) / 700);
      const eased = 1 - Math.pow(1 - k, 3);
      setShown(Math.round(start + (value - start) * eased));
      if (k < 1) raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [value, active]);
  return shown;
}

function Level({ level, label, count, total, hit }) {
  const shown = useCountUp(count, Boolean(hit));
  const share = total > 0 ? Math.max(count > 0 ? 6 : 0, Math.round((count / total) * 100)) : 0;
  return (
    <div className={`meter-level ${level}${count ? "" : " zero"}${hit ? " hit" : ""}`}
         title={`${count} open ${label.toLowerCase()} alert${count === 1 ? "" : "s"}`}>
      <span className="meter-label">{label}</span>
      <span className="meter-count">
        {shown}
        {hit && <span className="meter-delta" key={hit.at}>+{hit.n}</span>}
      </span>
      <span className="meter-bar"><span style={{ width: `${share}%` }} /></span>
    </div>
  );
}

export default function ThreatMeter({ counts, origins, connected }) {
  const [sound, setSound] = useState(readSound);
  const [hits, setHits] = useState({});
  const [flash, setFlash] = useState(null);
  const prev = useRef(null);
  const lastCue = useRef(0);
  const soundRef = useRef(sound);
  soundRef.current = sound;
  // The fade timers outlive the refresh that started them: a later refresh
  // or a flip of the sound switch mustn't leave a level lit for good.
  const timers = useRef(new Set());
  useEffect(() => () => timers.current.forEach(clearTimeout), []);

  const c = counts || {};
  const total = LEVELS.reduce((n, [k]) => n + (c[k] || 0), 0);

  useEffect(() => {
    if (!counts) return undefined;
    const before = prev.current;
    prev.current = counts;
    if (!before) return undefined;          // the first look learns, it isn't news
    const now = Date.now();
    const fresh = {};
    for (const [k] of LEVELS) {
      const n = (counts[k] || 0) - (before[k] || 0);
      if (n > 0) fresh[k] = { n, at: now };
    }
    const worst = LEVELS.map(([k]) => k).find((k) => fresh[k]);
    if (!worst) return undefined;
    setHits((h) => ({ ...h, ...fresh }));
    setFlash({ level: worst, at: now });
    if (soundRef.current && now - lastCue.current > 1500) {
      lastCue.current = now;
      playCue(worst);
    }
    const timer = setTimeout(() => {
      timers.current.delete(timer);
      setHits((h) => {
        const left = { ...h };
        for (const k of Object.keys(fresh)) if (left[k] && left[k].at === now) delete left[k];
        return left;
      });
      setFlash((f) => (f && f.at === now ? null : f));
    }, HIT_MS);
    timers.current.add(timer);
    return undefined;
  }, [counts]);

  const toggleSound = () => {
    const next = !sound;
    setSound(next);
    try {
      window.localStorage.setItem(SOUND_KEY, next ? "on" : "off");
    } catch {
      /* the choice holds for this visit */
    }
    if (next) playCue("medium");            // so you hear what it sounds like
  };

  const o = origins || {};
  const machine = o.machine || 0;
  const human = o.human || 0;
  const split = machine + human > 0 ? Math.round((machine / (machine + human)) * 100) : 50;

  return (
    <div className={`meter stats${flash ? ` flash ${flash.level}` : ""}`} role="group" aria-label="Open alerts by severity">
      {flash && <span className="meter-scan" key={flash.at} />}
      <div className="meter-head">
        <span className={`meter-live${connected ? " on" : ""}`} />
        <span className="meter-title">Detections</span>
        <button type="button" className={`meter-sound${sound ? " on" : ""}`} onClick={toggleSound}
                aria-pressed={sound} title={sound ? "Sound on for new detections: click to mute" : "Sound off: click to hear new detections"}>
          <svg viewBox="0 0 16 16" width="12" height="12" aria-hidden="true">
            <path d="M2 6h2.5L8 3v10L4.5 10H2z" fill="currentColor" />
            {sound
              ? <path d="M10.5 5.5a3.5 3.5 0 0 1 0 5M12.5 3.5a6.3 6.3 0 0 1 0 9" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" />
              : <path d="M10.5 6l4 4m0-4l-4 4" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" />}
          </svg>
        </button>
      </div>
      <div className="meter-levels">
        {LEVELS.filter(([k]) => k !== "info" || (c.info || 0) > 0).map(([k, label]) => (
          <Level key={k} level={k} label={label} count={c[k] || 0} total={total} hit={hits[k]} />
        ))}
      </div>
      <div className="meter-origin" title={`${machine} alerts about machines (AI agents, service accounts), ${human} about people`}>
        <span className="meter-origin-label">machine <b>{machine}</b></span>
        <span className="meter-origin-bar"><span style={{ width: `${split}%` }} /></span>
        <span className="meter-origin-label"><b>{human}</b> human</span>
      </div>
    </div>
  );
}
