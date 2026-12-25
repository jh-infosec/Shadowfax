import React from "react";
import switchOn from "../scene/switch-on.webp";
import switchOff from "../scene/switch-off.webp";

// v1.55: a switch on the sign-in's panel, and since v1.62 in Settings, where
// `word` is false because its row already says what it's for.
export default function Toggle({ label, on, onChange, word = true }) {
  return (
    <button type="button" className={`toggle ${on ? "on" : ""}`} role="switch" aria-checked={on} aria-label={label}
            onClick={() => onChange(!on)}>
      {word && <span className="toggle-word">{label}</span>}
      <span className="toggle-seat" aria-hidden="true">
        <img src={switchOff} alt="" style={{ opacity: on ? 0 : 1 }} /><img src={switchOn} alt="" style={{ opacity: on ? 1 : 0 }} />
      </span>
      <span className="toggle-word">{on ? "ON" : "OFF"}</span>
    </button>
  );
}
