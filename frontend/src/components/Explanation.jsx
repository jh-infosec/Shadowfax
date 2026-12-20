import React, { useState } from "react";
import Icon from "./icons.jsx";

// Shared "explain this finding" panel, used for both incidents and single
// alerts. It takes a `fetcher` that returns the assistant's reply
// ({ narrative, source, model }) and renders a generate button, a loading
// state, and the narrative with an honest badge saying whether a model wrote
// it or it was generated deterministically.
//
// The assistant explains; it never decides. The copy here reflects that: it is
// an explanation for an analyst, not a verdict or an instruction.

const SOURCE_LABEL = {
  llm: (model) => `Written by ${model || "a language model"}`,
  deterministic: () => "Generated from alert data (no model configured)",
  deterministic_fallback: () => "Generated from alert data (model unavailable)",
};

const DEFAULT_FOOT = "The assistant explains findings for an analyst. It never creates, closes or acts on an alert: you decide what to do.";

export default function Explanation({ fetcher, label = "Explain this finding", foot = DEFAULT_FOOT,
                                      className = "" }) {
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const run = async () => {
    setLoading(true);
    setError(null);
    try {
      setResult(await fetcher());
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className={`explanation ${className}`.trim()}>
      {!result && (
        <button className="btn explain-btn" onClick={run} disabled={loading}>
          {loading ? "Thinking…" : <><Icon name="explain" size={12} /> {label}</>}
        </button>
      )}
      {error && <div className="error-banner">{error}</div>}
      {result && (
        <div className="explanation-body">
          <div className="explanation-head">
            <span className="explanation-badge">
              {(SOURCE_LABEL[result.source] || (() => result.source))(result.model)}
            </span>
            {result.strength && (
              <span className={`strength-badge strength-${result.strength}`}
                    title="How strong the case for harmless is. Not a verdict.">
                case for harmless: {result.strength}
              </span>
            )}
            <button className="explain-regenerate" onClick={run} disabled={loading}>
              {loading ? "…" : <><Icon name="reset" size={12} /> regenerate</>}
            </button>
          </div>
          <div className="explanation-text">{result.narrative}</div>
          {result.source === "llm" && result.points && result.points.length > 0 && (
            <ul className="opinion-points" aria-label="What Shadowfax checked">
              {result.points.map((p, i) => (
                <li key={i} className={`opinion-${p.side}`}>
                  <span className="opinion-side">{p.side === "harmless" ? "for" : "against"}</span> {p.text}
                </li>
              ))}
            </ul>
          )}
          <div className="explanation-foot">{foot}</div>
        </div>
      )}
    </div>
  );
}
