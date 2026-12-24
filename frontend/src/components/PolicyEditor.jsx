import React, { useState } from "react";
import Icon from "./icons.jsx";

export default function PolicyEditor({ policy, onSave, onClose }) {
  const [text, setText] = useState(JSON.stringify(policy, null, 2));
  const [error, setError] = useState(null);
  const [saving, setSaving] = useState(false);

  const handleSave = async () => {
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch (err) {
      setError(`Invalid JSON: ${err.message}`);
      return;
    }
    setError(null);
    setSaving(true);
    try {
      await onSave(parsed);
    } catch (err) {
      // A refused policy (v0.16) names each problem; show them one per line.
      const problems = err.detail?.problems;
      setError(Array.isArray(problems) && problems.length
        ? { title: err.detail.message || "policy refused", problems }
        : err.message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="policy-modal-overlay beside" onClick={onClose}>
      <div className="policy-modal" onClick={(e) => e.stopPropagation()}>
        <div className="policy-modal-head">
          <div className="policy-modal-title">Edit policy</div>
          <button className="drawer-close" onClick={onClose} aria-label="Close"><Icon name="close" size={14} /></button>
        </div>
        <textarea
          className="policy-textarea"
          value={text}
          onChange={(e) => setText(e.target.value)}
          spellCheck={false}
        />
        {error && typeof error === "string" && <div className="policy-error">{error}</div>}
        {error && typeof error === "object" && (
          <div className="policy-error">
            <div>{error.title}:</div>
            <ul className="policy-problems">
              {error.problems.map((p) => <li key={p}>{p}</li>)}
            </ul>
          </div>
        )}
        <div className="policy-modal-foot">
          <button className="btn" onClick={onClose}>Cancel</button>
          <button className="btn primary" onClick={handleSave} disabled={saving}>
            {saving ? "Saving…" : "Save and rescan"}
          </button>
        </div>
      </div>
    </div>
  );
}
