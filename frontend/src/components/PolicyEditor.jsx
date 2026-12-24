import React, { useCallback, useEffect, useRef, useState } from "react";
import Icon from "./icons.jsx";

export default function PolicyEditor({ policy, onSave, onClose, guard }) {
  const [start] = useState(() => JSON.stringify(policy, null, 2));
  const [text, setText] = useState(start);
  // v1.58: closing with changes in the box asks first, whichever way it's
  // closed: the button, the X, a click beside it, or leaving the page.
  const [asking, setAsking] = useState(false);
  const keep = useRef(null);
  const changed = text !== start;
  const close = useCallback(() => (changed ? setAsking(true) : onClose()), [changed, onClose]);
  // The sidebar asks here before it opens something else.
  useEffect(() => {
    if (!guard) return undefined;
    guard.current = () => {
      if (changed) setAsking(true);
      return !changed;
    };
    return () => { guard.current = null; };
  }, [guard, changed]);
  useEffect(() => { if (asking) keep.current?.focus(); }, [asking]);
  useEffect(() => {
    if (!changed) return undefined;
    const warn = (e) => { e.preventDefault(); e.returnValue = ""; };
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [changed]);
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
    <div className="policy-modal-overlay beside" onClick={close}>
      <div className="policy-modal" onClick={(e) => e.stopPropagation()}>
        <div className="policy-modal-head">
          <div className="policy-modal-title">Edit policy</div>
          <button className="drawer-close" onClick={close} aria-label="Close"><Icon name="close" size={14} /></button>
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
        {asking ? (
          <div className="policy-modal-foot" role="alertdialog" aria-label="Unsaved changes">
            <span className="policy-unsaved">Your changes aren&apos;t saved.</span>
            <button className="btn danger" onClick={onClose}>Throw them away</button>
            <button className="btn primary" ref={keep} onClick={() => setAsking(false)}>Keep editing</button>
          </div>
        ) : (
          <div className="policy-modal-foot">
            {changed && <span className="policy-unsaved">Unsaved changes</span>}
            <button className="btn" onClick={close}>Cancel</button>
            <button className="btn primary" onClick={handleSave} disabled={saving}>
              {saving ? "Saving…" : "Save and rescan"}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
