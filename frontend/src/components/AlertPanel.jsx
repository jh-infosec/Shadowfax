import React from "react";
import Explanation from "./Explanation.jsx";
import * as api from "../api.js";
import { SEVERITY_COLOUR } from "../constants.js";
import Icon from "./icons.jsx";

// One alert, in full (v1.31). Opened by a click on its row: what happened,
// on what, the evidence, every technique, where it came from, and what the
// analyst can do about it. The agent's name opens the agent.

function Field({ label, children }) {
  return (
    <div className="ap-field">
      <div className="ap-label">{label}</div>
      <div className="ap-value">{children}</div>
    </div>
  );
}

export default function AlertPanel({ alert: a, onClose, onSelectActor, onAcknowledge, onAssign, onNotes, onMute, onReplay,
                                     canAct }) {
  if (!a) return null;
  const tech = a.attack || [];
  return (
    <>
      <div className="ap-overlay" onClick={onClose} />
      <aside className="alert-panel" style={{ "--sev": SEVERITY_COLOUR[a.severity] }}
             aria-label={`${a.severity} alert: ${a.category}`}>
        <div className="ap-band" />
        <div className="ap-head">
          <div>
            <div className="ap-kicker">
              <span className={`sev-pill ${a.severity}`}>{a.severity}</span>
              <span className="ap-time">{a.timestamp.replace("T", " ").slice(0, 19)}</span>
            </div>
            <div className="ap-title">{a.category}</div>
          </div>
          <button className="ap-close" onClick={onClose} aria-label="Close"><Icon name="close" size={14} /></button>
        </div>

        <p className="ap-message">{a.message}</p>

        <div className="ap-grid">
          <Field label="Agent">
            <button className="actor-link" onClick={() => onSelectActor(a.actor_id)}>{a.actor_id}</button>
            <span className="actor-type-badge">{a.actor_type}</span>
          </Field>
          <Field label="Target"><code className="ap-code">{a.target}</code></Field>
          {a.evidence && (
            <Field label="Evidence">
              <pre className="ap-evidence" title="What was actually observed">{a.evidence}</pre>
            </Field>
          )}
          {tech.length > 0 && (
            <Field label="ATLAS / ATT&CK">
              <div className="ap-tech">
                {tech.map((t) => (
                  <a key={t.id} className="ap-tech-item" href={t.url} target="_blank" rel="noreferrer">
                    <span className="attack-badge">{t.id}</span>
                    <span className="ap-tech-name">{t.name}</span>
                    <span className="ap-tech-tactic">{t.tactic}</span>
                  </a>
                ))}
              </div>
            </Field>
          )}
          {a.owasp?.length > 0 && (
            <Field label="OWASP agent risk">
              <div className="ap-tech">
                {a.owasp.map((r) => (
                  <a key={r.id} className="ap-tech-item ap-risk" href={r.url} target="_blank" rel="noreferrer">
                    <span className="attack-badge">{r.id}</span>
                    <span className="ap-tech-name">{r.name}<small>{r.plain}</small></span>
                  </a>
                ))}
              </div>
            </Field>
          )}
          {(a.source_tool || a.suppressed_by) && (
            <Field label="Source">
              {a.source_tool ? `reported by ${a.source_tool}${a.validated === false ? ", unvalidated" : ""}`
                : "raised by Shadowfax"}
              {a.suppressed_by && <span className="muted-badge">muted by rule {a.suppressed_by}</span>}
            </Field>
          )}
          <Field label="Status">
            {a.acknowledged ? `acknowledged${a.acknowledged_by ? ` by ${a.acknowledged_by}` : ""}` : "open"}
            {a.assigned_to ? ` · assigned to ${a.assigned_to}` : ""}
            {a.note_count ? ` · ${a.note_count} note${a.note_count === 1 ? "" : "s"}` : ""}
          </Field>
        </div>

        <div className="ap-actions">
          {canAct && (a.acknowledged
            ? <button className="btn" onClick={() => onAcknowledge(a.id, false)}>Undo acknowledge</button>
            : <button className="btn primary" onClick={() => onAcknowledge(a.id, true)}>Acknowledge</button>)}
          {canAct && !a.assigned_to && <button className="btn" onClick={() => onAssign(a.id)}>Assign to me</button>}
          {(canAct || a.note_count > 0) && (
            <button className="btn" onClick={() => onNotes(a)}>{a.note_count ? `Notes (${a.note_count})` : "Add a note"}</button>
          )}
          {canAct && onMute && !a.suppressed_by && <button className="btn" onClick={() => onMute(a)}>Mute like this</button>}
          {onReplay && a.actor_type === "ai_agent" && a.event_id && <button className="btn" onClick={() => onReplay(a)}>Replay this</button>}
          <button className="btn" onClick={() => onSelectActor(a.actor_id)}>Open the agent <Icon name="arrow" size={12} /></button>
        </div>

        <div className="ap-section">
          <Explanation key={`x-${a.id}`} fetcher={() => api.explainAlert(a.id)} label="Explain this alert" />
          <Explanation
            key={`o-${a.id}`}
            className="second-opinion"
            fetcher={() => api.secondOpinion(a.id)}
            label="Second opinion: argue it's harmless"
            foot="A second opinion makes the strongest honest case that this alert is harmless, so you can weigh both sides. It mutes, closes and decides nothing."
          />
        </div>
      </aside>
    </>
  );
}
