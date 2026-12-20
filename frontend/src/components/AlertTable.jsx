import React, { useEffect, useMemo, useState } from "react";
import { SEVERITY_COLOUR, SEVERITY_ORDER } from "../constants.js";
import Icon from "./icons.jsx";

// The alert list (v1.31: one line per alert). Each row says what, who, on what
// and when; everything else (the full message, the evidence, every technique,
// the analyst's actions in full) is in the alert panel a click on the row
// opens. The agent's name opens the agent instead.

const COLUMNS = [
  ["severity", "Severity"],
  ["category", "Alert"],
  ["actor_id", "Agent"],
  [null, "Target"],
  [null, "What happened"],
  [null, "ATT&CK"],
  ["timestamp", "Time"],
  [null, ""],
];

// v1.34: below this width the target gives way, so "what happened" keeps
// room to be read; the panel still has the target in full.
const WIDE = "(min-width: 1480px)";
function useWide() {
  const query = typeof window !== "undefined" && window.matchMedia ? window.matchMedia(WIDE) : null;
  const [wide, setWide] = useState(query ? query.matches : true);
  useEffect(() => {
    if (!query) return undefined;
    const on = () => setWide(query.matches);
    query.addEventListener("change", on);
    return () => query.removeEventListener("change", on);
  }, []);
  return wide;
}

function shortTime(ts) {
  const t = String(ts || "").replace("T", " ");
  return t.slice(5, 16);       // MM-DD HH:MM; the full time is in the panel
}

export default function AlertTable({ alerts, selectedId, onSelectAlert, onSelectActor, onAcknowledge, onExplain,
                                     onNotes, onMute, canAct }) {
  const wide = useWide();
  const columns = wide ? COLUMNS : COLUMNS.filter(([, label]) => label !== "Target");
  const [sortKey, setSortKey] = useState("timestamp");
  const [sortDir, setSortDir] = useState("desc");

  const sorted = useMemo(() => {
    const copy = [...alerts];
    copy.sort((a, b) => {
      let cmp = 0;
      if (sortKey === "severity") cmp = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
      else if (sortKey === "actor_id") cmp = a.actor_id.localeCompare(b.actor_id);
      else if (sortKey === "category") cmp = a.category.localeCompare(b.category);
      else cmp = new Date(a.timestamp) - new Date(b.timestamp);
      return sortDir === "asc" ? cmp : -cmp;
    });
    return copy;
  }, [alerts, sortKey, sortDir]);

  const handleSort = (key) => {
    if (!key) return;
    if (sortKey === key) setSortDir(sortDir === "asc" ? "desc" : "asc");
    else { setSortKey(key); setSortDir(key === "timestamp" ? "desc" : "asc"); }
  };

  if (!sorted.length) {
    return <div className="empty-state">No alerts match the current filters.</div>;
  }

  return (
    <table className={`alert-table compact${wide ? "" : " narrow"}`}>
      <colgroup>
        <col className="c-sev" /><col className="c-cat" /><col className="c-actor" />{wide && <col className="c-target" />}
        <col className="c-msg" /><col className="c-tech" /><col className="c-time" /><col className="c-act" />
      </colgroup>
      <thead>
        <tr>
          {columns.map(([key, label], i) => (
            <th key={i} onClick={() => handleSort(key)} className={key ? "sortable" : undefined}
                aria-sort={key && sortKey === key ? (sortDir === "asc" ? "ascending" : "descending") : undefined}>
              {label}
              {key && sortKey === key && <span className="sort-arrow"><Icon name={sortDir === "asc" ? "up" : "chevron"} size={11} /></span>}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {sorted.map((a) => {
          const tech = a.attack || [];
          return (
            <tr
              key={a.id}
              className={[`sev-${a.severity}`, a.acknowledged && "acknowledged", a.suppressed_by && "muted",
                          selectedId === a.id && "selected"].filter(Boolean).join(" ")}
              style={{ "--sev": SEVERITY_COLOUR[a.severity] }}
              onClick={() => onSelectAlert(a)}
            >
              <td><span className={`sev-pill ${a.severity}`}>{a.severity}</span></td>
              <td className="cat-badge">
                <span className="cat-id">{a.category}</span>
                {/* Provenance (v0.11): who says so is part of the finding. */}
                {a.source_tool && (
                  <span className="src-badge" title={`reported by ${a.source_tool}`}>via {a.source_tool}</span>
                )}
                {a.source_tool && a.validated === false && (
                  <span className="src-badge unvalidated"
                        title="The emitter is repeating something the subject asserted about itself, not something it verified.">
                    unvalidated
                  </span>
                )}
                {a.suppressed_by && (
                  <span className="muted-badge" title="An active rule mutes this alert. Open Muted alerts for why.">
                    muted
                  </span>
                )}
              </td>
              <td className="actor-cell">
                <button className="actor-link" title={`Open ${a.actor_id}: its timeline, permissions and settings`}
                        onClick={(e) => { e.stopPropagation(); onSelectActor(a.actor_id); }}>
                  {a.actor_id}
                </button>
              </td>
              {wide && <td className="target-cell" title={a.target}>{a.target}</td>}
              <td className="msg-cell" title={a.message}>{a.message}</td>
              <td className="tech-cell">
                {tech.length > 0 && (
                  <a className="attack-badge" href={tech[0].url} target="_blank" rel="noreferrer"
                     title={tech.map((t) => `${t.id} · ${t.name}`).join("\n")} onClick={(e) => e.stopPropagation()}>
                    {tech[0].id}
                  </a>
                )}
                {tech.length > 1 && <span className="tech-more">+{tech.length - 1}</span>}
              </td>
              <td className="time-cell" title={a.timestamp.replace("T", " ")}>{shortTime(a.timestamp)}</td>
              {/* Quick actions. stopPropagation keeps them from opening the
                  panel. Viewers see the state, not the buttons. */}
              <td className="status-cell" onClick={(e) => e.stopPropagation()}>
                <span className="row-state">
                  {a.acknowledged && <span className="ack-badge static" title={a.acknowledged_by
                    ? `acknowledged by ${a.acknowledged_by}` : "acknowledged"}><Icon name="check" size={12} /></span>}
                  {a.assigned_to && <span className="assigned-tag" title={`assigned to ${a.assigned_to}`}>
                    @{a.assigned_to}</span>}
                </span>
                <span className="row-actions">
                  <button className="icon-btn explain-link" title="Explain this alert" aria-label="Explain"
                          onClick={() => onExplain(a)}><Icon name="explain" size={13} /></button>
                  {(a.note_count > 0 || canAct) && (
                    <button className={`icon-btn notes-btn${a.note_count ? " has-notes" : ""}`}
                            title="Case notes: what people checked and decided" aria-label="Notes"
                            onClick={() => onNotes(a)}>
                      <Icon name="note" size={13} />{a.note_count ? <span className="icon-count">{a.note_count}</span> : null}
                    </button>
                  )}
                  {canAct && !a.acknowledged && (
                    <button className="icon-btn ack-btn" title="Acknowledge" aria-label="Acknowledge"
                            onClick={() => onAcknowledge(a.id, true)}><Icon name="check" size={13} /></button>
                  )}
                  {canAct && onMute && !a.suppressed_by && (
                    <button className="icon-btn mute-btn" title="Mute alerts like this one, for a reason, for a while"
                            aria-label="Mute" onClick={() => onMute(a)}><Icon name="mute" size={13} /></button>
                  )}
                </span>
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}
