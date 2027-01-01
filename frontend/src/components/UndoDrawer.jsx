import React, { useCallback, useEffect, useState } from "react";
import Icon from "./icons.jsx";
import Toggle from "./Toggle.jsx";
import * as api from "../api.js";

// Undo (v1.67): what agents deleted or wrote over on this computer, and a
// button that puts it back. The copies are made by shadowfax_agent.py before
// the agent's call runs, and stay on the computer they were made on.

const size = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${Math.round(n / 1024)} KB` : `${(n / 1048576).toFixed(1)} MB`);
const files = (n) => `${n.toLocaleString()} ${n === 1 ? "file" : "files"}`;
const when = (iso) => {
  const d = new Date(`${iso.replace(/Z$/, "")}Z`);
  const today = new Date().toDateString() === d.toDateString();
  return `${today ? "Today" : d.toLocaleDateString(undefined, { weekday: "short", day: "numeric", month: "short" })}, ${d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })}`;
};
// The end of a path says which file it is, so the start is what gives way.
const shorter = (p) => (p.length > 78 ? `…${p.slice(-77)}` : p);

function what(e) {
  const parts = [];
  if (e.gone) parts.push(`${files(e.gone)} deleted`);
  if (e.changed) parts.push(`${e.gone ? e.changed.toLocaleString() : files(e.changed)} changed`);
  return parts.join(", ");
}

function Entry({ entry, onDone }) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const shown = open ? entry.files : entry.files.slice(0, 3);
  const restore = (paths) => {
    setBusy(true);
    setError(null);
    api.putBack(entry.id, paths)
      .then((r) => onDone(r))
      .catch((e) => setError(typeof e.detail === "string" ? e.detail : e.message))
      .finally(() => setBusy(false));
  };
  return (
    <article className="undo-entry">
      <header>
        <div>
          <b>{what(entry)}</b>
          <span className="undo-when">{when(entry.when)} by {entry.agent}</span>
        </div>
        <button type="button" className="btn" disabled={busy} onClick={() => restore(null)}>
          {busy ? "Putting back" : entry.files.length + entry.more > 1 ? "Put all back" : "Put it back"}
        </button>
      </header>
      {entry.command ? <code className="undo-command">{entry.command}</code> : entry.why && <p className="set-note">Kept {entry.why}</p>}
      <ul>
        {shown.map((f) => (
          <li key={f.path}>
            <span className={`undo-now ${f.now}`}>{f.now === "gone" ? "deleted" : "changed"}</span>
            <span className="undo-path" title={f.path}>{shorter(f.path)}</span>
            <span className="undo-size">{size(f.size || 0)}</span>
            {entry.files.length > 1 && <button type="button" className="try-link" disabled={busy || !f.kept} onClick={() => restore([f.path])} aria-label={`Put back ${f.path}`}>put back</button>}
          </li>
        ))}
      </ul>
      {entry.files.length > 3 && (
        <button type="button" className="try-link" aria-expanded={open} onClick={() => setOpen(!open)}>
          {open ? "Show fewer" : `Show ${entry.more ? "the first 200" : `all ${entry.files.length}`}`}
        </button>
      )}
      {(entry.missed > 0 || entry.cut) && (
        <p className="undo-short">{entry.cut ? "This was too much to copy in time, so some of it wasn't kept." : `${files(entry.missed)} couldn't be kept (too big, or not readable).`}</p>
      )}
      {error && <div className="error-banner">{error}</div>}
    </article>
  );
}

export default function UndoDrawer({ onClose }) {
  const [state, setState] = useState(null);
  const [error, setError] = useState(null);
  const [said, setSaid] = useState(null);
  const load = useCallback(() => api.getUndo().then(setState).catch((e) => setError(e.message)), []);
  useEffect(() => { load(); }, [load]);
  const done = (r) => {
    setSaid(r);
    load();
  };
  const flip = (on) => api.setUndo(on).then(setState).catch((e) => setError(e.message));

  return (
    <>
      <div className="drawer-overlay" onClick={onClose} />
      <div className="drawer undo-drawer" role="dialog" aria-label="Undo">
        <div className="drawer-head">
          <div className="drawer-actor">Undo</div>
          <button className="drawer-close" onClick={onClose} aria-label="Close"><Icon name="close" size={14} /></button>
        </div>
        <p className="set-intro">Files your agents deleted or changed on this computer. Put them back as they were.</p>
        {error && <div className="error-banner">{error}</div>}
        {state && !state.here && (
          <div className="undo-empty">
            <p>The copies stay on the computer the agent ran on, and this Shadowfax is open from another one.</p>
            <p>On that computer, run <code>python shadowfax_agent.py undo</code> for the list, and the same with an entry's number to put it back.</p>
          </div>
        )}
        {state && state.here && (
          <>
            <div className="set-row">
              <div className="set-what">
                <div className="set-title">Keep copies</div>
                <div className="set-note">Before an agent deletes or changes a file, a copy is kept on this computer for {state.days} days. It's never sent anywhere.</div>
              </div>
              <div className="set-control"><Toggle label="Keep copies" word={false} on={state.enabled} onChange={flip} /></div>
            </div>
            {said && (
              <div className={`undo-said${said.failed.length ? " partly" : ""}`} role="status">
                <p>{said.restored.length ? `${files(said.restored.length)} put back.` : said.failed.length ? "Nothing was put back." : "Everything was already as it was."}
                  {said.before && " What was there before is kept too, at the top of the list."}</p>
                {said.failed.slice(0, 5).map((f) => <p key={f.path}><code>{shorter(f.path)}</code>: {f.why}</p>)}
              </div>
            )}
            {state.entries.length === 0 && (
              <div className="undo-empty">
                <p><b>Nothing to put back.</b></p>
                <p>When Claude Code, Codex, Copilot CLI or Cursor deletes or changes a file here, it shows up in this list. They have to be connected to Shadowfax first.</p>
              </div>
            )}
            {state.entries.map((e) => <Entry key={e.id} entry={e} onDone={done} />)}
            <p className="set-note">It covers file edits and the usual ways to delete or overwrite in a shell, git's included. A file deleted from inside a
              program isn't seen, files over 25 MB aren't kept, and folders an install makes again, such as node_modules, are left out. It isn't a backup.</p>
          </>
        )}
      </div>
    </>
  );
}
