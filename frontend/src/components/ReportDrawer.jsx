import React, { useCallback, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import Icon from "./icons.jsx";
import ReportPaper from "./ReportPaper.jsx";
import * as api from "../api.js";
import { desktopBridge } from "../desktop.js";

// The activity report (v1.65): choose a period, see it as it'll be on paper,
// save it as a PDF. The desktop app writes the file; a browser's own print
// window has "Save as PDF" in it. Either way what's saved is what the server
// numbered and wrote into its ledger, not what happened to be on the screen.

const iso = (d) => d.toISOString().slice(0, 10);
const utc = (y, m, d) => new Date(Date.UTC(y, m, d));

function periods() {
  const now = new Date();
  const [y, m, d] = [now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()];
  return [
    ["week", "Last 7 days", utc(y, m, d - 6), utc(y, m, d)],
    ["month", "This month", utc(y, m, 1), utc(y, m, d)],
    ["last", "Last month", utc(y, m - 1, 1), utc(y, m, 0)],
    ["quarter", "Last 90 days", utc(y, m, d - 89), utc(y, m, d)],
  ].map(([key, label, a, b]) => ({ key, label, start: iso(a), end: iso(b) }));
}

const said = (e) => (typeof e.detail === "string" ? e.detail : e.message);

export default function ReportDrawer({ onClose }) {
  const [choices] = useState(periods);
  const [range, setRange] = useState({ start: choices[1].start, end: choices[1].end });
  const [names, setNames] = useState({ prepared_for: "", prepared_by: "" });
  const [leaveOut, setLeaveOut] = useState([]);
  const [short, setShort] = useState(false);
  const [doc, setDoc] = useState(null);
  const [saved, setSaved] = useState(null);
  const [earlier, setEarlier] = useState([]);
  const [message, setMessage] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const asked = useRef(0);

  // Typing a name waits for a pause; only the newest answer is shown.
  useEffect(() => {
    const mine = ++asked.current;
    setSaved(null);
    setMessage(null);
    const t = setTimeout(() => {
      api.previewReport({ ...range, ...names, leave_out: leaveOut, short })
        .then((r) => { if (mine === asked.current) { setDoc(r); setError(null); } })
        .catch((e) => { if (mine === asked.current) setError(said(e)); });
    }, 250);
    return () => clearTimeout(t);
  }, [range, names, leaveOut, short]);

  const loadEarlier = useCallback(() => { api.getReports().then(setEarlier).catch(() => {}); }, []);
  useEffect(loadEarlier, [loadEarlier]);

  const save = async () => {
    const title = document.title;
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      // Saved again without a change, it's the same report with the same number.
      const made = saved || await api.makeReport({ ...range, ...names, leave_out: leaveOut, short });
      setSaved(made);
      loadEarlier();
      const name = `Shadowfax report ${made.period.start} to ${made.period.end}`;
      // Drawn by then; the timer is for a window that isn't being painted.
      await new Promise((done) => { requestAnimationFrame(() => requestAnimationFrame(done)); setTimeout(done, 400); });
      await document.fonts.ready;
      document.title = name;   // a browser names the file after it, and it's in the PDF
      const bridge = desktopBridge();
      if (bridge && bridge.savePdf) {
        const how = await bridge.savePdf(name);
        setMessage(how === "saved" ? "Saved." : how === "cancelled" ? "Not saved to a file. The report keeps its number, so you can save it again." : null);
        if (how !== "saved" && how !== "cancelled") setError("The file couldn't be written. Choose another folder, or close the PDF if it's open.");
      } else {
        window.print();
        setMessage("In the print window, choose “Save as PDF”.");
      }
    } catch (e) {
      setError(said(e));
    } finally {
      document.title = title;
      setBusy(false);
    }
  };

  const shown = saved || doc;
  const now = choices.find((c) => c.start === range.start && c.end === range.end);
  const text = (key, label, hint) => (
    <label className="rd-field"><span>{label}</span>
      <input type="text" maxLength={120} value={names[key]} placeholder={hint} onChange={(e) => setNames({ ...names, [key]: e.target.value })} />
    </label>
  );
  const date = (key, label) => (
    <label className="rd-field rd-date"><span>{label}</span>
      <input type="date" value={range[key]} onChange={(e) => e.target.value && setRange({ ...range, [key]: e.target.value })} />
    </label>
  );

  return (
    <>
      <div className="drawer-overlay" onClick={onClose} />
      <div className="drawer report-drawer" role="dialog" aria-label="Report">
        <div className="drawer-head">
          <div className="drawer-actor">Report</div>
          <button className="drawer-close" onClick={onClose} aria-label="Close"><Icon name="close" size={14} /></button>
        </div>
        <p className="set-intro">What your AI agents did, what was found and who dealt with it, to hand to a customer or an auditor.</p>

        <div className="rd-controls">
          <div className="rd-row">
            <div className="set-choice" role="group" aria-label="Period">
              {choices.map((c) => (
                <button key={c.key} type="button" className="btn" aria-pressed={now === c} onClick={() => setRange({ start: c.start, end: c.end })}>{c.label}</button>
              ))}
            </div>
            {date("start", "From")}{date("end", "To")}
          </div>
          <div className="rd-row">
            <div className="set-choice" role="group" aria-label="How much">
              <button type="button" className="btn" aria-pressed={!short} onClick={() => setShort(false)}>Everything</button>
              <button type="button" className="btn" aria-pressed={short} onClick={() => setShort(true)}>Short, for customers</button>
            </div>
            <span className="rd-hint">{short ? "Counts only: no file names, commands or people's names." : "Every serious alert one by one, with file names and who dealt with it. For an auditor, or yourself."}</span>
          </div>
          <div className="rd-row">
            {text("prepared_for", "For", "a customer, an auditor, your manager")}
            {text("prepared_by", "Prepared by", "you or your company")}
            <button type="button" className="btn primary rd-save" onClick={save} disabled={busy || !doc}>{busy ? "Saving" : "Save as PDF"}</button>
          </div>
          {doc && doc.all_agents.length > 1 && (
            <fieldset className="rd-agents"><legend>Agents in it. One you leave out is named in the report.</legend>
              {doc.all_agents.map((a) => (
                <label key={a} className="check-row"><input type="checkbox" checked={!leaveOut.includes(a)}
                  onChange={(e) => setLeaveOut(e.target.checked ? leaveOut.filter((x) => x !== a) : [...leaveOut, a])} />{a}</label>
              ))}
            </fieldset>
          )}
          {error && <div className="error-banner">{error}</div>}
          {message && <p className="rd-said" role="status">{message}</p>}
        </div>

        {shown ? <div className="rd-paper"><ReportPaper doc={shown} /></div> : !error && <div className="empty-state">Working it out…</div>}

        {earlier.length > 0 && (
          <section className="rd-earlier"><h2 className="risk-label">Reports already made</h2>
            <p className="set-note">If you're given a copy, find its number here. The figures have to match.</p>
            <table><thead><tr><th>Number</th><th>Period</th><th>For</th><th>Agents</th><th>Actions</th><th>Critical, high</th><th>Open</th></tr></thead>
              <tbody>{earlier.slice(0, 12).map((r) => (
                <tr key={`${r.number}${r.at}`}><td className="rd-code">{r.number}</td><td>{r.period.start} to {r.period.end}</td><td>{r.prepared_for || "nobody named"}</td>
                  <td>{r.figures.agents}</td><td>{r.figures.actions}</td><td>{r.figures.critical}, {r.figures.high}</td><td>{r.figures.serious_open}</td></tr>
              ))}</tbody></table>
          </section>
        )}
      </div>
      {/* For the printer: outside the app, which isn't printed. */}
      {saved && createPortal(<div className="print-root"><ReportPaper doc={saved} /></div>, document.body)}
    </>
  );
}
