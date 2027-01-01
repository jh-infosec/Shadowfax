import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Icon from "./icons.jsx";
import * as api from "../api.js";

// Sessions (v1.68): what each agent did, a session at a time, and one of them
// played back step by step, with its alerts where they were raised and what it
// had used by then.

const RANK = ["critical", "high", "medium", "low", "info"];
export const tokens = (n) => (n < 1000 ? String(n) : n < 1e6 ? `${(n / 1000).toFixed(n < 1e4 ? 1 : 0)}K` : `${(n / 1e6).toFixed(n < 1e7 ? 2 : 1)}M`);
export const dollars = (n) => (n < 0.01 ? "under 1¢" : n < 100 ? `$${n.toFixed(2)}` : `$${Math.round(n).toLocaleString()}`);
const many = (n, one, more = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : more}`;
const lasted = (s) => (s < 60 ? `${s} s` : s < 3600 ? `${Math.round(s / 60)} min` : `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min`);
const into = (s) => (s < 3600 ? `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}` : `${Math.floor(s / 3600)}:${String(Math.floor((s % 3600) / 60)).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`);
const day = (iso) => new Date(`${iso.slice(0, 19)}Z`);
const clock = (iso) => day(iso).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
const date = (iso) => {
  const d = day(iso);
  const today = new Date();
  const back = Math.round((new Date(today.toDateString()) - new Date(d.toDateString())) / 86400000);
  return back === 0 ? "Today" : back === 1 ? "Yesterday" : d.toLocaleDateString(undefined, { weekday: "long", day: "numeric", month: "long" });
};
const ICON = { command: "try", read: "policy", search: "search", web: "external", write: "note", tool: "spark", handoff: "map", held: "shield", result: "reset", end: "check", said: "check", other: "explain" };

function Alerts({ count }) {
  const found = RANK.filter((s) => count[s]);
  if (!found.length) return <span className="ses-quiet">no alerts</span>;
  return <span className="ses-alerts">{found.map((s) => <span key={s} className={`ses-dot ${s}`}><i />{count[s]} {s}</span>)}</span>;
}

function Row({ s, onOpen }) {
  const u = s.used;
  return (
    <button type="button" className={`ses-row${s.worst ? ` ${s.worst}` : ""}`} onClick={() => onOpen(s.id)}>
      <span className="ses-when">{clock(s.start)}<small>{lasted(s.seconds)}</small></span>
      <span className="ses-who"><b>{s.project || s.agent}</b><small>{s.project ? `${s.agent} · ` : ""}{[s.calls && many(s.calls, "step"), s.files && `${many(s.files, "file")} changed`, s.failed && `${s.failed} failed`].filter(Boolean).join(" · ") || "no tool calls"}</small></span>
      <Alerts count={s.alerts} />
      <span className="ses-cost">{u ? <>{u.cost != null ? dollars(u.cost) : "no price"}<small>{tokens(u.tokens.total)} tokens</small></> : <small>not counted</small>}</span>
    </button>
  );
}

function List({ onOpen }) {
  const [days, setDays] = useState(7);
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [only, setOnly] = useState(false);
  useEffect(() => {
    let live = true;
    api.getSessions(days).then((d) => live && setData(d)).catch((e) => live && setError(e.message));
    return () => { live = false; };
  }, [days]);
  const shown = (data?.sessions || []).filter((s) => !only || s.worst);
  let last = null;
  return (
    <>
      <p className="set-intro">Everything an agent did in one sitting. Open one to step through it.</p>
      <div className="ses-bar">
        <div className="set-choice" role="group" aria-label="How far back">
          {[[1, "1 day"], [7, "7 days"], [30, "30 days"]].map(([n, label]) => <button key={n} type="button" className="btn" aria-pressed={days === n} onClick={() => setDays(n)}>{label}</button>)}
        </div>
        <label className="ses-only"><input type="checkbox" checked={only} onChange={(e) => setOnly(e.target.checked)} /> Only with alerts</label>
        {data && data.cost != null && <span className="ses-total"><b>{dollars(data.cost)}</b> at list price, {tokens(data.tokens)} tokens</span>}
      </div>
      {error && <div className="error-banner">{error}</div>}
      {data && shown.length === 0 && <div className="undo-empty"><p><b>{only && data.count ? "None of these raised an alert." : "No sessions yet."}</b></p>{!data.count && <p>When a connected agent does something, its session shows up here.</p>}</div>}
      <div className="ses-list">
        {shown.map((s) => {
          const d = date(s.start);
          const head = d !== last && <h2 className="risk-label">{d}</h2>;
          last = d;
          return <React.Fragment key={s.id}>{head}<Row s={s} onOpen={onOpen} /></React.Fragment>;
        })}
      </div>
      {data && data.count > data.sessions.length && <p className="set-note">The newest {data.sessions.length} of {data.count.toLocaleString()} are shown.</p>}
      {data && <p className="set-note">Cost is an estimate: tokens at the makers' list prices of {new Date(`${data.prices_as_of}T12:00:00`).toLocaleDateString(undefined, { day: "numeric", month: "long", year: "numeric" })}.
        If you pay by subscription, that's what you pay, not this. Tokens are counted for Claude Code, Codex and Copilot CLI from version 1.68 of shadowfax_agent.py. Cursor doesn't say how it counts them, so its sessions show no cost.</p>}
    </>
  );
}

function Detail({ step, undo, onAlert, onRestore, said }) {
  return (
    <div className="rep-detail">
      <h3>{step.title}</h3>
      {step.what && step.what !== step.body && <p className="rep-what">{step.what}</p>}
      {step.alerts.map((a) => (
        <button key={a.id} type="button" className={`rep-alert ${a.severity}`} onClick={() => onAlert(a.id)}>
          <span className={`sev-pill ${a.severity}`}>{a.severity}</span><span>{a.message[0].toUpperCase() + a.message.slice(1)}{a.suppressed_by ? " (muted)" : ""}</span>
        </button>
      ))}
      {undo && (
        <div className="rep-undo"><span>{undo.gone ? `${many(undo.gone, "file")} deleted` : `${many(undo.changed, "file")} changed`}. A copy was kept.</span>
          <button type="button" className="btn" onClick={() => onRestore(undo.id)}>Put back</button></div>
      )}
      {said && <p className="rep-said" role="status">{said}</p>}
      {step.failed && <p className="rep-failed">It failed{step.error ? `: ${step.error}` : "."}</p>}
      {step.body && <pre className="rep-body">{step.body}</pre>}
      {step.output && <><h4>What came back</h4><pre className="rep-out">{step.output}{step.more ? "\n…" : ""}</pre></>}
    </div>
  );
}

function Replay({ id, alert = null, onBack, onAlert }) {
  const [s, setS] = useState(null);
  const [error, setError] = useState(null);
  const [at, setAt] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [kept, setKept] = useState({});
  const [said, setSaid] = useState(null);
  const list = useRef(null);
  const copies = useCallback(() => api.getUndo().then((u) => setKept(Object.fromEntries((u.entries || []).filter((e) => e.call).map((e) => [e.call, e])))).catch(() => {}), []);
  useEffect(() => {
    api.getSession(id).then((r) => {
      setS(r);
      setAt(Math.max(0, r.steps.findIndex((x) => alert && x.alerts.some((a) => a.id === alert))));
    }).catch((e) => setError(e.message));
    copies();
  }, [id, alert, copies]);
  const steps = s?.steps || [];
  const n = steps.length;
  const go = useCallback((to) => { setSaid(null); setAt(Math.max(0, Math.min(n - 1, to))); }, [n]);

  useEffect(() => {
    if (!playing) return undefined;
    if (at >= n - 1) { setPlaying(false); return undefined; }
    const t = setTimeout(() => go(at + 1), steps[at]?.alerts.length ? 2600 : 900);      // time to read an alert
    return () => clearTimeout(t);
  }, [playing, at, n, go, steps]);
  useEffect(() => {
    const box = list.current;
    const row = box && box.children[at];
    if (row) box.scrollTop = Math.max(0, row.offsetTop - box.clientHeight / 2 + row.clientHeight / 2);
  }, [at, n]);

  // Each step's running total: the last count at or before it.
  const spent = useMemo(() => {
    let now = null;
    return steps.map((x) => { now = x.spent || now; return now; });
  }, [steps]);
  if (error) return <><button type="button" className="try-link" onClick={onBack}>Back to all sessions</button><div className="error-banner">{error}</div></>;
  if (!s) return <p className="set-intro">Loading…</p>;
  const step = steps[at];
  const next = steps.findIndex((x, i) => i > at && x.alerts.length);
  const u = s.used;
  const keys = (e) => {
    if (e.target.tagName === "INPUT" || e.altKey || e.ctrlKey || e.metaKey) return;
    const to = { ArrowDown: at + 1, ArrowRight: at + 1, ArrowUp: at - 1, ArrowLeft: at - 1, Home: 0, End: n - 1 }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    setPlaying(false);
    go(to);
  };
  const restore = (entry) => api.putBack(entry).then((r) => { setSaid(r.restored.length ? `${many(r.restored.length, "file")} put back.` : r.failed[0] ? `Not put back: ${r.failed[0].why}.` : "Already as it was."); copies(); })
    .catch((e) => setSaid(typeof e.detail === "string" ? e.detail : e.message));
  return (
    <div className="rep" onKeyDown={keys}>
      <div className="rep-top">
        <button type="button" className="try-link" onClick={onBack}>Back to all sessions</button>
        <span>{s.project ? `${s.project}, ` : ""}{s.agent}, {date(s.start).toLowerCase()} at {clock(s.start)}</span>
      </div>
      <dl className="rep-facts">
        <div><dt>Took</dt><dd>{lasted(s.seconds)}</dd></div>
        <div><dt>Steps</dt><dd>{(n + s.left_out).toLocaleString()}</dd></div>
        <div><dt>Files changed</dt><dd>{s.files}</dd></div>
        <div><dt>Alerts</dt><dd className={s.worst || ""}>{Object.values(s.alerts).reduce((a, b) => a + b, 0)}</dd></div>
        <div><dt>Tokens</dt><dd>{u ? tokens(u.tokens.total) : "not counted"}</dd></div>
        <div title={u ? u.models.map((m) => `${m.model}: ${tokens(m.tokens)}${m.cost != null ? `, ${dollars(m.cost)}` : ", no price known"}`).join("\n") : undefined}>
          <dt>At list price</dt><dd>{u && u.cost != null ? dollars(u.cost) : u ? "no price" : "not counted"}{u && u.cost != null && u.unpriced.length ? "+" : ""}</dd></div>
      </dl>
      {n === 0 ? <div className="undo-empty"><p>There's nothing to show for this one.</p></div> : (
        <>
          <div className="rep-player">
            <button type="button" className="btn" onClick={() => { if (!playing && at >= n - 1) go(0); setPlaying(!playing); }}>{playing ? "Pause" : "Play"}</button>
            <div className="rep-track">
              <svg viewBox={`0 0 ${Math.max(n, 12)} 10`} preserveAspectRatio="none" aria-hidden="true">
                {steps.map((x, i) => {
                  const worst = x.alerts[0]?.severity;
                  const h = worst ? 9.4 : x.kind === "write" || x.kind === "command" ? 5.4 : 3.2;
                  return <rect key={x.id} className={`${worst || (x.failed ? "failed" : "")}${i <= at ? " past" : ""}`} x={i + 0.14} width="0.72" y={10 - h} height={h} />;
                })}
              </svg>
              <input type="range" min="0" max={n - 1} value={at} style={{ width: `${(100 * Math.min(n, Math.max(n, 12))) / Math.max(n, 12)}%` }} aria-label="Step" aria-valuetext={`Step ${at + 1} of ${n}: ${step.title}`}
                onChange={(e) => { setPlaying(false); go(Number(e.target.value)); }} />
            </div>
            <button type="button" className="btn" disabled={next < 0} onClick={() => { setPlaying(false); go(next); }}>Next alert</button>
          </div>
          <p className="rep-now">Step {at + 1} of {n}, {into(step.after)} in{spent[at] ? `. Used by then: ${tokens(spent[at].tokens)} tokens${spent[at].cost != null ? `, ${dollars(spent[at].cost)}` : ""}` : ""}</p>
          <div className="rep-both">
            <ol className="rep-steps" ref={list} tabIndex={0} aria-label="Steps">
              {steps.map((x, i) => (
                <li key={x.id} className={`${i === at ? "on " : ""}${x.alerts[0]?.severity || ""}`} aria-current={i === at ? "step" : undefined} onClick={() => { setPlaying(false); go(i); }}>
                  <Icon name={ICON[x.kind] || "explain"} size={14} />
                  <span><b>{x.title}</b>{x.agent !== s.agent && <em>{x.agent.split(":").slice(1).join(":")}</em>}<small>{x.what}</small></span>
                  {x.alerts.length > 0 && <i className={`ses-mark ${x.alerts[0].severity}`} title={many(x.alerts.length, "alert")}>{x.alerts.length}</i>}
                </li>
              ))}
            </ol>
            <Detail step={step} undo={step.call ? kept[step.call] : null} said={said} onAlert={onAlert} onRestore={restore} />
          </div>
          {s.left_out > 0 && <p className="set-note">Only the first {n.toLocaleString()} steps are shown.</p>}
        </>
      )}
    </div>
  );
}

// `start` ({id, alert}): straight to one session, at the step that raised an alert.
export default function SessionsDrawer({ onClose, onOpenAlert, start = null }) {
  const [open, setOpen] = useState(start && start.id);
  return (
    <>
      <div className="drawer-overlay" onClick={onClose} />
      <div className="drawer sessions-drawer" role="dialog" aria-label="Sessions">
        <div className="drawer-head">
          <div className="drawer-actor">{open ? "Session replay" : "Sessions"}</div>
          <button className="drawer-close" onClick={onClose} aria-label="Close"><Icon name="close" size={14} /></button>
        </div>
        {open ? <Replay id={open} alert={start && start.id === open ? start.alert : null} onBack={() => setOpen(null)} onAlert={onOpenAlert} /> : <List onOpen={setOpen} />}
      </div>
    </>
  );
}
