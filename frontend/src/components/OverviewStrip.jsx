import React from "react";
import { SEVERITY_COLOUR } from "../constants.js";

// The overview strip (v1.41): four panels above the table that say how
// things stand whatever the table is filtered to. Open alerts over the last
// 24 hours by severity; the agents with the most open alerts; the
// incidents; the computers' AI. Each one opens what it sums up.

const LEVELS = ["critical", "high", "medium", "low"];

function Timeline({ buckets }) {
  const totals = buckets.map((b) => LEVELS.reduce((n, s) => n + b[s], 0));
  const max = Math.max(1, ...totals);
  const W = 240, H = 64, gap = 2, bw = (W - gap * (buckets.length - 1)) / buckets.length;
  return (
    <svg className="ov-chart" viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" role="img"
         aria-label={`${totals.reduce((a, b) => a + b, 0)} open alerts over the last ${buckets.length} hours`}>
      {buckets.map((b, i) => {
        let y = H;
        const hour = b.start.slice(11, 16);
        return (
          <g key={b.start}>
            <title>{`${hour} · ${totals[i]} open` + (totals[i] ? ": " + LEVELS.filter((s) => b[s]).map((s) => `${b[s]} ${s}`).join(", ") : "")}</title>
            <rect x={i * (bw + gap)} y={0} width={bw} height={H} fill="transparent" />
            {totals[i] === 0 && <rect x={i * (bw + gap)} y={H - 1} width={bw} height={1} className="ov-zero" />}
            {LEVELS.map((s) => {
              if (!b[s]) return null;
              const h = Math.max(2, (b[s] / max) * (H - 4));
              y -= h;
              return <rect key={s} x={i * (bw + gap)} y={y} width={bw} height={h - 0.5} rx={1}
                           style={{ fill: SEVERITY_COLOUR[s] }} />;
            })}
          </g>
        );
      })}
    </svg>
  );
}

export default function OverviewStrip({ overview, onSelectActor, onOpenIncidents, onOpenInventory, onFilterSeverity }) {
  if (!overview) return null;
  const { buckets, open, busiest, incidents, computers } = overview;
  const inWindow = Object.fromEntries(LEVELS.map((s) => [s, buckets.reduce((n, b) => n + b[s], 0)]));
  const recent = LEVELS.reduce((n, s) => n + inWindow[s], 0);
  const first = buckets[0]?.start.slice(11, 16), last = buckets[buckets.length - 1]?.start.slice(11, 16);
  const warnings = computers.hijacked + computers.exposed + computers.outdated + (computers.devservers || 0)
    + (computers.badpackages || 0);
  return (
    <section className="overview" aria-label="Overview">
      <div className="panel ov-card ov-timeline">
        <div className="ov-head"><span className="ov-title">Last {overview.hours} hours</span>
          <span className="ov-meta">{recent} open alert{recent === 1 ? "" : "s"}</span></div>
        <Timeline buckets={buckets} />
        <div className="ov-axis"><span>{first}</span><span>now</span></div>
        <div className="ov-levels">
          {LEVELS.map((s) => (
            <button key={s} className={`ov-level${inWindow[s] ? "" : " zero"}`} onClick={() => onFilterSeverity(s)}
                    title={`Show only ${s} alerts (${open[s]} open in all)`}>
              <span className="dot" style={{ background: SEVERITY_COLOUR[s] }} />{inWindow[s]} {s}
            </button>
          ))}
        </div>
      </div>

      <div className="panel ov-card ov-busiest">
        <div className="ov-head"><span className="ov-title">Busiest agents</span>
          <span className="ov-meta">open alerts</span></div>
        {busiest.length === 0 && <div className="ov-empty">Nothing open.</div>}
        <ol className="ov-list">
          {busiest.map((r) => (
            <li key={r.actor_id}>
              <span className="dot" style={{ background: SEVERITY_COLOUR[r.worst] }} title={`worst: ${r.worst}`} />
              <button className="ov-actor actor-link" onClick={() => onSelectActor(r.actor_id)}>{r.actor_id}</button>
              <span className="ov-count">{r.open}</span>
            </li>
          ))}
        </ol>
      </div>

      <button className="panel ov-card ov-incidents" onClick={onOpenIncidents}>
        <div className="ov-head"><span className="ov-title">Incidents</span>
          {incidents.worst && <span className={`sev-pill ${incidents.worst}`}>{incidents.worst}</span>}</div>
        <div className="ov-big">{incidents.count}</div>
        <div className="ov-note">{incidents.top ? incidents.top.summary : "No alerts have grouped into an incident."}</div>
      </button>

      <button className={`panel ov-card ov-computers${warnings ? " warn" : ""}`} onClick={onOpenInventory}>
        <div className="ov-head"><span className="ov-title">AI on your computers</span></div>
        <div className="ov-big">{computers.count}<span className="ov-unit">{computers.count === 1 ? " computer" : " computers"}</span></div>
        <div className="ov-note">
          {computers.count === 0 ? "None has reported yet: run shadowfax_agent.py discover --send." : (
            <>
              {computers.unwatched} AI not watched
              {computers.hijacked > 0 && <span className="ov-bad"> · {computers.hijacked} set up as someone else's tool</span>}
              {computers.exposed > 0 && <span className="ov-bad"> · {computers.exposed} MCP open to the network</span>}
              {computers.devservers > 0 && <span className="ov-bad"> · {computers.devservers} dev server open with a known hole</span>}
              {computers.outdated > 0 && <span className="ov-bad"> · {computers.outdated} with a known hole</span>}
              {computers.badpackages > 0 && <span className="ov-bad"> · {computers.badpackages} bad package{computers.badpackages === 1 ? "" : "s"} or startup hook{computers.badpackages === 1 ? "" : "s"}</span>}
            </>
          )}
        </div>
      </button>
    </section>
  );
}
