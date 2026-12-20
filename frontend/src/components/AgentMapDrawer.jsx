import React, { useEffect, useMemo, useState } from "react";
import * as api from "../api.js";
import { SEVERITY_COLOUR } from "../constants.js";
import Icon from "./icons.jsx";

// The agent map (v1.1): which agents handed work to which. Agents are laid
// out left to right in the order work flows; a red edge carried an injection
// (the whole path it took), amber marks a confused deputy, and a key marks a
// credential handed over. Choosing an agent opens its timeline; choosing an
// edge shows what was handed over.

const COL = 230;
const ROW = 76;
const NODE_W = 170;
const NODE_H = 46;
const PAD = 24;

// Columns by how far along the flow each agent is: an agent nobody hands work
// to starts at 0, and each receiver sits one column right of its furthest
// sender. Work handed back (a subagent's answer going to its session, or any
// other loop) is drawn as a curve underneath and doesn't move anyone: those
// edges are found with a depth-first walk and left out of the column count.
function layout(nodes, edges) {
  const out = {};
  for (const n of nodes) out[n.id] = [];
  for (const e of edges) if (e.from !== e.to && out[e.from]) out[e.from].push(e.to);
  const incoming = new Set(edges.filter((e) => e.from !== e.to).map((e) => e.to));
  const starts = [...nodes.map((n) => n.id).filter((id) => !incoming.has(id)).sort(),
                  ...nodes.map((n) => n.id).sort()];
  const state = {};            // 1 = on the walk's path, 2 = done
  const order = [];            // finished last first: a topological order
  const back = new Set();
  const visit = (id) => {
    state[id] = 1;
    for (const to of [...out[id]].sort()) {
      if (state[to] === 1) back.add(`${id}>${to}`);
      else if (!state[to]) visit(to);
    }
    state[id] = 2;
    order.push(id);
  };
  for (const id of starts) if (!state[id]) visit(id);
  const depth = Object.fromEntries(nodes.map((n) => [n.id, 0]));
  for (const id of order.reverse()) {
    for (const to of out[id]) {
      if (!back.has(`${id}>${to}`)) depth[to] = Math.max(depth[to], depth[id] + 1);
    }
  }
  const columns = {};
  for (const n of nodes) (columns[depth[n.id]] ||= []).push(n.id);
  const pos = {};
  let rows = 1;
  for (const [col, ids] of Object.entries(columns)) {
    ids.sort();
    rows = Math.max(rows, ids.length);
    ids.forEach((id, i) => { pos[id] = { x: PAD + Number(col) * COL, y: PAD + i * ROW }; });
  }
  const cols = Math.max(1, ...Object.keys(columns).map(Number).map((c) => c + 1));
  return { pos, width: PAD * 2 + (cols - 1) * COL + NODE_W, height: PAD * 2 + (rows - 1) * ROW + NODE_H };
}

function edgePath(a, b) {
  const x1 = a.x + NODE_W, y1 = a.y + NODE_H / 2;
  const x2 = b.x, y2 = b.y + NODE_H / 2;
  if (x2 > x1) {
    const mid = (x1 + x2) / 2;
    return `M ${x1} ${y1} C ${mid} ${y1}, ${mid} ${y2}, ${x2} ${y2}`;
  }
  // Back to an earlier column, or within one: loop underneath.
  const drop = Math.max(y1, y2) + NODE_H + 20;
  return `M ${a.x + NODE_W / 2} ${a.y + NODE_H} C ${a.x + NODE_W / 2} ${drop}, ${b.x + NODE_W / 2} ${drop}, ${b.x + NODE_W / 2} ${b.y + NODE_H}`;
}

function short(id, n = 22) {
  return id.length > n ? id.slice(0, n - 1) + "…" : id;
}

export default function AgentMapDrawer({ onClose, onSelectActor }) {
  const [map, setMap] = useState(null);
  const [error, setError] = useState(null);
  const [hours, setHours] = useState("");
  const [chosen, setChosen] = useState(null);

  useEffect(() => {
    setMap(null);
    api.getAgentMap(hours || null).then(setMap).catch((e) => setError(e.message));
  }, [hours]);

  const drawn = useMemo(() => (map ? layout(map.nodes, map.edges) : null), [map]);
  const tainted = map ? map.edges.filter((e) => e.tainted).length : 0;

  return (
    <>
      <div className="drawer-overlay" onClick={onClose} />
      <div className="drawer agent-map-drawer">
        <div className="drawer-head">
          <div className="drawer-actor">Agent map</div>
          <button className="drawer-close" onClick={onClose} aria-label="Close"><Icon name="close" size={14} /></button>
        </div>
        <div className="drawer-sub">
          Which agents handed work to which
          <select className="map-window" value={hours} onChange={(e) => setHours(e.target.value)}>
            <option value="">all time</option>
            <option value="24">last 24 hours</option>
            <option value="168">last 7 days</option>
            <option value="720">last 30 days</option>
          </select>
        </div>
        {error && <div className="error-banner">{error}</div>}
        {!map && !error && <div className="empty-state">Loading…</div>}
        {map && map.edges.length === 0 && (
          <div className="empty-state">
            No agent has handed work to another yet. Hand-offs appear here as agents report
            them: Claude Code's subagents automatically, and your own agents through
            Reporter.handoff.
          </div>
        )}
        {map && map.edges.length > 0 && (
          <>
            <div className="map-summary">
              {map.nodes.length} agents, {map.edges.length} hand-off routes
              {tainted > 0 && <span className="map-alarm"> · {tainted} carried an injection</span>}
            </div>
            <div className="map-scroll">
              <svg className="agent-map" width={drawn.width} height={drawn.height + NODE_H}
                   role="img" aria-label="Agents and the work they handed to each other">
                <defs>
                  {["plain", "tainted", "escalation"].map((k) => (
                    <marker key={k} id={`arrow-${k}`} viewBox="0 0 10 10" refX="9" refY="5"
                            markerUnits="userSpaceOnUse" markerWidth="10" markerHeight="10"
                            orient="auto-start-reverse">
                      <path d="M 0 0 L 10 5 L 0 10 z" className={`map-arrow map-arrow-${k}`} />
                    </marker>
                  ))}
                </defs>
                {map.edges.map((e) => {
                  const kind = e.tainted ? "tainted" : e.escalation ? "escalation" : "plain";
                  const a = drawn.pos[e.from], b = drawn.pos[e.to];
                  if (!a || !b) return null;
                  const isChosen = chosen && chosen.from === e.from && chosen.to === e.to;
                  return (
                    <g key={`${e.from}>${e.to}`} className={`map-edge map-edge-${kind}${isChosen ? " chosen" : ""}`}
                       data-from={e.from} data-to={e.to} onClick={() => setChosen(e)}>
                      <path d={edgePath(a, b)} className="map-edge-hit" />
                      <path d={edgePath(a, b)} className="map-edge-line" markerEnd={`url(#arrow-${kind})`}
                            style={{ strokeWidth: Math.min(1.5 + Math.log2(e.count), 6) }} />
                      {e.secrets > 0 && (
                        <text className="map-edge-badge" x={(a.x + NODE_W + b.x) / 2} y={(a.y + b.y) / 2 + NODE_H / 2 - 8}>
                          key
                        </text>
                      )}
                    </g>
                  );
                })}
                {map.nodes.map((n) => {
                  const p = drawn.pos[n.id];
                  const open = Object.values(n.alerts).reduce((s, v) => s + v, 0);
                  return (
                    <g key={n.id} className={`map-node${n.acted_on_spread_injection ? " acted" : ""}`}
                       data-id={n.id} transform={`translate(${p.x}, ${p.y})`}
                       onClick={() => onSelectActor(n.id)}>
                      <title>{`${n.id}: ${open} alert(s), risk ${n.risk_score}`}</title>
                      <rect width={NODE_W} height={NODE_H} rx="8"
                            style={{ stroke: n.worst ? SEVERITY_COLOUR[n.worst] : "var(--border)" }} />
                      <text className="map-node-name" x="10" y="19">{short(n.id)}</text>
                      <text className="map-node-meta" x="10" y="36">
                        {n.parent ? "subagent · " : ""}{open ? `${open} alert${open === 1 ? "" : "s"}` : "no alerts"}
                        {n.acted_on_spread_injection ? " · acted on it" : ""}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>
            <div className="map-legend">
              <span><i className="swatch plain" /> handed work</span>
              <span><i className="swatch tainted" /> carried an injection</span>
              <span><i className="swatch escalation" /> confused deputy</span>
              <span><b>key</b> a credential handed over</span>
              <span>border: the agent's worst alert</span>
            </div>
            {chosen && (
              <div className="map-detail">
                <div className="map-detail-head">
                  <button className="link-btn" onClick={() => onSelectActor(chosen.from)}>{chosen.from}</button>
                  {" → "}
                  <button className="link-btn" onClick={() => onSelectActor(chosen.to)}>{chosen.to}</button>
                </div>
                <div>{chosen.count} hand-off{chosen.count === 1 ? "" : "s"}, last {String(chosen.last || "").replace("T", " ").slice(0, 16)}</div>
                {chosen.tainted && chosen.taint && (
                  <div className="map-alarm">
                    Carried what an injection in {chosen.taint.source || "content it read"} planted
                    {chosen.taint.markers ? ` (${chosen.taint.markers})` : ""}. Path: {chosen.taint.path.join(" → ")}
                  </div>
                )}
                {chosen.escalation && <div className="map-warn">The receiver did something the sender isn't allowed to.</div>}
                {chosen.secrets > 0 && <div className="map-alarm">A credential was handed over.</div>}
                {chosen.last_message && <div className="map-message">{chosen.last_message}</div>}
              </div>
            )}
          </>
        )}
      </div>
    </>
  );
}
