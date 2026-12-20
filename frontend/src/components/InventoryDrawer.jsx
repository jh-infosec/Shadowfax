import React, { useEffect, useState } from "react";
import * as api from "../api.js";
import Icon from "./icons.jsx";

// The AI installed on each computer (v1.38), as its connector last reported
// it (`shadowfax_agent.py discover --send`, and daily from Claude Code's
// background check): what it is, how it was seen, and whether Shadowfax
// watches it, with how to start watching the ones it doesn't.

const KIND = {
  agent: "coding agent", editor: "editor with an agent", extension: "agent in an editor",
  chat: "chat app", models: "runs models locally",
};
const STATE = {
  watched: ["Watched", "ok"],
  partly: ["Partly watched", "warn"],
  "not watched": ["Not watched", "bad"],
  "tools watched": ["Tools watched", "ok"],
  "can't be watched": ["Can't be watched", "muted"],
  "n/a": ["Not an agent", "muted"],
};
const ORDER = ["not watched", "partly", "watched", "tools watched", "can't be watched", "n/a"];

export default function InventoryDrawer({ onClose }) {
  const [hosts, setHosts] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    api.getInventory().then(setHosts).catch((e) => setError(e.message));
  }, []);

  return (
    <>
      <div className="drawer-overlay" onClick={onClose} />
      <div className="drawer inventory-drawer">
        <div className="drawer-head">
          <div className="drawer-actor">AI inventory</div>
          <button className="drawer-close" onClick={onClose} aria-label="Close"><Icon name="close" size={14} /></button>
        </div>
        <div className="drawer-sub">The AI agents and apps installed on each computer, and which ones Shadowfax can see</div>
        {error && <div className="error-banner">{error}</div>}
        {hosts === null && !error && <div className="empty-state">Loading…</div>}
        {hosts && hosts.length === 0 && (
          <div className="empty-state inventory-empty">
            No computer has reported yet. On each one, run
            <pre className="mono">python shadowfax_agent.py discover --send</pre>
            It lists what's installed and sends it here. Computers with Claude Code connected send it daily by
            themselves.
          </div>
        )}
        {hosts && hosts.map((h) => {
          const counts = {};
          h.ais.forEach((a) => { counts[a.watched] = (counts[a.watched] || 0) + 1; });
          // Anything showing signs of being someone else's tool goes first.
          const risky = (a) => ((a.stray || []).length || (a.launchers || []).length ? 0 : 1);
          const ais = [...h.ais].sort((a, b) => risky(a) - risky(b) || ORDER.indexOf(a.watched) - ORDER.indexOf(b.watched));
          return (
            <section className="inventory-host" key={h.host}>
              <div className="inventory-host-head">
                <span className="mono inventory-host-name">{h.host}</span>
                <span className="inventory-host-meta">
                  {h.ais.length} found · {(counts.watched || 0) + (counts["tools watched"] || 0)} watched
                  {counts["not watched"] ? ` · ${counts["not watched"]} not watched` : ""}
                  {" · "}reported {String(h.reported_at).replace("T", " ").slice(0, 16)}
                </span>
              </div>
              {/* v1.40: MCP servers open to the network, MCP tools with known holes.
                  v1.44: and dev servers open to the network. */}
              {((h.exposed || []).length > 0 || (h.outdated || []).length > 0 || (h.devservers || []).length > 0) && (
                <div className="inventory-row hijacked inventory-risks">
                  <div className="inventory-main"><span className="inventory-name">Open to the network</span></div>
                  {(h.devservers || []).map((r) => (
                    <div key={`d${r.port}`} className={`inventory-warn${r.vulnerable || !r.version ? "" : " soft"}`}>
                      A <span className="mono">{r.tool} {r.version || "(version not known)"}</span> dev server is
                      listening on the network: <span className="mono">{r.address}:{r.port}</span>
                      {r.vulnerable ? ". It has CVE-2026-140097: anyone who reaches it can read files here. Update it."
                        : r.version ? ". That version is fixed." : ". Check its version."}
                    </div>
                  ))}
                  {(h.exposed || []).map((r) => (
                    <div key={`p${r.port}`} className="inventory-warn">
                      {r.inspector ? "The MCP Inspector" : r.server ? <>The MCP server <span className="mono">{r.server}</span></> : "An MCP server"}
                      {" "}is listening on the network: <span className="mono">{r.address}:{r.port}</span>
                      {r.command ? <div className="inventory-seen mono">{r.command}</div> : null}
                    </div>
                  ))}
                  {(h.outdated || []).map((r) => (
                    <div key={`${r.package}${r.version}`} className="inventory-warn">
                      <span className="mono">{r.package} {r.version}</span>: {r.issue}
                    </div>
                  ))}
                </div>
              )}
              {/* v1.48: releases known to be malware, and Python startup hooks no package put there. */}
              {((h.badpackages || []).length > 0 || (h.startuphooks || []).length > 0) && (
                <div className="inventory-row hijacked inventory-risks">
                  <div className="inventory-main"><span className="inventory-name">Installed and shouldn't be</span></div>
                  {(h.badpackages || []).map((r) => (
                    <div key={`b${r.package}${r.version}`} className="inventory-warn">
                      <span className="mono">{r.package} {r.version}</span> is a release known to be malware. Remove it,
                      and rotate what this computer held, from a clean one.
                      <div className="inventory-seen mono">{r.where}</div>
                    </div>
                  ))}
                  {(h.startuphooks || []).map((r) => (
                    <div key={`h${r.file}`} className="inventory-warn">
                      <span className="mono">{r.file}</span>{" "}
                      {r.known_bad ? "is the startup hook the agent-framework stealer leaves."
                        : "runs code every time Python starts, and no installed package put it there."}
                      {r.line ? <div className="inventory-seen mono">{r.line}</div> : null}
                    </div>
                  ))}
                </div>
              )}
              {ais.length === 0 && <div className="empty-state">No AI found on this computer.</div>}
              {ais.map((a) => {
                const [label, tone] = STATE[a.watched] || [a.watched, "muted"];
                return (
                  <div className={`inventory-row ${tone}${(a.stray || []).length || (a.launchers || []).length ? " hijacked" : ""}`}
                       key={a.key}>
                    <div className="inventory-main">
                      <span className="inventory-name">{a.name}</span>
                      <span className="inventory-kind">{KIND[a.kind] || a.kind}</span>
                      <span className={`inventory-state ${tone}`}>{label}</span>
                    </div>
                    <div className="inventory-seen mono">{(a.seen || []).join(" · ")}</div>
                    {/* v1.39: signs it's been set up to run as someone else's tool. */}
                    {(a.stray || []).map((p) => (
                      <div key={p} className="inventory-warn">Installed outside its own folder: <span className="mono">{p}</span></div>
                    ))}
                    {(a.launchers || []).map((l) => (
                      <div key={`${l.how}-${l.name}`} className="inventory-warn">
                        Started by itself: {l.how} <span className="mono">{l.name}</span>
                        {l.through ? <> through <span className="mono">{l.through}</span></> : null}
                        {l.auto ? ", approving everything" : ""}
                      </div>
                    ))}
                    {a.auto_approve && (
                      <div className="inventory-warn soft">Set to approve everything: <span className="mono">{a.auto_approve}</span></div>
                    )}
                    {a.mcp_servers && a.mcp_servers.length > 0 && (
                      <div className="inventory-mcp">
                        MCP servers: {a.mcp_servers.map((s) => (
                          <span key={s} className={`perm-chip${(a.mcp_watched || []).includes(s) ? " ok" : ""}`}>{s}</span>
                        ))}
                      </div>
                    )}
                    {a.connect && (
                      <div className="inventory-connect">
                        {["can't be watched", "n/a", "tools watched"].includes(a.watched) ? "" : "To watch it: "}
                        <span className="mono">{a.connect}</span>
                      </div>
                    )}
                  </div>
                );
              })}
            </section>
          );
        })}
      </div>
    </>
  );
}
