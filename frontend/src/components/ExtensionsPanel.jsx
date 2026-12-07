import React from "react";

// Skills, slash commands, subagents and plugins (v1.6): what this agent's
// Claude Code loads as instructions, as last listed, with anything flagged
// marked. See skill_scan.py.

const KIND = { skill: "skill", command: "command", agent: "subagent", hooks: "hooks", instructions: "instructions" };

function Item({ item }) {
  const bad = item.flagged.length > 0;
  return (
    <span className={`perm-chip ${bad ? "poisoned" : "plain"} ext-item`} data-name={item.name}
          title={bad ? `${item.flagged.join(", ")} (${item.path})` : item.path}>
      {KIND[item.kind] || item.kind}: {item.name}
    </span>
  );
}

export default function ExtensionsPanel({ extensions }) {
  if (!extensions) return null;
  const { yours, project, plugins, flagged } = extensions;
  const flaggedItems = [...yours, ...project, ...plugins.flatMap((p) => p.items)].filter((i) => i.flagged.length);
  return (
    <div className="caps-panel ext-panel">
      <div className="risk-label">Skills and plugins</div>
      {flagged > 0 && (
        <div className="caps-poisoned">
          {flagged === 1 ? "One of them has" : `${flagged} of them have`} instructions to worry about:
          <ul>
            {flaggedItems.map((i) => (
              <li key={i.path}><b>{i.name}</b>: {i.flagged.join(", ")}</li>
            ))}
          </ul>
        </div>
      )}
      {yours.length > 0 && (
        <div className="ext-group">
          <span className="ext-label">Yours</span>
          <div className="perm-values">{yours.map((i) => <Item key={i.path} item={i} />)}</div>
        </div>
      )}
      {project.length > 0 && (
        <div className="ext-group">
          <span className="ext-label">This project's</span>
          <div className="perm-values">{project.map((i) => <Item key={i.path} item={i} />)}</div>
        </div>
      )}
      {plugins.map((p) => (
        <div key={p.plugin} className="ext-group ext-plugin" data-plugin={p.plugin}>
          <span className="ext-label">
            {p.plugin}{p.version ? ` ${p.version}` : ""}
            {p.enabled === false ? " (turned off)" : ""}{p.synced ? " (synced)" : ""}
          </span>
          <div className="perm-values">{p.items.map((i) => <Item key={i.path} item={i} />)}</div>
        </div>
      ))}
    </div>
  );
}
