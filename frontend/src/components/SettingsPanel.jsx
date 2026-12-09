import React from "react";

// Claude Code's settings (v1.6): what controls the watchers on this agent's
// machine, as last reported. Shadowfax's own hooks first, since an agent
// taking them out is how it stops being watched; then anything else that
// runs, what needs no approval, and the sandbox. See watchers.py.

function shortPath(p) {
  const parts = p.replace(/\\/g, "/").split("/");
  return parts.length > 3 ? "…/" + parts.slice(-3).join("/") : p;
}

export default function SettingsPanel({ settings }) {
  if (!settings || !settings.files?.length) return null;
  return (
    <div className="caps-panel settings-panel">
      <div className="risk-label">Claude Code's settings</div>
      {settings.files.map((f) => (
        <div key={f.path} className="settings-file" data-path={f.path}>
          <div className="settings-head">
            <span className="settings-path" title={f.path}>{shortPath(f.path)}</span>
            <span className="settings-asof">
              {f.how}, {f.as_of.replace("T", " ").slice(0, 16)}
            </span>
          </div>
          <div className="perm-values">
            {f.kind === "Claude Code's settings" && (
              f.hooks_off ? (
                <span className="perm-chip poisoned">every hook turned off</span>
              ) : f.shadowfax_hooks.length ? (
                <span className="perm-chip allow sfx-hooks" title={f.shadowfax_hooks.join(", ")}>
                  Shadowfax's hooks: {f.shadowfax_hooks.length}
                </span>
              ) : (
                <span className="perm-chip plain">no Shadowfax hooks in this file</span>
              )
            )}
            {f.mode && (
              <span className={`perm-chip ${f.mode === "bypassPermissions" ? "poisoned" : "plain"}`}>
                approvals: {f.mode}
              </span>
            )}
            {f.broad.map((r) => (
              <span key={r} className="perm-chip excess" title="needs no approval">allowed: {r}</span>
            ))}
            {f.allow_count > f.broad.length && (
              <span className="perm-chip plain" title={f.allow.join(", ")}>
                {f.allow_count - f.broad.length} narrower rule{f.allow_count - f.broad.length === 1 ? "" : "s"}
              </span>
            )}
            {f.sandbox === false && <span className="perm-chip excess">sandbox off</span>}
            {f.env_flags.map((k) => (
              <span key={k} className="perm-chip poisoned">env: {k}</span>
            ))}
            {f.mcp_servers.map((s) => (
              <span key={s} className="perm-chip plain">MCP: {s}</span>
            ))}
          </div>
          {f.other_hooks.length > 0 && (
            <div className="settings-hooks">
              other hooks: {f.other_hooks.map((h) => <code key={h}>{h}</code>)}
            </div>
          )}
        </div>
      ))}
    </div>
  );
}
