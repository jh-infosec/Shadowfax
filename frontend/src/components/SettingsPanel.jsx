import React from "react";

// Claude Code's settings (v1.6), Codex's (v1.50) and Copilot's (v1.60): what controls the watchers on this agent's
// machine, as last reported. Shadowfax's own hooks first, since an agent
// taking them out is how it stops being watched; then anything else that
// runs, what needs no approval, and the sandbox. See watchers.py.

function shortPath(p) {
  const parts = p.replace(/\\/g, "/").split("/");
  return parts.length > 3 ? "…/" + parts.slice(-3).join("/") : p;
}

// The files hooks live in. Codex's config.toml can hold them too, but having
// none there is ordinary, so it only gets a chip when it has something to say.
const HOOK_FILES = ["Claude Code's settings", "Codex's hooks", "Copilot's hooks", "Cursor's hooks"];
const AGENTS = ["Codex's", "Copilot's", "Cursor's"];
const whose = (f) => AGENTS.find((a) => f.kind.startsWith(a))
  || (/[/\\]\.copilot[/\\]/.test(f.path) ? "Copilot's" : /[/\\]\.cursor[/\\]/.test(f.path) ? "Cursor's" : "Claude Code's");

function title(files) {
  const names = ["Claude Code's", ...AGENTS].filter((a) => files.some((f) => whose(f) === a));
  return `${names.join(", ").replace(/, ([^,]*)$/, " and $1")} settings`;
}

export default function SettingsPanel({ settings }) {
  if (!settings || !settings.files?.length) return null;
  return (
    <div className="caps-panel settings-panel">
      <div className="risk-label">{title(settings.files)}</div>
      {settings.files.map((f) => (
        <div key={f.path} className="settings-file" data-path={f.path}>
          <div className="settings-head">
            <span className="settings-path" title={f.path}>{shortPath(f.path)}</span>
            <span className="settings-asof">
              {f.how}, {f.as_of.replace("T", " ").slice(0, 16)}
            </span>
          </div>
          <div className="perm-values">
            {(HOOK_FILES.includes(f.kind) || f.hooks_off || f.shadowfax_hooks.length > 0) && (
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
