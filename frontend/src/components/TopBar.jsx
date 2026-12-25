import React, { useEffect, useRef, useState } from "react";
import Icon from "./icons.jsx";
import Mark from "./Mark.jsx";
import LedgerBadge from "./LedgerBadge.jsx";
import ThreatMeter from "./ThreatMeter.jsx";

export default function TopBar({ stats, connected, onReset, canReset, user, onLogout, onChangePassword,
                                 onTwoFactor, onSettings }) {
  return (
    <div className="topbar">
      <div className="brand">
        <Mark />
        <div>
          <div className="brand-name">Shadow<span className="hl">fax</span></div>
          <div className="brand-sub">actor-agnostic intrusion detection</div>
        </div>
      </div>

      <div className="topbar-status">
      <div className="conn-status" title={connected ? "connected to API" : "API unreachable"}>
        <span className={`conn-dot ${connected ? "live" : "down"}`} />
        <span className="conn-label">{connected ? "connected to API" : "API unreachable"}</span>
      </div>

      {/* Evidence integrity sits beside the connection state on purpose: both
          answer "can I believe what I'm looking at right now". */}
      <LedgerBadge eventCount={stats?.event_count} />
      </div>

      {/* v1.32: open alerts by severity, machine and human, and a cue when
          something new is detected. */}
      <ThreatMeter counts={stats?.alert_counts} origins={stats?.alert_origins} connected={connected} />

      {user && (
        <UserMenu user={user} canReset={canReset} onReset={onReset} onLogout={onLogout}
                  onChangePassword={onChangePassword} onTwoFactor={onTwoFactor} onSettings={onSettings} />
      )}
    </div>
  );
}


// The account (v1.33): who is signed in, and what they can do to their own
// account, in one menu, the way Elastic keeps it in the header's corner.
function UserMenu({ user, canReset, onReset, onLogout, onChangePassword, onTwoFactor, onSettings }) {
  const [open, setOpen] = useState(false);
  const ref = useRef(null);
  useEffect(() => {
    if (!open) return undefined;
    const away = (e) => { if (ref.current && !ref.current.contains(e.target)) setOpen(false); };
    const esc = (e) => { if (e.key === "Escape") { e.preventDefault(); setOpen(false); } };
    document.addEventListener("mousedown", away);
    window.addEventListener("keydown", esc, true);
    return () => { document.removeEventListener("mousedown", away); window.removeEventListener("keydown", esc, true); };
  }, [open]);
  const item = (icon, label, fn) => (
    <button type="button" className="menu-item" onClick={() => { setOpen(false); fn(); }}>
      <Icon name={icon} />{label}
    </button>
  );
  const visitor = user.username === "visitor";
  return (
    <div className="user-menu" ref={ref}>
      <button type="button" className="user-box" aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen(!open)}>
        <span className="avatar" aria-hidden="true">{user.username.slice(0, 1).toUpperCase()}</span>
        <span className="user-id">{user.username}</span>
        <span className="user-role">{user.role}</span>
        <Icon name="chevron" size={12} />
      </button>
      {open && (
        <div className="menu" role="menu">
          <div className="menu-head">Signed in as <b>{user.username}</b> · {user.role}</div>
          {item("settings", "Settings", onSettings)}
          {/* The shared demo visitor (v0.44) can't change either. */}
          {!visitor && item("key", "Change password", onChangePassword)}
          {!visitor && item("shield", "Two-factor", onTwoFactor)}
          {canReset && item("reset", "Reset to sample data", onReset)}
          <div className="menu-sep" />
          {item("out", "Sign out", onLogout)}
        </div>
      )}
    </div>
  );
}
