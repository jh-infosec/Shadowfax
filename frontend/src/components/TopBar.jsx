import React from "react";
import LedgerBadge from "./LedgerBadge.jsx";
import ThreatMeter from "./ThreatMeter.jsx";

export default function TopBar({ stats, connected, onReset, canReset, user, onLogout, onChangePassword,
                                 onTwoFactor }) {
  return (
    <div className="topbar">
      <div className="brand">
        <div className="radar">
          <div className="radar-ring" />
          <div className="radar-sweep" />
          <div className="radar-dot" />
        </div>
        <div>
          <div className="brand-name">SHADOWFAX</div>
          <div className="brand-sub">actor-agnostic intrusion detection</div>
        </div>
      </div>

      <div className="conn-status">
        <span className={`conn-dot ${connected ? "live" : "down"}`} />
        {connected ? "connected to API" : "API unreachable"}
      </div>

      {/* Evidence integrity sits beside the connection state on purpose: both
          answer "can I believe what I'm looking at right now". */}
      <LedgerBadge eventCount={stats?.event_count} />

      {canReset && (
        <button className="btn" onClick={onReset}>
          Reset to sample data
        </button>
      )}

      {/* v1.32: open alerts by severity, machine and human, and a cue when
          something new is detected. */}
      <ThreatMeter counts={stats?.alert_counts} origins={stats?.alert_origins} connected={connected} />

      {user && (
        <div className="user-box">
          <div className="user-id">
            {user.username}
            <span className="user-role">{user.role}</span>
          </div>
          {/* The shared demo visitor (v0.44) can't change either. */}
          {user.username !== "visitor" && (
            <>
              <button className="btn" onClick={onChangePassword}>Change password</button>
              <button className="btn" onClick={onTwoFactor}>Two-factor</button>
            </>
          )}
          <button className="btn" onClick={onLogout}>Sign out</button>
        </div>
      )}
    </div>
  );
}
