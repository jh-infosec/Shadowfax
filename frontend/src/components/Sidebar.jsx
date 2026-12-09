import React from "react";
import Icon from "./icons.jsx";

// The navigation (v1.33), Elastic Security style: where you are and where you
// can go, in two sections, and nothing else. The filters moved above the
// table, beside what they filter.

function NavItem({ icon, label, onClick, active, count, primary, className }) {
  return (
    <button className={`nav-item${active ? " active" : ""}${primary ? " primary" : ""}${className ? ` ${className}` : ""}`} onClick={onClick}
            aria-current={active ? "page" : undefined}>
      <Icon name={icon} />
      <span className="nav-label">{label}</span>
      {count > 0 && <span className="nav-count" aria-hidden="true">{count}</span>}
    </button>
  );
}

export default function Sidebar({ onOpenPolicy, canEditPolicy, onOpenIncidents, onOpenDigest, onOpenSubjects,
                                  onOpenAgentMap, onOpenLockouts, canSeeLockouts, onOpenAccounts, onOpenIntel,
                                  onOpenMuted, mutedCount, alertCount }) {
  return (
    <nav className="sidebar nav" aria-label="Shadowfax">
      <div className="nav-section">
        <div className="nav-heading">Investigate</div>
        <NavItem icon="alerts" label="Alerts" active count={alertCount} onClick={() => window.scrollTo(0, 0)} />
        <NavItem icon="digest" label="Triage digest" onClick={onOpenDigest} />
        <NavItem icon="incidents" label="Incidents" onClick={onOpenIncidents} />
        <NavItem icon="map" label="Agent map" className="agent-map-btn" onClick={onOpenAgentMap} />
        <NavItem icon="subjects" label="Subjects" onClick={onOpenSubjects} />
        <NavItem icon="intel" label="Threat intel" onClick={onOpenIntel} />
      </div>
      <div className="nav-section">
        <div className="nav-heading">Manage</div>
        <NavItem icon="muted" label="Muted alerts" count={mutedCount} onClick={onOpenMuted} />
        {canEditPolicy && <NavItem icon="policy" label="Edit policy" onClick={onOpenPolicy} />}
        {canEditPolicy && canSeeLockouts && <NavItem icon="door" label="Front door" onClick={onOpenLockouts} />}
        {canEditPolicy && canSeeLockouts && <NavItem icon="accounts" label="Accounts" onClick={onOpenAccounts} />}
      </div>
      <div className="nav-foot">
        <span className="nav-foot-dot" />
        Deterministic detectors, every alert explained
      </div>
    </nav>
  );
}
