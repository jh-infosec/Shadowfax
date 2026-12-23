import React, { useEffect, useRef, useState } from "react";
import Icon from "./icons.jsx";
import Core from "./Core.jsx";
import small from "../scene/small.js";

const LEVELS = ["critical", "high", "medium", "low", "info"];

// v1.35: the world in the corner keeps turning while the console runs, blue
// traffic only; when new alerts come in, an arc in the worst one's colour.
function useAlertPulse(counts) {
  const prev = useRef(null);
  const [pulse, setPulse] = useState(null);
  useEffect(() => {
    if (!counts) return;
    const before = prev.current;
    prev.current = counts;
    if (!before) return;                      // the first look learns, it isn't news
    const worst = LEVELS.find((k) => (counts[k] || 0) > (before[k] || 0));
    if (worst) setPulse({ level: worst, at: Date.now() });
  }, [counts]);
  return pulse;
}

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

export default function Sidebar({ onOpenPolicy, canEditPolicy, onOpenIncidents, onOpenDigest, onOpenSubjects, onOpenInventory,
                                  onOpenAgentMap, onOpenLockouts, canSeeLockouts, onOpenAccounts, onOpenIntel,
                                  onOpenMuted, mutedCount, alertCount, version, alertCounts }) {
  const pulse = useAlertPulse(alertCounts);
  return (
    <nav className="sidebar nav" aria-label="Shadowfax">
      <div className="nav-section">
        <div className="nav-heading">Investigate</div>
        <NavItem icon="alerts" label="Alerts" active count={alertCount} onClick={() => window.scrollTo(0, 0)} />
        <NavItem icon="digest" label="Triage digest" onClick={onOpenDigest} />
        <NavItem icon="incidents" label="Incidents" onClick={onOpenIncidents} />
        <NavItem icon="map" label="Agent map" className="agent-map-btn" onClick={onOpenAgentMap} />
        <NavItem icon="subjects" label="Subjects" onClick={onOpenSubjects} />
        <NavItem icon="inventory" label="AI inventory" className="inventory-btn" onClick={onOpenInventory} />
        <NavItem icon="intel" label="Threat intel" onClick={onOpenIntel} />
      </div>
      <div className="nav-section">
        <div className="nav-heading">Manage</div>
        <NavItem icon="muted" label="Muted alerts" count={mutedCount} onClick={onOpenMuted} />
        {canEditPolicy && <NavItem icon="policy" label="Edit policy" onClick={onOpenPolicy} />}
        {canEditPolicy && canSeeLockouts && <NavItem icon="door" label="Front door" onClick={onOpenLockouts} />}
        {canEditPolicy && canSeeLockouts && <NavItem icon="accounts" label="Accounts" onClick={onOpenAccounts} />}
      </div>
      <div className="nav-world" title="Agent traffic runs green along the cables; a warm packet and a wave through the orb is a new alert">
        <Core className="nav-core" art={small} calm cables={12} reach={0.55} stars={0} fps={20} pulse={pulse} interactive />
      </div>
      <div className="nav-foot">
        <span className="nav-foot-dot" />
        <span>
          Deterministic detectors, every alert explained
          {/* v1.34: which Shadowfax this is, as ShadowSnip shows its own. */}
          {version && <span className="nav-version">Shadowfax v{version}</span>}
        </span>
      </div>
    </nav>
  );
}
