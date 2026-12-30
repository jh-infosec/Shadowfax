import React, { useEffect, useRef, useState } from "react";
import Icon from "./icons.jsx";
import Core from "./Core.jsx";
import side from "../scene/side.js";
import { usePref } from "../prefs.js";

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

function NavItem({ icon, label, hint, onClick, active, count, primary, className }) {
  return (
    <button className={`nav-item${active ? " active" : ""}${primary ? " primary" : ""}${className ? ` ${className}` : ""}`} onClick={onClick} title={hint}
            aria-current={active ? "page" : undefined}>
      <Icon name={icon} />
      <span className="nav-label">{label}</span>
      {count > 0 && <span className="nav-count" aria-hidden="true">{count}</span>}
    </button>
  );
}

export default function Sidebar({ onOpenPolicy, canEditPolicy, onOpenIncidents, onOpenDigest, onOpenSubjects, onOpenInventory,
                                  onOpenAgentMap, onOpenLockouts, canSeeLockouts, onOpenAccounts, onOpenIntel,
                                  onOpenMuted, mutedCount, alertCount, version, alertCounts, view, onOpenAlerts, onOpenSettings, onOpenReport, onOpenTry, onOpenUndo, onOpenSessions }) {
  const pulse = useAlertPulse(alertCounts);
  const machine = useRef(null);
  const [motion] = usePref("motion");
  return (
    <nav className="sidebar nav" aria-label="Shadowfax">
      <div className="nav-section">
        <div className="nav-heading">Investigate</div>
        <NavItem icon="alerts" label="Alerts" hint="Everything the detectors raised" active={view === "alerts"} count={alertCount} onClick={onOpenAlerts} />
        <NavItem icon="digest" active={view === "digest"} hint="What to look at first, in order" label="Triage digest" onClick={onOpenDigest} />
        <NavItem icon="incidents" active={view === "incidents"} hint="Alerts that belong together, as one story each" label="Incidents" onClick={onOpenIncidents} />
        <NavItem icon="sessions" active={view === "sessions"} hint="What an agent did, step by step, and what it cost" label="Sessions" onClick={onOpenSessions} />
        <NavItem icon="map" active={view === "map"} hint="Which agents handed work to which" label="Agent map" className="agent-map-btn" onClick={onOpenAgentMap} />
        <NavItem icon="subjects" active={view === "subjects"} hint="What other tools have reported findings about" label="Subjects" onClick={onOpenSubjects} />
        <NavItem icon="inventory" active={view === "inventory"} hint="The AI agents and apps on each computer" label="AI inventory" className="inventory-btn" onClick={onOpenInventory} />
        <NavItem icon="intel" active={view === "intel"} hint="Lists of known-bad addresses to check against" label="Threat intel" onClick={onOpenIntel} />
        <NavItem icon="try" active={view === "try"} hint="What Shadowfax would say about a command, without running it" label="Try a command" onClick={onOpenTry} />
        {canEditPolicy && <NavItem icon="undo" active={view === "undo"} hint="Put back files an agent deleted or changed" label="Undo" onClick={onOpenUndo} />}
      </div>
      <div className="nav-section">
        <div className="nav-heading">Manage</div>
        <NavItem icon="muted" active={view === "muted"} hint="Rules that hide false alarms, and when they end" label="Muted alerts" count={mutedCount} onClick={onOpenMuted} />
        {canEditPolicy && <NavItem icon="policy" active={view === "policy"} hint="What each agent is allowed to do" label="Edit policy" onClick={onOpenPolicy} />}
        {canEditPolicy && canSeeLockouts && <NavItem icon="door" active={view === "door"} hint="Failed sign-ins, and who is locked out" label="Front door" onClick={onOpenLockouts} />}
        {canEditPolicy && canSeeLockouts && <NavItem icon="accounts" active={view === "accounts"} hint="People, roles and API keys" label="Accounts" onClick={onOpenAccounts} />}
        {canEditPolicy && <NavItem icon="report" active={view === "report"} hint="A PDF of what your agents did, for a customer or an auditor" label="Report" onClick={onOpenReport} />}
        <NavItem icon="settings" active={view === "settings"} hint="Sound, motion, notifications and your account" label="Settings" onClick={onOpenSettings} />
      </div>
      <div className="nav-world" title="Agent traffic runs green along the cables; a warm packet and a wave through the orb is a new alert">
        {/* v1.57: the sign-in's machine, bolted to the panel: its pictures, and
            the live core between the ring and its glass. */}
        <div className="nav-machine">
          <img className="nm-cables" src={side.cables} alt="" />
          <img className="nm-ring" src={side.ring} alt="" />
          <Core className="nav-core" calm world art={side.lit} anchor={machine} fps={20} pulse={pulse} hold={motion === "off"} interactive />
          <img className="nm-dome" src={side.dome} alt="" />
          <span className="nm-spot" ref={machine} />
        </div>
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
