import React, { useCallback, useEffect, useRef, useState } from "react";
import TopBar from "./components/TopBar.jsx";
import Sidebar from "./components/Sidebar.jsx";
import AlertTable from "./components/AlertTable.jsx";
import AlertPanel from "./components/AlertPanel.jsx";
import FilterBar from "./components/FilterBar.jsx";
import ActorDrawer from "./components/ActorDrawer.jsx";
import PolicyEditor from "./components/PolicyEditor.jsx";
import PasswordModal from "./components/PasswordModal.jsx";
import IncidentsDrawer from "./components/IncidentsDrawer.jsx";
import AgentMapDrawer from "./components/AgentMapDrawer.jsx";
import DigestDrawer from "./components/DigestDrawer.jsx";
import LockoutsDrawer from "./components/LockoutsDrawer.jsx";
import AccountsDrawer from "./components/AccountsDrawer.jsx";
import IntelDrawer from "./components/IntelDrawer.jsx";
import TryDrawer from "./components/TryDrawer.jsx";
import SessionsDrawer from "./components/SessionsDrawer.jsx";
import UndoDrawer from "./components/UndoDrawer.jsx";
import ReportDrawer from "./components/ReportDrawer.jsx";
import SettingsDrawer from "./components/SettingsDrawer.jsx";
import MuteDrawer from "./components/MuteDrawer.jsx";
import DemoBanner from "./components/DemoBanner.jsx";
import TwoFactorModal from "./components/TwoFactorModal.jsx";
import SubjectsDrawer from "./components/SubjectsDrawer.jsx";
import InventoryDrawer from "./components/InventoryDrawer.jsx";
import OverviewStrip from "./components/OverviewStrip.jsx";
import ProfileDraftModal from "./components/ProfileDraftModal.jsx";
import ExplanationModal from "./components/ExplanationModal.jsx";
import NotesModal from "./components/NotesModal.jsx";
import NLSearch from "./components/NLSearch.jsx";
import Login from "./components/Login.jsx";
import Core from "./components/Core.jsx";
import Room from "./components/Room.jsx";
import small from "./scene/small.js";
import { SEVERITIES, ACTOR_TYPES } from "./constants.js";
import * as api from "./api.js";
import { usePref } from "./prefs.js";
import { createAlertWatcher, desktopBridge } from "./desktop.js";

// How long to wait after the last keystroke before searching, so typing
// fires a single request instead of one per character.
const SEARCH_DEBOUNCE_MS = 300;

// Coalesce a burst of stream events (e.g. a batch ingest) into one refetch.
const STREAM_REFRESH_DEBOUNCE_MS = 200;

export default function App() {
  // Auth: `user` is the signed-in {username, role}, or null when logged out.
  // `authChecked` guards the first render until we know whether a stored token
  // is still valid.
  const [user, setUser] = useState(null);
  const [passwordOpen, setPasswordOpen] = useState(false);
  // After an admin reset the server refuses everything but a password change
  // (v0.19), so the dashboard does not try to load anything until it is done.
  // v0.27: an admin who must turn two-factor on is held like a must-change
  // password: the server refuses everything else, so nothing else is fetched.
  const ready = Boolean(user) && !user.must_change_password && !user.must_enrol_2fa;
  const [authChecked, setAuthChecked] = useState(false);

  const [stats, setStats] = useState(null);
  const [updatedAt, setUpdatedAt] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [overview, setOverview] = useState(null);   // v1.41
  const [connected, setConnected] = useState(true);
  const [error, setError] = useState(null);

  const [filters, setFilters] = useState({
    severity: new Set(SEVERITIES),
    actorType: new Set(ACTOR_TYPES),
    // Categories are discovered from alerts, not a fixed list, so this is an
    // opt-in narrowing filter: empty means "all categories", ticking some
    // narrows to those. (Severity and actor type use the opposite rule below,
    // where empty means "none", because their full set is known up front.)
    category: new Set(),
    search: "",
  });

  // The search box updates filters.search on every keystroke so typing stays
  // responsive, but the API call uses this debounced copy.
  const [debouncedSearch, setDebouncedSearch] = useState("");

  // Categories ever seen, accumulated so the checkboxes don't vanish when a
  // category filter narrows the alerts the list is derived from.
  const [knownCategories, setKnownCategories] = useState([]);

  const [selectedActorId, setSelectedActorId] = useState(null);
  const [actorDetail, setActorDetail] = useState(null);

  const [policyOpen, setPolicyOpen] = useState(false);
  const [policy, setPolicy] = useState(null);
  const [incidentsOpen, setIncidentsOpen] = useState(false);
  const [digestOpen, setDigestOpen] = useState(false);
  const [lockoutsOpen, setLockoutsOpen] = useState(false);
  const [accountsOpen, setAccountsOpen] = useState(false);
  const [intelOpen, setIntelOpen] = useState(false);
  // Muting (v0.42): the drawer, the alert it was opened from (to fill in the
  // form), and whether the table shows muted alerts too.
  const [muteOpen, setMuteOpen] = useState(false);
  const [muteDraft, setMuteDraft] = useState(null);
  const [showMuted, setShowMuted] = useState(false);
  // v1.34: building blocks (an agent with no declared profile) are context
  // for the alerts beside them, hidden from the table unless asked for, as
  // Elastic hides its building-block alerts. The meter still counts them.
  const [blocksPref, setBlocksPref] = usePref("blocks");
  const showBlocks = blocksPref === "on";
  const toggleBlocks = (on) => setBlocksPref(on ? "on" : "off");
  // v1.62: one panel for what you can choose for yourself.
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [reportOpen, setReportOpen] = useState(false);
  const [tryOpen, setTryOpen] = useState(false);
  const [undoOpen, setUndoOpen] = useState(false);
  const [sessionsOpen, setSessionsOpen] = useState(false);
  const [motion] = usePref("motion");
  useEffect(() => { document.documentElement.classList.toggle("still", motion === "off"); }, [motion]);
  // v0.44: whether this server is a public demo, and when it next resets.
  const [demo, setDemo] = useState(null);
  const [twoFactorOpen, setTwoFactorOpen] = useState(false);
  const [subjectsOpen, setSubjectsOpen] = useState(false);
  const [inventoryOpen, setInventoryOpen] = useState(false);
  const [agentMapOpen, setAgentMapOpen] = useState(false);
  const [draftAgent, setDraftAgent] = useState(null);
  // The alert whose explanation modal is open, or null.
  const [explainAlert, setExplainAlert] = useState(null);
  // v1.31: the alert open in the panel, by id, so it shows the live state.
  const [panelAlertId, setPanelAlertId] = useState(null);
  const [panelFallback, setPanelFallback] = useState(null);
  const [notesAlert, setNotesAlert] = useState(null);
  // Active natural-language search result (snapshot), or null for the normal
  // filtered list. When set, the table shows these alerts with an interpretation
  // banner; Clear returns to the live filtered view.
  const [nlResult, setNlResult] = useState(null);

  // Role helpers. admin > analyst > viewer.
  const canAnalyst = user && (user.role === "analyst" || user.role === "admin");
  const canAdmin = user && user.role === "admin";

  useEffect(() => {
    if (!user) return undefined;
    const load = () => api.getDemo().then((d) => setDemo(d && d.enabled ? d : null)).catch(() => {});
    load();
    const t = setInterval(load, 60000);
    return () => clearInterval(t);
  }, [user]);

  // A 401 anywhere (an expired or revoked session) drops us back to login.
  useEffect(() => {
    api.setUnauthorizedHandler(() => setUser(null));
  }, []);

  // On load, if a token is stored, confirm it still identifies a user.
  useEffect(() => {
    if (!api.getToken()) {
      setAuthChecked(true);
      return;
    }
    api
      .getMe()
      .then(setUser)
      .catch(() => setUser(null))
      .finally(() => setAuthChecked(true));
  }, []);

  const refresh = useCallback(async () => {
    // An empty severity or actor-type selection means nothing matches, so
    // skip the alerts request entirely rather than send no parameter, which
    // the API would read as "unfiltered" and return everything.
    const hasMatchableFilter =
      filters.severity.size > 0 && filters.actorType.size > 0;
    try {
      const [statsResult, alertsResult] = await Promise.all([
        api.getStats(),
        hasMatchableFilter
          ? api.getAlerts({
              severity: [...filters.severity],
              actorType: [...filters.actorType],
              category: [...filters.category],
              search: debouncedSearch,
              suppressed: showMuted ? "include" : undefined,
            })
          : Promise.resolve([]),
      ]);
      setStats(statsResult);
      setAlerts(alertsResult);
      // v1.41: the strip doesn't hold up the table, and a failure leaves the last one.
      api.getOverview().then(setOverview).catch(() => {});
      setUpdatedAt(new Date());
      setConnected(true);
      setError(null);
    } catch (err) {
      setConnected(false);
      setError(err.message);
    }
  }, [filters.severity, filters.actorType, filters.category, debouncedSearch, showMuted]);

  // Keep a live handle to the latest refresh so the stream can call it without
  // re-subscribing every time the filters (and thus refresh) change.
  const refreshRef = useRef(refresh);
  useEffect(() => {
    refreshRef.current = refresh;
  }, [refresh]);

  // Debounce the search text: only the settled value drives a fetch.
  useEffect(() => {
    const id = setTimeout(() => setDebouncedSearch(filters.search), SEARCH_DEBOUNCE_MS);
    return () => clearTimeout(id);
  }, [filters.search]);

  // Fetch on sign-in and whenever the filters change.
  useEffect(() => {
    if (!ready) return;
    refresh();
  }, [refresh, ready]);

  // Shadowfax Desktop (v0.38): notify new critical and high alerts and keep the
  // open-critical count on the window. Does nothing in a browser.
  const desktopCheckRef = useRef(null);
  useEffect(() => {
    if (!ready) return undefined;
    const bridge = desktopBridge();
    if (!bridge) return undefined;
    const watcher = createAlertWatcher({
      bridge,
      fetchAlerts: api.getAlerts,
      onOpen: (actorId) => setSelectedActorId(actorId),
    });
    desktopCheckRef.current = watcher.check;
    watcher.check();
    // Changes arrive over the stream; this only covers a stream that is down.
    const timer = setInterval(watcher.check, 60000);
    return () => {
      clearInterval(timer);
      desktopCheckRef.current = null;
      bridge.setBadge(0);
    };
  }, [ready]);

  // Live updates over Server-Sent Events, replacing the old poll loop. The
  // stream carries a lightweight "change" signal; the dashboard re-queries with
  // its own filters, so per-client filtering stays server-side.
  //
  // Reconnection is done here rather than left to EventSource (v0.17.1): its
  // built-in retry would reuse the same URL, and the ticket in that URL is
  // single-use. Each attempt asks for a fresh ticket, backing off to 30s.
  useEffect(() => {
    if (!ready) return;
    let debounce;
    let retry;
    let es = null;
    let stopped = false;
    let delay = 1000;
    let opened = false;
    const onChange = (ev) => {
      // A new case note (v0.35): tell any open notes panel, so a colleague's
      // note appears without reopening it.
      try {
        const msg = JSON.parse(ev.data || "{}");
        if (msg.reason === "note") window.dispatchEvent(new CustomEvent("shadowfax-note", { detail: msg.subject }));
      } catch {
        /* not JSON: just refresh */
      }
      clearTimeout(debounce);
      debounce = setTimeout(() => {
        refreshRef.current();
        if (desktopCheckRef.current) desktopCheckRef.current();
      }, STREAM_REFRESH_DEBOUNCE_MS);
    };
    const schedule = () => {
      if (stopped) return;
      retry = setTimeout(connect, delay);
      delay = Math.min(delay * 2, 30000);
    };
    const connect = async () => {
      let url;
      try {
        url = await api.streamUrl();
      } catch (err) {
        setConnected(false);
        // A 401 means the session is gone; request() has already signed out.
        if (err.status !== 401) schedule();
        return;
      }
      if (stopped) return;
      es = new EventSource(url);
      es.onopen = () => {
        setConnected(true);
        delay = 1000;
        // Anything that changed while disconnected was never signalled.
        if (opened) {
          refreshRef.current();
          if (desktopCheckRef.current) desktopCheckRef.current();
        }
        opened = true;
      };
      es.addEventListener("change", onChange);
      const drop = () => {
        setConnected(false);
        es.close();
        schedule();
      };
      es.onerror = drop;
      es.addEventListener("goodbye", drop); // the session ended server-side
    };
    connect();
    return () => {
      stopped = true;
      clearTimeout(debounce);
      clearTimeout(retry);
      if (es) es.close();
    };
  }, [ready]);

  // Load the full timeline whenever an actor is selected from the table.
  useEffect(() => {
    if (!selectedActorId) {
      setActorDetail(null);
      return;
    }
    api.getActorDetail(selectedActorId).then(setActorDetail).catch((err) => setError(err.message));
  }, [selectedActorId]);

  // Accumulate the set of categories ever seen. Only grows, so the category
  // checkboxes stay put even when a category filter shrinks the alert list.
  useEffect(() => {
    if (alerts.length === 0) return;
    setKnownCategories((prev) => {
      const merged = new Set(prev);
      for (const a of alerts) merged.add(a.category);
      return merged.size === prev.length ? prev : [...merged].sort();
    });
  }, [alerts]);

  // Escape closes the topmost drawer or modal (v0.22) -- one layer per press,
  // so a drawer opened over another goes first. The policy editor and the
  // password form are left alone: both hold typed input, and a stray keypress
  // should not throw an unsaved policy away.
  useEffect(() => {
    const onKey = (e) => {
      if (e.key !== "Escape" || e.defaultPrevented) return;
      if (passwordOpen || policyOpen || twoFactorOpen) return;
      if (draftAgent) setDraftAgent(null);
      else if (notesAlert) setNotesAlert(null);
      else if (explainAlert) setExplainAlert(null);
      else if (panelAlertId) setPanelAlertId(null);
      else if (settingsOpen) setSettingsOpen(false);
      else if (reportOpen) setReportOpen(false);
      else if (tryOpen) setTryOpen(false);
      else if (undoOpen) setUndoOpen(false);
      else if (sessionsOpen) setSessionsOpen(false);
      else if (accountsOpen) setAccountsOpen(false);
      else if (intelOpen) setIntelOpen(false);
      else if (muteOpen) setMuteOpen(false);
      else if (subjectsOpen) setSubjectsOpen(false);
      else if (inventoryOpen) setInventoryOpen(false);
      else if (agentMapOpen) setAgentMapOpen(false);
      else if (lockoutsOpen) setLockoutsOpen(false);
      else if (digestOpen) setDigestOpen(false);
      else if (incidentsOpen) setIncidentsOpen(false);
      else if (selectedActorId) setSelectedActorId(null);
      else return;
      e.preventDefault();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [passwordOpen, policyOpen, twoFactorOpen, draftAgent, notesAlert, explainAlert, panelAlertId, settingsOpen, reportOpen, tryOpen, undoOpen, sessionsOpen, accountsOpen, intelOpen, muteOpen, subjectsOpen, inventoryOpen, agentMapOpen, lockoutsOpen, digestOpen,
      incidentsOpen, selectedActorId]);

  const BUILDING_BLOCKS = new Set(["undeclared_agent"]);
  const listed = nlResult ? nlResult.alerts : alerts;
  // A category ticked in the filter is shown whatever the switch says.
  const shownAlerts = showBlocks ? listed
    : listed.filter((a) => !BUILDING_BLOCKS.has(a.category) || filters.category.has(a.category));
  const hiddenBlocks = listed.length - shownAlerts.length;
  // v1.50: an agent's first alert is a building block, so one that has just
  // connected is named beside the count. Alert times are UTC with no zone.
  const newAgents = hiddenBlocks === 0 ? [] : [...new Set(listed
    .filter((a) => a.category === "undeclared_agent" && !a.acknowledged
      && Date.now() - Date.parse(`${a.timestamp}Z`) < 24 * 3600 * 1000)
    .sort((a, b) => (a.timestamp < b.timestamp ? 1 : -1))
    .map((a) => a.actor_id))];

  const handleLogout = async () => {
    await api.logout();
    setUser(null);
  };

  const handleReset = async () => {
    await api.resetData();
    setNlResult(null);
    refresh();
  };

  // v1.57: the sidebar stays in reach while a panel is open, so going from one
  // to the next is one click. One panel at a time; Alerts closes them all.
  // Returns false when the policy editor holds unsaved changes (v1.58): it
  // asks about them, and everything stays as it is until that's answered.
  const policyGuard = useRef(null);
  const closeViews = () => {
    if (policyOpen && policyGuard.current && !policyGuard.current()) return false;
    [setIncidentsOpen, setDigestOpen, setSubjectsOpen, setInventoryOpen, setAgentMapOpen, setIntelOpen, setMuteOpen,
     setLockoutsOpen, setAccountsOpen, setSettingsOpen, setReportOpen, setTryOpen, setUndoOpen, setSessionsOpen].forEach((set) => set(false));
    setPanelAlertId(null);
    setSelectedActorId(null);
    setPolicyOpen(false);
    return true;
  };
  const view = (policyOpen && "policy") || (settingsOpen && "settings") || (reportOpen && "report") || (tryOpen && "try") || (undoOpen && "undo") || (sessionsOpen && "sessions") || (accountsOpen && "accounts") || (intelOpen && "intel") || (muteOpen && "muted")
    || (subjectsOpen && "subjects") || (inventoryOpen && "inventory") || (agentMapOpen && "map") || (lockoutsOpen && "door")
    || (digestOpen && "digest") || (incidentsOpen && "incidents") || "alerts";
  const show = (name, set) => () => {
    if (closeViews() && view !== name) set(true);
  };

  const handleOpenPolicy = async () => {
    if (!closeViews()) return;
    const current = await api.getPolicy();
    setPolicy(current);
    setPolicyOpen(true);
  };

  // v0.29: open the policy editor with a drafted profile already in it. Nothing
  // is saved until the analyst presses Save, which validates it server-side.
  const openPolicyWithDraft = async (key, profile) => {
    const current = await api.getPolicy();
    const copy = JSON.parse(JSON.stringify(current));
    const section = copy.agent_permissions || { enabled: true, unprofiled_agents: "alert", profiles: {} };
    section.profiles = { ...(section.profiles || {}), [key]: profile };
    copy.agent_permissions = section;
    setDraftAgent(null);
    setSelectedActorId(null);
    setPolicy(copy);
    setPolicyOpen(true);
  };

  const handleSavePolicy = async (updated) => {
    await api.updatePolicy(updated);
    setPolicyOpen(false);
    refresh();
  };

  // Write analyst state for one alert. Optimistically patch the row so the UI
  // responds instantly, then persist and reconcile on the next refresh. The
  // alert id is stable, so the change survives the rescans that rebuild alerts.
  const handleSetAlertState = useCallback(async (alertId, patch) => {
    setAlerts((prev) => prev.map((a) => (a.id === alertId ? { ...a, ...patch } : a)));
    setNlResult((prev) =>
      prev ? { ...prev, alerts: prev.alerts.map((a) => (a.id === alertId ? { ...a, ...patch } : a)) } : prev
    );
    if (actorDetail) {
      setActorDetail((prev) =>
        prev ? { ...prev, alerts: prev.alerts.map((a) => (a.id === alertId ? { ...a, ...patch } : a)) } : prev
      );
    }
    try {
      await api.setAlertState(alertId, patch);
    } catch (err) {
      setError(err.message);
    } finally {
      refresh();
    }
  }, [refresh, actorDetail]);

  // acknowledged_by is set server-side from the session, so the client only
  // needs the optimistic label; the server's value wins on the next refresh.
  const acknowledgeAlert = (alertId, acknowledged) =>
    handleSetAlertState(
      alertId,
      acknowledged
        ? { acknowledged: true, acknowledged_by: user?.username }
        : { acknowledged: false }
    );

  const assignAlertToMe = (alertId) =>
    handleSetAlertState(alertId, { assigned_to: user?.username });

  if (!authChecked) {
    return (
      <div className="app splash">
        {/* v1.42: the frequency core hums while the console finds out who you are. */}
        <Core className="splash-core" art={small} cables={16} reach={0.9} stars={0} />
        <div className="splash-label">Connecting…</div>
      </div>
    );
  }

  if (!user) {
    return <Login onAuthenticated={setUser} />;
  }

  if (!user.must_change_password && user.must_enrol_2fa) {
    return (
      <TwoFactorModal
        forced
        onEnrolled={() => setUser({ ...user, must_enrol_2fa: false, totp_enabled: true })}
        onLogout={handleLogout}
      />
    );
  }

  if (user.must_change_password) {
    return (
      <PasswordModal
        forced
        user={user}
        onDone={() => setUser({ ...user, must_change_password: false })}
        onLogout={handleLogout}
      />
    );
  }

  return (
    <div className="app">
      <Room />
      <TopBar
        stats={stats}
        connected={connected}
        onReset={handleReset}
        canReset={canAdmin}
        user={user}
        onLogout={handleLogout}
        onChangePassword={() => setPasswordOpen(true)}
        onTwoFactor={() => setTwoFactorOpen(true)}
        onSettings={() => { if (closeViews()) setSettingsOpen(true); }}
      />
      {twoFactorOpen && <TwoFactorModal onClose={() => { setTwoFactorOpen(false); api.getMe().then(setUser).catch(() => {}); }} />}
      {passwordOpen && (
        <PasswordModal
          user={user}
          onDone={() => setPasswordOpen(false)}
          onCancel={() => setPasswordOpen(false)}
        />
      )}
      {error && <div className="error-banner">{error}</div>}
      {demo && <DemoBanner demo={demo} />}

      <div className="body">
        <Sidebar
          alertCount={stats ? Object.values(stats.alert_counts || {}).reduce((a, b) => a + b, 0) : 0}
          version={stats ? stats.version : null}
          alertCounts={stats ? stats.alert_counts : null}
          onOpenPolicy={handleOpenPolicy}
          canEditPolicy={canAnalyst}
          view={view}
          onOpenAlerts={closeViews}
          onOpenIncidents={show("incidents", setIncidentsOpen)}
          onOpenDigest={show("digest", setDigestOpen)}
          onOpenSubjects={show("subjects", setSubjectsOpen)}
          onOpenInventory={show("inventory", setInventoryOpen)}
          onOpenAgentMap={show("map", setAgentMapOpen)}
          onOpenIntel={show("intel", setIntelOpen)}
          onOpenMuted={() => { setMuteDraft(null); show("muted", setMuteOpen)(); }}
          mutedCount={stats ? stats.muted_count : 0}
          onOpenLockouts={show("door", setLockoutsOpen)}
          onOpenTry={show("try", setTryOpen)}
          onOpenUndo={show("undo", setUndoOpen)}
          onOpenSessions={show("sessions", setSessionsOpen)}
          onOpenReport={show("report", setReportOpen)}
          onOpenSettings={show("settings", setSettingsOpen)}
          onOpenAccounts={show("accounts", setAccountsOpen)}
          canSeeLockouts={canAdmin}
        />
        <main className="main">
          {/* v1.33: a page, Elastic style: its title and when it was last
              updated, the question box, the filters, then the table in a
              panel with its own toolbar. */}
          <header className="page-head">
            <div>
              <h1 className="page-title">Alerts</h1>
              <p className="page-sub">What the detectors raised, newest first. Open an alert for all of it, or its agent for the whole story.</p>
            </div>
            <div className="page-meta">
              {updatedAt && <span>Updated {updatedAt.toTimeString().slice(0, 8)}</span>}
            </div>
          </header>
          <OverviewStrip overview={overview}
                         onSelectActor={setSelectedActorId}
                         onOpenIncidents={() => setIncidentsOpen(true)}
                         onOpenInventory={() => setInventoryOpen(true)}
                         onFilterSeverity={(s) => setFilters({ ...filters, severity: new Set([s]) })} />
          {/* v1.62: the question, the filters and the table are one housing. */}
          <div className="console">
          <section className="panel query-panel" aria-label="Ask about the alerts">
            <NLSearch
              result={nlResult}
              onResult={setNlResult}
              onClear={() => setNlResult(null)}
            />
          </section>
          <FilterBar filters={filters} onFiltersChange={setFilters} categories={knownCategories}
                     showMuted={showMuted} onShowMuted={setShowMuted} mutedCount={stats ? stats.muted_count : 0}
                     showBlocks={showBlocks} onShowBlocks={toggleBlocks} />
          <section className="panel table-panel" aria-label="Alerts">
          <div className="table-toolbar">
            <span className="tt-count"><b>{shownAlerts.length}</b>
              {nlResult ? " alerts match the question" : " alerts"}
              {hiddenBlocks > 0 && (
                <span className="tt-blocks"> · {hiddenBlocks} building block{hiddenBlocks === 1 ? "" : "s"} hidden</span>
              )}
              {newAgents.length > 0 && (
                <span className="tt-new"> · new in the last day:{" "}
                  {newAgents.slice(0, 3).map((id) => (
                    <button key={id} className="actor-link" onClick={() => setSelectedActorId(id)}>{id}</button>
                  ))}
                  {newAgents.length > 3 && ` and ${newAgents.length - 3} more`}
                </span>
              )}</span>
            <span className="tt-hint">Click a row for the full story</span>
          </div>
          <div className="table-wrap">
            <AlertTable
              alerts={shownAlerts}
              selectedId={panelAlertId}
              onSelectAlert={(a) => { setPanelFallback(a); setPanelAlertId(a.id); }}
              onSelectActor={setSelectedActorId}
              onAcknowledge={acknowledgeAlert}
              onExplain={setExplainAlert}
              onNotes={setNotesAlert}
              onMute={(a) => { setMuteDraft({ category: a.category, actor: a.actor_id, target: "*" }); setMuteOpen(true); }}
              canAct={canAnalyst}
            />
          </div>
          </section>
          </div>
        </main>
      </div>

      {panelAlertId && (
        <AlertPanel
          alert={(nlResult ? nlResult.alerts : alerts).find((x) => x.id === panelAlertId)
                 || alerts.find((x) => x.id === panelAlertId) || panelFallback}
          onClose={() => setPanelAlertId(null)}
          onSelectActor={(actor) => { setPanelAlertId(null); setSessionsOpen(false); setSelectedActorId(actor); }}
          onReplay={(alert) => { if (closeViews()) setSessionsOpen({ id: `e${alert.event_id}`, alert: alert.id }); }}
          onAcknowledge={acknowledgeAlert}
          onAssign={assignAlertToMe}
          onNotes={setNotesAlert}
          onMute={(a) => { setPanelAlertId(null); setMuteDraft({ category: a.category, actor: a.actor_id, target: "*" }); setMuteOpen(true); }}
          canAct={canAnalyst}
        />
      )}

      {actorDetail && (
        <ActorDrawer detail={actorDetail} onClose={() => setSelectedActorId(null)}
                     onSelectActor={setSelectedActorId}
                     onDraftProfile={canAnalyst ? setDraftAgent : undefined} />
      )}

      {incidentsOpen && <IncidentsDrawer canWrite={canAnalyst} onClose={() => setIncidentsOpen(false)} />}

      {digestOpen && (
        <DigestDrawer
          onClose={() => setDigestOpen(false)}
          onSelectActor={(a) => { setDigestOpen(false); setSelectedActorId(a); }}
        />
      )}

      {lockoutsOpen && <LockoutsDrawer onClose={() => setLockoutsOpen(false)} />}

      {draftAgent && (
        <ProfileDraftModal agentId={draftAgent} onClose={() => setDraftAgent(null)}
                           onOpenInEditor={openPolicyWithDraft} />
      )}

      {agentMapOpen && (
        <AgentMapDrawer
          onClose={() => setAgentMapOpen(false)}
          onSelectActor={(a) => { setAgentMapOpen(false); setSelectedActorId(a); }}
        />
      )}

      {subjectsOpen && (
        <SubjectsDrawer
          onClose={() => setSubjectsOpen(false)}
          onSelectActor={(a) => { setSubjectsOpen(false); setSelectedActorId(a); }}
        />
      )}

      {inventoryOpen && <InventoryDrawer onClose={() => setInventoryOpen(false)} />}

      {intelOpen && (
        <IntelDrawer onClose={() => setIntelOpen(false)} canAdmin={canAdmin} canAnalyst={canAnalyst} />
      )}
      {muteOpen && (
        <MuteDrawer onClose={() => setMuteOpen(false)} canAnalyst={canAnalyst} draft={muteDraft}
                    onChanged={() => refreshRef.current()} />
      )}
      {tryOpen && <TryDrawer onClose={() => setTryOpen(false)} />}
      {sessionsOpen && <SessionsDrawer key={sessionsOpen.id || "list"} start={sessionsOpen.id ? sessionsOpen : null} onClose={() => setSessionsOpen(false)} onOpenAlert={setPanelAlertId} />}
      {undoOpen && <UndoDrawer onClose={() => setUndoOpen(false)} />}
      {reportOpen && <ReportDrawer onClose={() => setReportOpen(false)} />}
      {settingsOpen && (
        <SettingsDrawer user={user} version={stats ? stats.version : null} onClose={() => setSettingsOpen(false)}
                        onChangePassword={() => setPasswordOpen(true)} onTwoFactor={() => setTwoFactorOpen(true)} />
      )}
      {accountsOpen && (
        <AccountsDrawer me={user.username} onClose={() => setAccountsOpen(false)} />
      )}

      {explainAlert && (
        <ExplanationModal alert={explainAlert} onClose={() => setExplainAlert(null)} />
      )}

      {notesAlert && (
        <NotesModal alert={notesAlert} canWrite={canAnalyst} onClose={() => setNotesAlert(null)} />
      )}

      {policyOpen && policy && (
        <PolicyEditor
          policy={policy}
          onSave={handleSavePolicy}
          guard={policyGuard}
          onClose={() => setPolicyOpen(false)}
        />
      )}
    </div>
  );
}
