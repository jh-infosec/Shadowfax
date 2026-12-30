// API client for the Shadowfax backend.
//
// Every function here is a thin wrapper around fetch. The dashboard never
// talks to SQLite directly -- it only ever calls this API, matching the
// "dashboard communicates only with the API" rule in architecture.md.

// Where the backend lives.
//
// `??`, not `||`: an explicitly empty VITE_API_BASE is a real answer, not a
// missing one. It means "same origin as this page", which is how the packaged
// container serves things -- one process, one port, and no CORS to configure.
// Unset (the dev server, where Vite is on :5173 and uvicorn on :8000) still
// falls back to the local backend.
const API_BASE = import.meta.env.VITE_API_BASE ?? (import.meta.env.DEV ? `http://${window.location.hostname}:8000` : "");

// The page's half of the session (v1.59). The other half is a cookie the
// browser sends and no script here can read, and the server wants both. So a
// script that got into this page couldn't take the session away with it.
// Kept in localStorage so a reload, and the other tabs, stay signed in.
const TOKEN_KEY = "shadowfax_page_token";
const SESSION_HEADER = "X-Shadowfax-Session";
// The cookie goes to this server only. In development that's another port.
const CREDENTIALS = API_BASE ? "include" : "same-origin";
try {
  localStorage.removeItem("shadowfax_token");      // a whole token, from before v1.59
} catch {
  /* storage may be unavailable */
}
let authToken = null;
try {
  authToken = localStorage.getItem(TOKEN_KEY);
} catch {
  authToken = null;
}

// Called when the API reports 401 on a non-login request, i.e. the session is
// no longer valid. App registers this to drop back to the login screen.
let onUnauthorized = null;

export function setUnauthorizedHandler(fn) {
  onUnauthorized = fn;
}

export function getToken() {
  return authToken;
}

export function setToken(token) {
  authToken = token || null;
  try {
    if (authToken) localStorage.setItem(TOKEN_KEY, authToken);
    else {
      localStorage.removeItem(TOKEN_KEY);
      localStorage.removeItem(REFRESH_AT_KEY);
    }
  } catch {
    /* storage may be unavailable; the in-memory token still works */
  }
  if (!authToken) clearTimeout(refreshTimer);
}

// Token rotation (v0.33). Each token lives about half an hour; the server says
// when to swap it (`refresh_after_seconds`) and the dashboard does so in the
// background for as long as it is open. Several tabs share one token through
// localStorage, so only one of them may swap it at a time: a Web Lock makes
// them take turns, and a tab that finds the stored token already changed just
// adopts it. Swapping the same token twice would look exactly like a stolen
// copy being used, and the server would end the session.
const REFRESH_AT_KEY = "shadowfax_refresh_at";
const REFRESH_RETRY_MS = 30000;
let refreshTimer = null;

function storedRefreshAt() {
  try {
    const at = Number(localStorage.getItem(REFRESH_AT_KEY));
    return Number.isFinite(at) && at > 0 ? at : Date.now();
  } catch {
    return Date.now();
  }
}

function armRefresh(at) {
  clearTimeout(refreshTimer);
  if (!authToken) return;
  refreshTimer = setTimeout(refreshNow, Math.max(1000, at - Date.now()));
}

function scheduleRefresh(seconds) {
  const at = Date.now() + Math.max(1, seconds) * 1000;
  try {
    localStorage.setItem(REFRESH_AT_KEY, String(at));
  } catch {
    /* in-memory timer still works */
  }
  armRefresh(at);
}

async function refreshOnce() {
  let stored = null;
  try {
    stored = localStorage.getItem(TOKEN_KEY);
  } catch {
    stored = null;
  }
  if (stored && stored !== authToken) {
    // Another tab swapped it while this one waited for the lock.
    authToken = stored;
    armRefresh(storedRefreshAt());
    return;
  }
  if (!authToken) return;
  const res = await fetch(`${API_BASE}/auth/refresh`, {
    method: "POST",
    headers: { [SESSION_HEADER]: authToken },
    credentials: CREDENTIALS,
  });
  if (res.ok) {
    const data = await res.json();
    setToken(data.page_token);
    scheduleRefresh(data.refresh_after_seconds);
  } else if (res.status === 401) {
    setToken(null);
    if (onUnauthorized) onUnauthorized();
  } else if (res.status === 409) {
    // Already swapped (a retried request); the newer token arrives via storage.
    armRefresh(Date.now() + 2000);
  } else {
    armRefresh(Date.now() + REFRESH_RETRY_MS);
  }
}

export async function refreshNow() {
  try {
    if (typeof navigator !== "undefined" && navigator.locks) {
      await navigator.locks.request("shadowfax-token-refresh", refreshOnce);
    } else {
      await refreshOnce();
    }
  } catch {
    // Offline or the server restarting: try again shortly. The old token is
    // still good until it expires.
    armRefresh(Date.now() + REFRESH_RETRY_MS);
  }
}

// Another tab signed in, swapped the token or signed out.
if (typeof window !== "undefined") {
  window.addEventListener("storage", (e) => {
    if (e.key !== TOKEN_KEY) return;
    authToken = e.newValue || null;
    if (authToken) armRefresh(storedRefreshAt());
    else {
      clearTimeout(refreshTimer);
      if (onUnauthorized) onUnauthorized();
    }
  });
}

// A page loaded with a stored token picks up the schedule where it was left.
if (authToken) armRefresh(storedRefreshAt());

async function request(path, { headers: extraHeaders, ...options } = {}) {
  const headers = { "Content-Type": "application/json", ...(extraHeaders || {}) };
  if (authToken && !headers[SESSION_HEADER]) headers[SESSION_HEADER] = authToken;
  const res = await fetch(`${API_BASE}${path}`, { headers, credentials: CREDENTIALS, ...options });
  if (!res.ok) {
    const body = await res.text().catch(() => "");
    const err = new Error(`${options.method || "GET"} ${path} failed: ${res.status} ${body}`);
    err.status = res.status;
    // Keep the server's structured reason, so a refusal that lists its problems
    // can be shown as a list rather than as a line of JSON.
    try {
      err.detail = JSON.parse(body).detail;
    } catch {
      err.detail = undefined;
    }
    // A 401 on anything other than the login attempt means the session died.
    if (res.status === 401 && path !== "/auth/login") {
      setToken(null);
      if (onUnauthorized) onUnauthorized();
    }
    throw err;
  }
  return res.json();
}

// Authentication

// `second` is {totp_code} or {recovery_code} (v0.25). Without one, an account
// with two-factor on throws with err.detail.mfa_required.
export async function login(username, password, second = {}) {
  const data = await request("/auth/login", {
    method: "POST",
    headers: { [SESSION_HEADER]: "new" },        // asks for the cookie
    body: JSON.stringify({ username, password, ...second }),
  });
  setToken(data.page_token);
  scheduleRefresh(data.refresh_after_seconds);
  return data.user; // { username, role }
}

// The public demo (v0.44). /demo is open to anyone; /auth/visitor only exists
// in demo mode and hands out a read-only session for the shared visitor.
export function getDemo() {
  return request("/demo");
}

export async function visitor() {
  const data = await request("/auth/visitor", { method: "POST", headers: { [SESSION_HEADER]: "new" } });
  setToken(data.page_token);
  scheduleRefresh(data.refresh_after_seconds);
  return data.user;
}

export async function logout() {
  try {
    await request("/auth/logout", { method: "POST" });
  } catch {
    /* even if the call fails, drop the local token */
  }
  setToken(null);
}

export function getMe() {
  return request("/auth/me");
}

// v0.19. Throws with `err.detail.problems` when the new password is refused.
export function changePassword(currentPassword, newPassword) {
  return request("/auth/password", {
    method: "POST",
    body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
  });
}

// URL for the Server-Sent Events stream (v0.17.1). The browser EventSource
// can't set headers, so something has to go in the URL -- and URLs are what
// access logs record. Not the session token, then: a single-use ticket that
// expires in 30 seconds, asked for like everything else here. Each connection
// needs a fresh one, so this is called on every (re)connect.
export async function streamUrl() {
  const { ticket } = await request("/stream/ticket", { method: "POST" });
  return `${API_BASE}/stream?ticket=${encodeURIComponent(ticket)}`;
}

export function getStats() {
  return request("/stats");
}

export function getActors() {
  return request("/actors");
}

export function getActorDetail(actorId) {
  return request(`/actors/${encodeURIComponent(actorId)}`);
}

export function getAlerts(filters = {}) {
  const params = new URLSearchParams();
  (filters.severity || []).forEach((s) => params.append("severity", s));
  (filters.actorType || []).forEach((t) => params.append("actor_type", t));
  (filters.category || []).forEach((c) => params.append("category", c));
  if (filters.search) params.append("search", filters.search);
  // v0.42: muted alerts are left out unless asked for ("include" or "only").
  if (filters.suppressed) params.append("suppressed", filters.suppressed);
  const qs = params.toString();
  return request(`/alerts${qs ? `?${qs}` : ""}`);
}

// v1.41: the overview strip above the table.
export function getOverview() {
  return request("/overview");
}

// v1.38: the AI installed on each computer, from the connectors.
export function getInventory() {
  return request("/inventory");
}

// Subjects (v0.26): what other tools reported findings about.
export function getSubjects() {
  return request("/subjects");
}

// v1.1: which agents handed work to which. `hours` limits it to recent ones.
export function getAgentMap(hours) {
  return request(hours ? `/agents/map?hours=${encodeURIComponent(hours)}` : "/agents/map");
}

export function getIncidents() {
  return request("/incidents");
}

export function getIncident(id) {
  return request(`/incidents/${encodeURIComponent(id)}`);
}

// Investigation assistant (v0.5). These are read-only: the assistant explains
// a finding, it never creates or changes one. `source` in the reply is "llm",
// "deterministic" (no model configured) or "deterministic_fallback" (a model
// call was attempted and failed).
export function explainAlert(id) {
  return request(`/alerts/${encodeURIComponent(id)}/explain`);
}

// A second opinion (v1.10): the case that the alert is harmless, with
// `points` ({side: "harmless" | "against", text}) and `strength` ("weak",
// "moderate" or "strong"). Read-only like explain: it mutes nothing.
export function secondOpinion(id) {
  return request(`/alerts/${encodeURIComponent(id)}/second-opinion`);
}

// Case notes (v0.35). kind is "alert" or "incident". Append-only: there is no
// edit or delete, on the server or here.
export function getNotes(kind, id) {
  return request(`/${kind === "alert" ? "alerts" : "incidents"}/${encodeURIComponent(id)}/notes`);
}

export function addNote(kind, id, body) {
  return request(`/${kind === "alert" ? "alerts" : "incidents"}/${encodeURIComponent(id)}/notes`, {
    method: "POST",
    body: JSON.stringify({ body }),
  });
}

export function explainIncident(id) {
  return request(`/incidents/${encodeURIComponent(id)}/explain`);
}

export function getAssistantStatus() {
  return request("/assistant/status");
}

// Natural-language alert search (v0.5.2). The assistant translates `query`
// into a validated filter and returns the matching alerts plus how it read the
// query: { query, filters, interpretation, source, count, alerts }.
export function nlSearch(query) {
  return request("/search", { method: "POST", body: JSON.stringify({ query }) });
}

// Triage digest (v0.8). Read-only: the ranking is computed server-side and
// deterministically; the assistant only writes the covering narrative.
export function getDigest(limit) {
  const qs = limit ? `?limit=${encodeURIComponent(limit)}` : "";
  return request(`/digest${qs}`);
}

// Tamper-evident ledger (v0.9). Both are read-only. `verifyLedger` recomputes
// the whole hash chain server-side and returns
// { ok, entries, verified, head, broken_at, reason, summary, recorded_head };
// `getLedgerHead` returns just { entry_count, head_hash, updated_at } so the
// head can be exported and anchored outside the database's own trust boundary.
export function verifyLedger() {
  return request("/ledger/verify");
}

export function getLedgerHead() {
  return request("/ledger/head");
}

// Sign-in lockouts (v0.10). Admin-only. `getLockouts` returns the scopes with
// failures in the window plus the settings in force; `clearLockout` releases a
// username and is itself recorded as an event.
export function getLockouts() {
  return request("/auth/lockouts");
}

export function clearLockout(username) {
  return request(`/auth/lockouts/${encodeURIComponent(username)}`, { method: "DELETE" });
}

// Accounts (v0.23). Admin-only. Passwords and keys come back exactly once, in
// the response to the call that made them; nothing here can read one later.
export function listUsers() {
  return request("/users");
}

export function createUser(username, role) {
  return request("/users", {
    method: "POST",
    body: JSON.stringify({ username, role, generate: true }),
  });
}

export function resetUserPassword(username) {
  return request(`/users/${encodeURIComponent(username)}/password`, {
    method: "POST",
    body: JSON.stringify({ generate: true }),
  });
}

// v0.24: {role} and/or {disabled}. Refused for your own account, and for the
// last enabled admin.
export function updateUser(username, patch) {
  return request(`/users/${encodeURIComponent(username)}`, {
    method: "PATCH",
    body: JSON.stringify(patch),
  });
}

// Two-factor (v0.25).
export function getTotp() {
  return request("/auth/totp");
}

export function startTotp(currentPassword) {
  return request("/auth/totp/setup", {
    method: "POST",
    body: JSON.stringify({ current_password: currentPassword }),
  });
}

export function confirmTotp(code) {
  return request("/auth/totp/confirm", { method: "POST", body: JSON.stringify({ code }) });
}

export function disableTotp(currentPassword, code) {
  const second = code.includes("-") ? { recovery_code: code } : { code };
  return request("/auth/totp/disable", {
    method: "POST",
    body: JSON.stringify({ current_password: currentPassword, ...second }),
  });
}

// v0.27: replace the recovery codes. Password and a current code, both.
export function newRecoveryCodes(currentPassword, code) {
  return request("/auth/totp/recovery-codes", {
    method: "POST",
    body: JSON.stringify({ current_password: currentPassword, code }),
  });
}

export function resetUserTotp(username) {
  return request(`/users/${encodeURIComponent(username)}/totp/reset`, { method: "POST" });
}

export function listApiKeys() {
  return request("/api-keys");
}

export function createApiKey(label) {
  return request("/api-keys", { method: "POST", body: JSON.stringify({ label: label || null }) });
}

export function revokeApiKey(id) {
  return request(`/api-keys/${encodeURIComponent(id)}`, { method: "DELETE" });
}

// v0.29: a draft permission profile from what the agent has done. Read-only.
export function getProfileDraft(agentId) {
  return request(`/agents/${encodeURIComponent(agentId)}/profile-draft`);
}

export function getPolicy() {
  return request("/policy");
}

// v1.66: what Shadowfax would say about a command, a tool call or a text.
export function tryCommand(kind, text) {
  return request("/try", { method: "POST", body: JSON.stringify({ kind, text }) });
}

// v1.65: the activity report. A preview is worked out; making one numbers it
// and writes it into the ledger.
export function previewReport(ask) {
  return request("/report/preview", { method: "POST", body: JSON.stringify(ask) });
}

export function makeReport(ask) {
  return request("/report", { method: "POST", body: JSON.stringify(ask) });
}

export function getReports() {
  return request("/reports");
}

// v1.64: whether a critical command waits for a yes.
export function getAskFirst() {
  return request("/ask-first");
}

export function getSessions(days = 7) {
  return request(`/sessions?days=${days}`);
}

export function getSession(id) {
  return request(`/sessions/${encodeURIComponent(id)}`);
}

export function getUndo() {
  return request("/undo");
}

export function setUndo(enabled) {
  return request("/undo", { method: "PUT", body: JSON.stringify({ enabled }) });
}

export function putBack(id, paths = null) {
  return request(`/undo/${encodeURIComponent(id)}`, { method: "POST", body: JSON.stringify({ paths }) });
}

export function setAskFirst(enabled) {
  return request("/ask-first", { method: "PUT", body: JSON.stringify({ enabled }) });
}

export function updatePolicy(policy) {
  return request("/policy", { method: "PUT", body: JSON.stringify(policy) });
}

export function resetData() {
  return request("/reset", { method: "POST" });
}

export function ingestEvents(events) {
  return request("/events", { method: "POST", body: JSON.stringify(events) });
}

// Acknowledge, assign or annotate an alert. `patch` may carry any of
// { acknowledged, acknowledged_by, assigned_to, note }; only the fields
// present are changed. The alert's id is stable, so this state persists
// across the rescans that rebuild the alert.
export function setAlertState(alertId, patch) {
  return request(`/alerts/${encodeURIComponent(alertId)}/state`, {
    method: "PATCH",
    body: JSON.stringify(patch),
  });
}

export { API_BASE };

// Threat intel (v0.39). Reading is open to anyone signed in, lookups to
// analysts, and every change to admins (the server enforces all of it).
export function getIntelFeeds() {
  return request("/intel/feeds");
}

export function getIntelPresets() {
  return request("/intel/presets");
}

export function addIntelFeed(body) {
  return request("/intel/feeds", { method: "POST", body: JSON.stringify(body) });
}

export function updateIntelFeed(id, changes) {
  return request(`/intel/feeds/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify(changes) });
}

export function removeIntelFeed(id) {
  return request(`/intel/feeds/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export function refreshIntelFeed(id) {
  return request(`/intel/feeds/${encodeURIComponent(id)}/refresh`, { method: "POST" });
}

export function getIntelEntries(id) {
  return request(`/intel/feeds/${encodeURIComponent(id)}/entries?limit=10000`);
}

export function setIntelEntries(id, values) {
  return request(`/intel/feeds/${encodeURIComponent(id)}/entries`, {
    method: "PUT", body: JSON.stringify({ values }),
  });
}

export function intelLookup(value) {
  return request(`/intel/lookup?value=${encodeURIComponent(value)}`);
}


// Muting false positives (v0.42). Anyone signed in can see the rules; analysts
// make and end them, and the server records both in the ledger.
export function getSuppressions() {
  return request("/suppressions");
}

export function previewSuppression(rule) {
  return request("/suppressions/preview", { method: "POST", body: JSON.stringify(rule) });
}

export function createSuppression(rule) {
  return request("/suppressions", { method: "POST", body: JSON.stringify(rule) });
}

export function endSuppression(id, reason) {
  return request(`/suppressions/${encodeURIComponent(id)}/end`, {
    method: "POST", body: JSON.stringify({ reason: reason || null }),
  });
}
