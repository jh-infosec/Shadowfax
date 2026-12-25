import { useSyncExternalStore } from "react";

// What you've chosen for this computer (v1.62): each a word in the browser's
// storage, checked when it's read, so a damaged one is only the default again.
// Everything that shows or uses one asks here, so a switch in Settings and the
// same switch elsewhere always agree, in other tabs too. Nothing here is
// secret and none of it reaches the server.
const PREFS = {
  sound: ["on", "off"],                       // a tone for new alerts
  soundFrom: ["medium", "high", "critical"],  // the least severe that gets one
  notify: ["high", "critical", "off"],        // the desktop app's notifications
  motion: ["on", "off"],
  blocks: ["off", "on"],                      // building blocks in the table
};
const PREFIX = "shadowfax.";
const chosen = {};                            // holds for this visit where storage doesn't
const listeners = new Set();

export function getPref(name) {
  if (name in chosen) return chosen[name];
  let raw = null;
  try { raw = window.localStorage.getItem(PREFIX + name); } catch { /* a private window */ }
  return PREFS[name].includes(raw) ? raw : PREFS[name][0];
}

export function setPref(name, value) {
  if (!PREFS[name].includes(value)) return;
  chosen[name] = value;
  try { window.localStorage.setItem(PREFIX + name, value); } catch { /* this visit only */ }
  listeners.forEach((fn) => fn());
}

window.addEventListener("storage", (e) => {
  const name = e.key && e.key.startsWith(PREFIX) ? e.key.slice(PREFIX.length) : null;
  if (e.key !== null && !(name in PREFS)) return;
  if (name) delete chosen[name];
  else Object.keys(chosen).forEach((k) => delete chosen[k]);
  listeners.forEach((fn) => fn());
});

const subscribe = (fn) => { listeners.add(fn); return () => listeners.delete(fn); };

export function usePref(name) {
  const value = useSyncExternalStore(subscribe, () => getPref(name));
  return [value, (v) => setPref(name, v)];
}
