// The dashboard window's only link to the app (v0.38).
//
// Sandboxed: it can't reach Node.js or the file system. It offers the page
// three functions and nothing else (a fourth, for a forgotten password, when
// the server is the app's own, and since v1.62 two
// options of the app's and since v1.65 saving its own page as a PDF), and only when the page is the Shadowfax server
// this window was opened for. main.js checks every call again.

"use strict";

const { contextBridge, ipcRenderer } = require("electron");

const arg = process.argv.find((a) => a.startsWith("--sfx-origin="));
const expected = arg ? arg.slice("--sfx-origin=".length) : null;
// v1.58: only for the server that runs inside the app, where the app can help
// someone who forgot their password. The page can ask; it learns nothing back.
const local = process.argv.includes("--sfx-local=1");
const ALERT_ID = /^[0-9a-f]{16}$/;

if (expected && window.location.origin === expected) {
  let opener = null;
  ipcRenderer.on("sfx:open-alert", (_e, id) => {
    if (typeof id === "string" && ALERT_ID.test(id) && opener) opener(id);
  });
  contextBridge.exposeInMainWorld("shadowfaxDesktop", Object.freeze({
    notify: (alert) => {
      if (!alert || typeof alert !== "object") return;
      ipcRenderer.send("sfx:notify", {
        id: String(alert.id), severity: String(alert.severity),
        title: String(alert.title), body: String(alert.body),
      });
    },
    setBadge: (count) => ipcRenderer.send("sfx:badge", Number(count)),
    ...(local ? { forgotPassword: () => ipcRenderer.send("sfx:forgot"),
      options: () => ipcRenderer.invoke("sfx:options"),
      savePdf: (name) => ipcRenderer.invoke("sfx:save-pdf", String(name)),
      setOption: (name, on) => ipcRenderer.invoke("sfx:set-option", String(name), Boolean(on)) } : {}),
    onOpenAlert: (fn) => { opener = typeof fn === "function" ? fn : null; },
  }));
}
