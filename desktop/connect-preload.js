// The connect window's link to the app (v0.38). The page asks; main.js decides.

"use strict";

const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("shadowfaxConnect", Object.freeze({
  recent: () => ipcRenderer.invoke("connect:recent"),
  check: (address) => ipcRenderer.invoke("connect:check", String(address)),
  open: (address) => ipcRenderer.invoke("connect:open", String(address)),
  forget: (address) => ipcRenderer.invoke("connect:forget", String(address)),
  // v1.58: the server inside the app, and the passwords it makes. The page
  // shows a password once; copying it is done by the app.
  view: () => ipcRenderer.invoke("connect:view"),
  startLocal: () => ipcRenderer.invoke("connect:start-local"),
  reset: (username, removeTwoFactor) => ipcRenderer.invoke("connect:reset", String(username), Boolean(removeTwoFactor)),
  copy: () => ipcRenderer.invoke("connect:copy"),
  proceed: () => ipcRenderer.invoke("connect:continue"),
  chooseData: () => ipcRenderer.invoke("connect:choose-data"),
  onView: (fn) => ipcRenderer.on("connect:view", (_e, view) => fn(view)),
  onMessage: (fn) => ipcRenderer.on("connect:message", (_e, text) => fn(String(text))),
}));
