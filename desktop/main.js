// Shadowfax Desktop (v0.38): the dashboard in its own window, with desktop
// notifications for new critical and high alerts and a tray icon.
//
// v1.58: the installer carries a whole Shadowfax server, and starting the app
// starts it (local-server.js), so there is nothing else to install or run. The
// window still shows only what a server serves, so the app and its dashboard
// can never be different versions, and it works the same with a server in
// Docker or anywhere else you can reach.
//
// It is built like a browser that can only visit one site:
//
// * Every page is sandboxed, with no Node.js and context isolation on.
// * The dashboard window may only show its server's origin. Links elsewhere
//   open in the system browser, and only if they are ordinary web links.
// * The dashboard gets three functions from the app (notify, badge, and hear
//   that a notification was clicked) and every call is checked: it must come
//   from that server's page, and the content is validated and cleaned.
// * No permission prompts are granted except copying to the clipboard, which
//   the dashboard uses for one-time secrets like a new API key.
// * Certificate errors are never overridden.

"use strict";

const fs = require("fs");
const path = require("path");
const { pathToFileURL } = require("url");
const {
  app, BrowserWindow, clipboard, Menu, Notification, Tray, dialog, ipcMain, nativeImage, nativeTheme, session, shell,
} = require("electron");
const sec = require("./security");
const { Settings } = require("./settings");
const { checkServer } = require("./server-check");
const { LocalServer, findDatabase, isDatabase, portBusy } = require("./local-server");

const TEST = process.env.SHADOWFAX_DESKTOP_TEST === "1";
if (process.env.SHADOWFAX_DESKTOP_USER_DATA) {
  app.setPath("userData", process.env.SHADOWFAX_DESKTOP_USER_DATA);
}
app.setAppUserModelId("io.github.jhinfosec.shadowfax");  // Windows notifications need it
// Every renderer in the operating system's sandbox. Skipped only when the app
// was started with --no-sandbox, which the end-to-end tests need on CI machines
// that can't create one; pages are still sandboxed by their own settings below.
if (!process.argv.includes("--no-sandbox")) app.enableSandbox();

const CONNECT_URL = pathToFileURL(path.join(__dirname, "connect.html")).href;
const ICON = path.join(__dirname, "build", "icon.png");
const TRAY_ICON = path.join(__dirname, "build", "tray.png");
const BADGE_ICON = path.join(__dirname, "build", "badge.png");

// In test mode, what the app would have shown or opened is recorded here
// instead, so the end-to-end tests can check it without real pop-ups.
const record = { notifications: [], external: [], blocked: [], badge: null, copied: null, atLogin: null, pdfTo: null };
if (TEST) global.__sfxTest = record;

let settings = null;
let tray = null;
let connectWin = null;
let dashboard = null;
let origin = null;
let quitting = false;
let critical = 0;
let gate = new sec.NotificationGate();
let summaryTimer = null;
let local = null;              // the server inside the app (v1.58)
let localOrigin = null;        // where it listens, once it has started
let view = { name: "form" };   // what the connect window shows
let stopped = false;
const checked = new Map();     // origin -> time it last passed checkServer
const live = new Set();        // notifications kept alive until clicked or closed

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on("second-instance", () => showMain());
}

// -- windows -------------------------------------------------------------------

const BASE_PREFS = {
  contextIsolation: true,
  sandbox: true,
  nodeIntegration: false,
  nodeIntegrationInSubFrames: false,
  webviewTag: false,
  spellcheck: false,
  safeDialogs: true,
};

function openConnect(message, warnFor, quiet) {
  // The connect window opens before the dashboard closes: for a moment with no
  // window at all, the app would count as closed and quit.
  const old = dashboard;
  dashboard = null;
  origin = null;
  if (connectWin) {
    connectWin.show();
    connectWin.focus();
    if (message) connectWin.webContents.send("connect:message", String(message));
  } else {
    connectWin = new BrowserWindow({
      width: 560, height: 640, resizable: false, show: false, title: "Shadowfax",
      backgroundColor: "#040606", icon: ICON, autoHideMenuBar: true,
      webPreferences: { ...BASE_PREFS, preload: path.join(__dirname, "connect-preload.js") },
    });
    const win = connectWin;
    const query = new URLSearchParams();
    if (message) query.set("message", String(message));
    if (warnFor) query.set("warn", String(warnFor));
    win.loadURL(query.toString() ? `${CONNECT_URL}?${query}` : CONNECT_URL);
    win.once("ready-to-show", () => { if (!quiet) win.show(); });
    win.on("closed", () => {
      if (win === connectWin) connectWin = null;
      if (!dashboard && !quitting && !tray) app.quit();
    });
  }
  if (old) old.destroy();
  return connectWin;
}

function openDashboard(serverOrigin, quiet) {
  view = { name: "form" };
  origin = serverOrigin;
  gate = new sec.NotificationGate();
  critical = 0;
  settings.remember(serverOrigin);
  dashboard = new BrowserWindow({
    width: 1440, height: 900, minWidth: 960, minHeight: 600, show: false,
    backgroundColor: "#040606", icon: ICON, title: "Shadowfax",
    webPreferences: {
      ...BASE_PREFS,
      preload: path.join(__dirname, "preload.js"),
      // The preload only offers the bridge to this exact origin.
      additionalArguments: [`--sfx-origin=${serverOrigin}`,
                            ...(isOwnServer(serverOrigin) ? ["--sfx-local=1"] : [])],
    },
  });
  const win = dashboard;
  win.loadURL(`${serverOrigin}/`);
  win.once("ready-to-show", () => {
    if (!quiet) win.show();
    if (connectWin) connectWin.close();
  });
  win.webContents.on("did-fail-load", (_e, code, desc, url, isMain) => {
    if (isMain && win === dashboard) openConnect(`Couldn't load ${serverOrigin} (${desc || code}).`);
  });
  win.on("page-title-updated", (e) => {
    e.preventDefault();
    updateTitle();
  });
  win.on("close", (e) => {
    if (!quitting && tray && settings.data.closeToTray && win === dashboard) {
      e.preventDefault();
      win.hide();
    }
  });
  win.on("closed", () => {
    if (win === dashboard) {
      dashboard = null;
      origin = null;
      if (!quitting && !connectWin) app.quit();
    }
  });
  updateTitle();
  return win;
}

function showMain() {
  const w = dashboard || connectWin || openConnect();
  if (w.isMinimized()) w.restore();
  w.show();
  w.focus();
}

function updateTitle() {
  if (!dashboard) return;
  let host = origin;
  try {
    host = new URL(origin).host;
  } catch { /* keep the origin */ }
  const suffix = critical ? ` (${critical} critical)` : "";
  dashboard.setTitle(`Shadowfax · ${host}${suffix}`);
}

// -- the server inside the app (v1.58) ------------------------------------------

const isOwnServer = (o) => Boolean(local && local.running && o && o === localOrigin);

function setView(next) {
  view = next;
  if (connectWin) connectWin.webContents.send("connect:view", publicView());
}

// The connect window is told what to show. A password is in it only while
// that is what it shows.
function publicView() {
  return { ...view, local: Boolean(local && local.available) };
}

const databaseFile = () => findDatabase({ chosen: settings.data.database });

// The address this computer's own server is opened at. "localhost" stays
// "localhost" for someone who used that before: a browser keeps the sign-in
// for each name separately.
function ownAddress() {
  const last = sec.normaliseServerUrl(settings.data.lastServer);
  const port = settings.data.port;
  return last.local && !last.secure && last.origin === `http://localhost:${port}` ? last.origin : `http://127.0.0.1:${port}`;
}

async function startLocal(quiet) {
  const at = ownAddress();
  setView({ name: "starting" });
  if (!connectWin) openConnect(null, null, quiet);
  // One that is already running, from the start script or Docker, is used as
  // it is. The port is tried first: on Windows a refused connection takes two
  // seconds to say so, and this way that's waited for once.
  let found = { ok: false };
  if (await portBusy(settings.data.port)) found = await checkServer(at);
  if (quitting) return false;
  if (found.ok) {
    openDashboard(at, quiet);
    return true;
  }
  const started = await local.start({ port: settings.data.port, database: databaseFile() });
  if (quitting) return false;
  if (started.ok) found = await checkServer(at);
  if (!started.ok || !found.ok) {
    setView({ name: "form" });
    openConnect(started.error || found.error);
    return false;
  }
  localOrigin = at;
  if (started.first) {
    setView({ name: "password", why: "first", username: started.first.username, password: started.first.password });
    openConnect();
    return true;
  }
  openDashboard(at, quiet);
  return true;
}

function askForgot() {
  if (!local.running) {
    dialog.showMessageBox({
      type: "info", title: "Forgot password", icon: ICON, message: "This server wasn't started by the app",
      detail: "To make a new password here, close the window Shadowfax is running in and open this app again. "
        + "It will start Shadowfax itself, with the same data.\n\nFor a server on another computer, run "
        + "python recover.py admin on that computer.",
    });
    return;
  }
  setView({ name: "reset" });
  openConnect();
}

async function chooseData() {
  const picked = await dialog.showOpenDialog({
    title: "Choose your Shadowfax data file", properties: ["openFile"],
    filters: [{ name: "Shadowfax data", extensions: ["db"] }],
  });
  if (picked.canceled || !picked.filePaths.length) return false;
  const file = picked.filePaths[0];
  if (!isDatabase(file)) {
    dialog.showErrorBox("That isn't a Shadowfax data file", "Choose the file called shadowfax.db.");
    return false;
  }
  settings.data.database = file;
  settings.save();
  await local.stop();
  if ((await checkServer(ownAddress())).ok) {
    dialog.showMessageBox({ type: "info", title: "Data file", icon: ICON, message: "Saved for next time",
      detail: "Shadowfax is already running outside this app, with its own data. Close it and open this app again to use the file you chose." });
    return true;
  }
  await startLocal();
  return true;
}

const AT_LOGIN = { args: ["--hidden"] };
const startsAtLogin = () => app.getLoginItemSettings(AT_LOGIN).openAtLogin;
function setAtLogin(on) {
  if (TEST) record.atLogin = on;
  else app.setLoginItemSettings({ ...AT_LOGIN, openAtLogin: on });
  buildMenu();      // it's in two menus, and both show whether it's on
  fillTray();
}

// -- what pages may do ------------------------------------------------------------

function allowedUrl(contents, url) {
  if (dashboard && contents === dashboard.webContents) return sec.isSameOrigin(url, origin);
  if (connectWin && contents === connectWin.webContents) return url.split("?")[0] === CONNECT_URL;
  return false;
}

function openExternal(url) {
  if (!sec.isSafeExternal(url)) {
    record.blocked.push(url);
    return;
  }
  if (TEST) record.external.push(url);
  else shell.openExternal(url);
}

app.on("web-contents-created", (_e, contents) => {
  contents.on("will-attach-webview", (e) => e.preventDefault());
  contents.setWindowOpenHandler(({ url }) => {
    openExternal(url);
    return { action: "deny" };
  });
  const guard = (e, url) => {
    if (!allowedUrl(contents, url)) {
      e.preventDefault();
      openExternal(url);
    }
  };
  contents.on("will-navigate", guard);
  contents.on("will-redirect", guard);
});

function installSessionGuards() {
  const ses = session.defaultSession;
  // v1.59: half of the sign-in is a cookie. Chromium writes cookies to disk
  // when it gets round to it, up to half a minute later; closing the app
  // sooner would sign you out.
  ses.cookies.on("changed", () => { ses.cookies.flushStore().catch(() => {}); });
  const clipboardOk = (wc, requestingUrl) => Boolean(
    dashboard && wc === dashboard.webContents && requestingUrl && sec.isSameOrigin(requestingUrl, origin));
  ses.setPermissionRequestHandler((wc, permission, callback, details) => {
    callback(permission === "clipboard-sanitized-write" && clipboardOk(wc, details && details.requestingUrl));
  });
  ses.setPermissionCheckHandler((wc, permission, requestingOrigin) =>
    permission === "clipboard-sanitized-write" && clipboardOk(wc, requestingOrigin));
}

function fromDashboard(e) {
  return Boolean(dashboard && origin && e.sender === dashboard.webContents && e.senderFrame
    && e.senderFrame === e.sender.mainFrame && sec.isSameOrigin(e.senderFrame.url, origin));
}

function fromConnect(e) {
  return Boolean(connectWin && e.sender === connectWin.webContents && e.senderFrame
    && e.senderFrame.url.split("?")[0] === CONNECT_URL);
}

// -- the connect window's requests ----------------------------------------------

ipcMain.handle("connect:recent", (e) => (fromConnect(e) ? settings.data.servers.slice() : []));

ipcMain.handle("connect:check", async (e, input) => {
  if (!fromConnect(e)) return { ok: false, error: "not allowed" };
  const n = sec.normaliseServerUrl(input);
  if (n.error) return { ok: false, error: n.error };
  const result = await checkServer(n.origin);
  if (result.ok) checked.set(n.origin, Date.now());
  // Plain http to another computer sends your password across the network
  // unencrypted. Allowed, because a lab network may have nothing else, but said.
  return { ...result, origin: n.origin, plainRemote: !n.secure && !n.local };
});

ipcMain.handle("connect:open", (e, input) => {
  if (!fromConnect(e)) return false;
  const n = sec.normaliseServerUrl(input);
  // Only an address that just passed the check: the page can't skip it.
  if (n.error || !checked.has(n.origin) || Date.now() - checked.get(n.origin) > 120000) return false;
  openDashboard(n.origin);
  return true;
});

ipcMain.handle("connect:forget", (e, input) => {
  if (!fromConnect(e)) return [];
  const n = sec.normaliseServerUrl(input);
  if (n.origin) settings.forget(n.origin);
  return settings.data.servers.slice();
});

ipcMain.handle("connect:view", (e) => (fromConnect(e) ? publicView() : { name: "form" }));

ipcMain.handle("connect:start-local", (e) => (fromConnect(e) && local.available ? startLocal() : false));

// A new password for an account on the app's own server. Whoever is at this
// computer could already do this with recover.py; it raises the same alert.
ipcMain.handle("connect:reset", async (e, username, removeTwoFactor) => {
  if (!fromConnect(e) || view.name !== "reset" || !local.running) return { ok: false, error: "not allowed" };
  const name = String(username || "").trim();
  if (!name || name.length > 128) return { ok: false, error: "Type the user name you sign in with." };
  const r = await local.recover({ database: databaseFile(), username: name, removeTwoFactor: Boolean(removeTwoFactor) });
  if (!r.ok) return { ok: false, error: String(r.error || "") };
  setView({ name: "password", why: "reset", username: r.username, password: r.password,
            twoFactor: Boolean(r.two_factor_kept) });
  return { ok: true };
});

ipcMain.handle("connect:copy", (e) => {
  if (!fromConnect(e) || view.name !== "password") return false;
  if (TEST) record.copied = view.password;
  else clipboard.writeText(view.password);
  return true;
});

ipcMain.handle("connect:continue", (e) => {
  if (!fromConnect(e)) return false;
  if ((view.name === "password" || view.name === "reset") && isOwnServer(localOrigin)) openDashboard(localOrigin);
  else setView({ name: "form" });
  return true;
});

ipcMain.handle("connect:choose-data", (e) => (fromConnect(e) ? chooseData() : false));

// -- the dashboard's requests ---------------------------------------------------

ipcMain.on("sfx:notify", (e, payload) => {
  if (!fromDashboard(e)) return;
  const n = sec.validateNotification(payload);
  if (!n) return;
  const verdict = gate.offer(n.id, Date.now());
  if (verdict === "show") showNotification(n);
  else if (verdict === "hold" && !summaryTimer) {
    summaryTimer = setTimeout(() => {
      summaryTimer = null;
      const more = gate.takeHeld();
      if (more) {
        showNotification({ id: null, severity: "high",
          title: `${more} more new alert${more === 1 ? "" : "s"}`, body: "Open Shadowfax to see them." });
      }
    }, gate.windowMs);
  }
});

ipcMain.on("sfx:forgot", (e) => {
  if (fromDashboard(e) && isOwnServer(origin)) askForgot();
});

// v1.62: the app's own two options, for the dashboard's Settings. Only for the
// server inside the app: one on another computer has no say in what this one
// starts or keeps running.
const appOptions = () => ({
  ...(process.platform === "win32" || TEST ? { atLogin: TEST ? Boolean(record.atLogin) : startsAtLogin() } : {}),
  ...(tray ? { closeToTray: settings.data.closeToTray } : {}),
});

ipcMain.handle("sfx:options", (e) => (fromDashboard(e) && isOwnServer(origin) ? appOptions() : null));

ipcMain.handle("sfx:set-option", (e, name, on) => {
  if (!fromDashboard(e) || !isOwnServer(origin)) return null;
  if (typeof on === "boolean" && Object.hasOwn(appOptions(), name)) {
    if (name === "atLogin") setAtLogin(on);
    else {
      settings.data.closeToTray = on;
      settings.save();
    }
  }
  return appOptions();
});

// v1.65: the report as a PDF. The page can only ask for itself to be printed;
// where the file goes, and whether there is one, is up to the person.
ipcMain.handle("sfx:save-pdf", async (e, name) => {
  if (!fromDashboard(e) || !isOwnServer(origin)) return null;
  const safe = String(name).replace(/[^\w .-]/g, "").replace(/^[. ]+/, "").trim().slice(0, 100) || "Shadowfax report";
  try {
    // The window's own black shows through in a PDF's margins.
    dashboard.setBackgroundColor("#ffffff");
    const pdf = await dashboard.webContents.printToPDF({ printBackground: true, preferCSSPageSize: true, generateTaggedPDF: true })
      .finally(() => dashboard && dashboard.setBackgroundColor("#040606"));
    const target = TEST ? { filePath: record.pdfTo } : await dialog.showSaveDialog(dashboard, {
      title: "Save the report", defaultPath: path.join(app.getPath("documents"), `${safe}.pdf`), filters: [{ name: "PDF", extensions: ["pdf"] }],
    });
    if (target.canceled || !target.filePath) return "cancelled";
    await fs.promises.writeFile(target.filePath, pdf);
    if (!TEST) shell.showItemInFolder(target.filePath);
    return "saved";
  } catch {
    return "failed";
  }
});

ipcMain.on("sfx:badge", (e, count) => {
  if (!fromDashboard(e)) return;
  const c = sec.validateBadge(count);
  if (c === null) return;
  critical = c;
  record.badge = c;
  updateTitle();
  try {
    app.setBadgeCount(c);
  } catch { /* not every desktop has a badge */ }
  if (dashboard && process.platform === "win32") {
    dashboard.setOverlayIcon(c ? nativeImage.createFromPath(BADGE_ICON) : null,
                             c ? `${c} open critical alerts` : "");
  }
  if (tray) tray.setToolTip(c ? `Shadowfax: ${c} open critical alert${c === 1 ? "" : "s"}` : "Shadowfax");
});

function showNotification(n) {
  if (TEST) {
    record.notifications.push(n);
    return;
  }
  if (!Notification.isSupported()) return;
  const note = new Notification({ title: n.title, body: n.body, silent: n.severity !== "critical",
                                  icon: ICON });
  live.add(note);
  const done = () => live.delete(note);
  note.on("click", () => {
    done();
    showMain();
    if (n.id && dashboard) dashboard.webContents.send("sfx:open-alert", n.id);
  });
  note.on("close", done);
  note.show();
}

// -- menus and tray ----------------------------------------------------------------

function atLoginItem() {
  if (process.platform !== "win32" && !TEST) return [];
  return [{ label: "Start with Windows", type: "checkbox", checked: TEST ? Boolean(record.atLogin) : startsAtLogin(),
            click: (item) => setAtLogin(item.checked) }];
}

function buildMenu() {
  const template = [
    ...(process.platform === "darwin" ? [{ role: "appMenu" }] : []),
    { label: "File", submenu: [
      { label: "Switch server…", accelerator: "CmdOrCtrl+Shift+S", click: () => openConnect() },
      ...(local.available ? [
        { label: "Forgot password…", click: () => askForgot() },
        { label: "Choose data file…", click: () => { chooseData(); } },
        ...atLoginItem(),
      ] : []),
      { type: "separator" },
      { label: "Quit", accelerator: "CmdOrCtrl+Q", click: () => { quitting = true; app.quit(); } },
    ] },
    { role: "editMenu" },
    { label: "View", submenu: [
      { role: "reload" }, { type: "separator" },
      { role: "resetZoom" }, { role: "zoomIn" }, { role: "zoomOut" }, { type: "separator" },
      { role: "togglefullscreen" }, { role: "toggleDevTools" },
    ] },
    { label: "Help", submenu: [
      { label: "Shadowfax on GitHub", click: () => openExternal("https://github.com/jh-infosec/Shadowfax") },
      { label: "About Shadowfax Desktop", click: () => dialog.showMessageBox({
        type: "info", title: "Shadowfax Desktop", icon: ICON,
        message: `Shadowfax Desktop ${app.getVersion()}`,
        detail: `Electron ${process.versions.electron}, Chromium ${process.versions.chrome}` +
          (origin ? `\nConnected to ${origin}` : ""),
      }) },
    ] },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

function createTray() {
  try {
    tray = new Tray(nativeImage.createFromPath(TRAY_ICON));
  } catch {
    tray = null;   // a desktop without a tray: closing the window quits
    return;
  }
  tray.setToolTip("Shadowfax");
  fillTray();
  tray.on("click", () => showMain());
}

function fillTray() {
  if (!tray) return;
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: "Open Shadowfax", click: () => showMain() },
    { label: "Switch server…", click: () => { openConnect(); } },
    ...(local.available ? atLoginItem() : []),
    { type: "separator" },
    { label: "Quit", click: () => { quitting = true; app.quit(); } },
  ]));
}

// -- start -----------------------------------------------------------------------

function startingServer() {
  const arg = process.argv.find((a) => a.startsWith("--server="));
  const given = (arg && arg.slice("--server=".length)) || process.env.SHADOWFAX_DESKTOP_SERVER;
  return given ? { address: given, fromCommandLine: true }
    : { address: settings.data.lastServer, fromCommandLine: false };
}

app.on("before-quit", (e) => {
  quitting = true;
  // The app's own server goes with it, given a moment to finish what it's doing.
  if (local && local.running && !stopped) {
    e.preventDefault();
    local.stop().then(() => { stopped = true; app.quit(); });
  }
});
app.on("activate", () => showMain());
app.on("window-all-closed", () => {
  if (!tray || quitting) app.quit();
});

app.whenReady().then(async () => {
  // v1.31: dark window frames, the title bar included on Windows, to match
  // the app inside them (and ShadowSnip beside it), whatever the system theme.
  nativeTheme.themeSource = "dark";
  settings = new Settings(app.getPath("userData"));
  settings.load();
  // Where the server is: beside the packaged app's own files, or, from a
  // checkout, wherever make-server.js put it. The tests say which to use.
  local = new LocalServer({
    dir: TEST ? process.env.SHADOWFAX_DESKTOP_RUNTIME
      : path.join(app.isPackaged ? process.resourcesPath : __dirname, "server"),
    logFile: path.join(app.getPath("userData"), "server.log"),
    onStopped: (why) => { if (!quitting) openConnect(why); },
  });
  installSessionGuards();
  buildMenu();
  if (!TEST || process.env.SHADOWFAX_DESKTOP_TRAY === "1") createTray();
  const start = startingServer();
  const quiet = process.argv.includes("--hidden") && Boolean(tray);
  // v1.58: unless told otherwise, Shadowfax on this computer: used if it's
  // running, started if it isn't.
  if (local.available && !start.fromCommandLine
      && (!start.address || sec.normaliseServerUrl(start.address).local)) {
    const last = start.address && sec.normaliseServerUrl(start.address).origin;
    if (last && last !== ownAddress() && (await checkServer(last)).ok) openDashboard(last, quiet);
    else await startLocal(quiet);
    return;
  }
  if (!start.address) {
    openConnect();
    return;
  }
  const n = sec.startupPlan(start.address, start.fromCommandLine);
  if (n.error) {
    openConnect(n.error);
    return;
  }
  if (n.warn) {
    // Plain http to another computer, named on the command line: the connect
    // window shows the warning and waits for "Connect anyway".
    openConnect(null, n.origin);
    return;
  }
  const result = await checkServer(n.origin);
  if (result.ok) openDashboard(n.origin, quiet);
  else openConnect(result.error);
});
