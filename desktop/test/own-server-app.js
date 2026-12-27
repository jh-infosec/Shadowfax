// The desktop app with the server inside it (v1.58): what someone sees who
// installs it and has nothing else. Run it under xvfb-run on Linux:
//
//     node make-server.js linux && node test/own-server-app.js server

"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const { _electron: electron } = require("playwright-core");

const PORT = 8155;
const AT = `http://127.0.0.1:${PORT}`;
const RUNTIME = path.resolve(process.argv[2] || "server");
const SHOTS = process.env.SFX_SCREENSHOTS;
let passed = 0;
function check(label, ok) {
  console.log(`[${ok ? "PASS" : "FAIL"}] ${label}`);
  if (!ok) throw new Error(`failed: ${label}`);
  passed += 1;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const up = async () => {
  try {
    return (await fetch(`${AT}/healthz`)).ok;
  } catch {
    return false;
  }
};
const until = async (want) => {
  for (let i = 0; i < 100 && (await up()) !== want; i += 1) await sleep(200);
  return (await up()) === want;
};

async function main() {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "sfx-own-app-"));
  const userData = path.join(home, "settings");
  const settingsFile = path.join(userData, "shadowfax-desktop.json");
  fs.mkdirSync(userData);
  fs.writeFileSync(settingsFile, JSON.stringify({ port: PORT }));
  let tray = "";
  const launch = () => electron.launch({
    executablePath: require("electron"),
    args: [...(process.env.SFX_NO_SANDBOX === "1" ? ["--no-sandbox"] : []), path.join(__dirname, "..")],
    env: { ...process.env, HOME: home, LOCALAPPDATA: home, SHADOWFAX_DESKTOP_TEST: "1", SHADOWFAX_DESKTOP_TRAY: tray, SHADOWFAX_DESKTOP_SERVER: "",
           SHADOWFAX_ADMIN_PASSWORD: "", SHADOWFAX_DB: "", SHADOWFAX_DESKTOP_USER_DATA: userData, SHADOWFAX_DESKTOP_RUNTIME: RUNTIME },
  });
  const shot = async (win, name) => {
    if (!SHOTS) return;
    await win.waitForTimeout(1500);
    await win.screenshot({ path: path.join(SHOTS, `${name}.png`) });
  };
  const signIn = async (win, password) => {
    await win.waitForSelector('input[autocomplete="username"]');
    await win.click('input[autocomplete="username"]', { timeout: 5000 });
    await win.keyboard.type("admin");
    await win.fill('input[type="password"]', password);
    await win.click('button[type="submit"]');
  };

  console.log("== the first start ==");
  let app = await launch();
  let win = await app.firstWindow();
  await win.waitForSelector("#view-password:not([hidden])", { timeout: 90000 });
  check("with nothing installed, opening the app starts Shadowfax", await up());
  const first = await win.inputValue("#pw-value");
  check("and shows the new account and its password", (await win.inputValue("#pw-user")) === "admin" && first.length >= 20);
  check("all of it fits in the window", await win.evaluate(() =>
    document.documentElement.scrollHeight <= document.documentElement.clientHeight));
  await shot(win, "welcome");
  await win.click("#pw-copy");
  await win.waitForFunction(() => document.getElementById("pw-copy").textContent === "Copied");
  check("Copy copies exactly it", (await app.evaluate(() => global.__sfxTest.copied)) === first);
  let next = app.waitForEvent("window");
  await win.click("#pw-go");
  let dash = await next;
  await signIn(dash, first);
  await dash.waitForSelector(".table-wrap", { timeout: 20000 });
  check("it signs in", dash.url().startsWith(AT));

  console.log("\n== a forgotten password ==");
  next = app.waitForEvent("window");
  await dash.evaluate(() => window.shadowfaxDesktop.forgotPassword());
  win = await next;
  await win.waitForSelector("#view-reset:not([hidden])");
  check("the dashboard can only ask: nothing is reset until someone presses the app's own button",
    (await fetch(`${AT}/auth/login`, { method: "POST",
      headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: "admin", password: first }) })).status === 200);
  await shot(win, "forgot");
  await win.fill("#reset-user", "nobody");
  await win.click("#reset-go");
  await win.waitForFunction(() => /no user/.test(document.getElementById("status").textContent), null, { timeout: 30000 });
  check("a user name that doesn't exist is said, with the admins' names", /admins are: admin/.test(await win.textContent("#status")));
  await win.fill("#reset-user", "admin");
  await win.click("#reset-go");
  await win.waitForSelector("#view-password:not([hidden])", { timeout: 30000 });
  const second = await win.inputValue("#pw-value");
  check("a new password is made and shown", second.length >= 20 && second !== first);
  next = app.waitForEvent("window");
  await win.click("#pw-go");
  dash = await next;
  await signIn(dash, second);
  await dash.waitForSelector(".password-screen", { timeout: 20000 });
  check("it signs in, and asks for one of your own", true);

  console.log("\n== the menus ==");
  const file = (label) => app.evaluate(({ Menu }, l) => {
    const item = Menu.getApplicationMenu().items.find((i) => i.label === "File").submenu.items.find((i) => i.label.startsWith(l));
    if (item) item.click();
    return Boolean(item);
  }, label);
  check("Start with Windows is in the File menu, off until chosen", (await app.evaluate(() => global.__sfxTest.atLogin)) === null
    && (await file("Start with Windows")) && (await app.evaluate(() => global.__sfxTest.atLogin)) !== null);
  next = app.waitForEvent("window");
  await file("Switch server");
  win = await next;
  await win.waitForSelector("#own:not([hidden])");
  check("Switch server offers this computer first, and holds no password", (await win.inputValue("#pw-value")) === "");
  await shot(win, "switch");
  next = app.waitForEvent("window");
  await win.click("#own-start");
  await (await next).waitForSelector("#root");
  check("and Open Shadowfax goes back to it", true);

  console.log("\n== settings ==");
  await app.close();
  await until(false);
  tray = "1";
  app = await launch();
  await until(true);
  for (let i = 0; i < 50 && !(dash = app.windows().find((w) => w.url().startsWith(AT))); i += 1) await sleep(200);
  await dash.waitForSelector("#root");
  const opts = await dash.evaluate(() => window.shadowfaxDesktop.options());
  check("the dashboard is told the app's own two options", opts.atLogin === false && opts.closeToTray === true);
  const after = await dash.evaluate(async () => {
    await window.shadowfaxDesktop.setOption("port", true);
    await window.shadowfaxDesktop.setOption("__proto__", true);
    await window.shadowfaxDesktop.setOption("atLogin", true);
    return window.shadowfaxDesktop.setOption("closeToTray", false);
  });
  const kept = JSON.parse(fs.readFileSync(settingsFile, "utf8"));
  check("it can change those two, which are kept, and nothing else", after.atLogin === true && after.closeToTray === false
    && Object.keys(after).length === 2 && kept.closeToTray === false && kept.port === PORT
    && (await app.evaluate(() => global.__sfxTest.atLogin)) === true);

  console.log("\n== the report as a file ==");
  const pdfTo = path.join(home, "report.pdf");
  // The reset password has to be replaced first: made here, never written down.
  const third = require("crypto").randomBytes(15).toString("hex");
  await dash.locator('input[type="password"]').first().waitFor();
  await dash.locator('input[type="password"]').nth(0).fill(second);
  await dash.locator('input[type="password"]').nth(1).fill(third);
  await dash.locator('input[type="password"]').nth(2).fill(third);
  await dash.locator('button[type="submit"]').click();
  // Behind another window nothing is painted, and Playwright waits for paint.
  const press = async (selector, text = "") => {
    for (let i = 0; i < 100; i += 1) {
      const done = await dash.evaluate(([q, t]) => {
        const el = [...document.querySelectorAll(q)].find((e) => e.textContent.includes(t) && !e.disabled);
        if (el) el.click();
        return Boolean(el);
      }, [selector, text]);
      if (done) return;
      await sleep(200);
    }
    throw new Error(`no ${selector} ${text}`);
  };
  check("with nowhere chosen, nothing is written", (await dash.evaluate(() => window.shadowfaxDesktop.savePdf("x"))) === "cancelled");
  await app.evaluate((_e, to) => { global.__sfxTest.pdfTo = to; }, pdfTo);
  check("the app writes the page as a PDF where the person said", (await dash.evaluate(() => window.shadowfaxDesktop.savePdf("../../x"))) === "saved"
    && fs.readFileSync(pdfTo).subarray(0, 5).toString() === "%PDF-");
  if (await dash.evaluate(() => Boolean(document.querySelector(".password-screen")))) await press(".password-screen .btn", "Continue");
  await press(".nav-item", "Report");
  const blank = fs.statSync(pdfTo).size;
  await press(".rd-save", "Save as PDF");
  await press(".rd-said");
  if (process.env.SFX_KEEP_PDF) fs.copyFileSync(pdfTo, process.env.SFX_KEEP_PDF);
  check("Save as PDF in the Report panel writes the report", (await dash.textContent(".rd-said")) === "Saved." && fs.statSync(pdfTo).size > blank + 10000);
  check("and the window is black again after", (await app.evaluate(({ BrowserWindow }) =>
    BrowserWindow.getAllWindows().every((w) => /040606$/i.test(w.getBackgroundColor())))));
  await app.evaluate((_e, to) => { global.__sfxTest.pdfTo = to; }, path.join(home, "no", "such", "folder.pdf"));
  check("and says so when it can't", (await dash.evaluate(() => window.shadowfaxDesktop.savePdf("x"))) === "failed");

  console.log("\n== leaving ==");
  await app.close();
  check("closing the app stops its server", await until(false));
  app = await launch();
  dash = await app.firstWindow();
  check("the next start starts it again", await until(true));
  await sleep(1500);
  const urls = await app.evaluate(({ BrowserWindow }) => BrowserWindow.getAllWindows().map((w) => w.webContents.getURL()));
  check("and goes straight to the dashboard", urls.length === 1 && urls[0].startsWith(AT));
  app.process().kill("SIGKILL");
  check("if the app is killed, its server still stops", await until(false));
  const written = [settingsFile, path.join(userData, "server.log")].map((f) => fs.readFileSync(f, "utf8")).join();
  check("neither password is in the settings or the log", !written.includes(first) && !written.includes(second) && !written.includes(third));
  console.log(`\nAll ${passed} checks on the app with its own server passed.`);
}

main().then(() => process.exit(0), (err) => { console.error(err); process.exit(1); });
