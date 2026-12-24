// The server that comes inside the app (v1.58), started the way the app does
// it but without the app, so it can be checked on the installed files:
//
//     node test/own-server.js server
//     node test/own-server.js "C:/.../resources/server"

"use strict";

const fs = require("fs");
const net = require("net");
const os = require("os");
const path = require("path");
const { LocalServer } = require("../local-server");
const { checkServer } = require("../server-check");

const PORT = 8156;
// As on a computer with nothing set up: CI gives its own servers a password
// this way, and then there is none for the app to make.
for (const name of Object.keys(process.env)) if (name.startsWith("SHADOWFAX_")) delete process.env[name];
let passed = 0;
function check(label, ok) {
  console.log(`[${ok ? "PASS" : "FAIL"}] ${label}`);
  if (!ok) throw new Error(`failed: ${label}`);
  passed += 1;
}

async function main() {
  const dir = path.resolve(process.argv[2] || "server");
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sfx-own-"));
  const database = path.join(tmp, "data folder", "shadowfax.db");
  const logFile = path.join(tmp, "server.log");
  const at = `http://127.0.0.1:${PORT}`;
  let died = null;
  const server = new LocalServer({ dir, logFile, onStopped: (why) => { died = why; } });
  check("the server and its Python are there", server.available);
  const first = await server.start({ port: PORT, database });
  if (!first.ok) console.log(first.error, fs.existsSync(logFile) ? fs.readFileSync(logFile, "utf8") : "");
  check("it starts on a new database and says so", first.ok && /^\d+\.\d+\.\d+$/.test(first.version));
  check("with a password of its own, never admin", first.first.username === "admin" && first.first.password.length >= 20);
  const seen = await checkServer(at);
  check("it serves the dashboard", seen.ok && seen.version === first.version);
  const login = (password) => fetch(`${at}/auth/login`, { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: "admin", password }) });
  check("admin/admin doesn't work", (await login("admin")).status === 401);
  const signedIn = await login(first.first.password);
  check("the password it gave does", signedIn.status === 200);

  // An open dashboard holds a stream open; stopping mustn't wait for it.
  const { token } = await signedIn.json();
  const ticket = await (await fetch(`${at}/stream/ticket`, { method: "POST", headers: { Authorization: `Bearer ${token}` } })).json();
  const stream = await fetch(`${at}/stream?ticket=${encodeURIComponent(ticket.ticket)}`);
  check("a dashboard is connected", stream.status === 200);

  const odd = await server.recover({ database, username: "--remove-2fa" });
  check("a user name that looks like an option is only a user name", !odd.ok && /no user/.test(odd.error));
  const reset = await server.recover({ database, username: "admin" });
  check("a forgotten password is replaced", reset.ok && reset.password !== first.first.password);
  check("the old one stops working and the new one works",
    (await login(first.first.password)).status === 401 && (await login(reset.password)).status === 200);

  const t = Date.now();
  await server.stop();
  check("it stops when asked, in seconds, with a dashboard open", Date.now() - t < 5500 && !(await checkServer(at)).ok && died === null);
  const log = fs.readFileSync(logFile, "utf8");
  check("no password is in its log", !log.includes(first.first.password) && !log.includes(reset.password));

  const again = await server.start({ port: PORT, database });
  check("started again, it keeps its data and shows no password", again.ok && again.first === null
    && (await login(reset.password)).status === 200);
  server.child.kill();
  for (let i = 0; i < 50 && died === null; i += 1) await new Promise((r) => setTimeout(r, 100));
  check("if it dies, the app is told", /stopped by itself/.test(died || ""));

  const other = net.createServer().listen(PORT, "127.0.0.1");
  await new Promise((r) => other.once("listening", r));
  const busy = await server.start({ port: PORT, database });
  other.close();
  check("another program on its port gets a plain explanation", !busy.ok && /Another program/.test(busy.error));
  console.log(`\nAll ${passed} checks on the app's own server passed.`);
}

main().then(() => process.exit(0), (err) => { console.error(err); process.exit(1); });
