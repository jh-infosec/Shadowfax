// The Shadowfax server that comes inside the app (v1.58): start it, know when
// it's ready, reset a password, stop it.
//
// make-server.js puts it in the installer and serve.py is what runs. It only
// listens on this computer. The two talk over the program's own pipes: a line
// starting with SFX is for the app, everything else goes to server.log.
// Closing its input is how it's told to stop, so it can't outlive the app.

"use strict";

const { spawn } = require("child_process");
const fs = require("fs");
const net = require("net");
const path = require("path");

const START_MS = 90000;    // a first start on a slow disk, with a virus scanner reading every file
const STOP_MS = 6000;
const MAX_LOG = 2 * 1024 * 1024;

// Where the start script and the app both keep things.
function dataFolder(env = process.env, platform = process.platform, home = require("os").homedir()) {
  if (platform === "win32") return path.join(env.LOCALAPPDATA || path.join(home, "AppData", "Local"), "Shadowfax");
  return path.join(home, ".local", "share", "Shadowfax");
}

const isFile = (p) => {
  try {
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
};

function isDatabase(file) {
  try {
    const fd = fs.openSync(file, "r");
    const head = Buffer.alloc(16);
    fs.readSync(fd, head, 0, 16, 0);
    fs.closeSync(fd);
    return head.toString("latin1") === "SQLite format 3\u0000";
  } catch {
    return false;
  }
}

// Which data file to use: the one chosen in the app, else the one the start
// script last used (it leaves its name in database.txt), else the usual place.
// Someone who ran Shadowfax from a folder finds everything still there.
function findDatabase({ chosen, env = process.env, folder = dataFolder(env) } = {}) {
  if (env.SHADOWFAX_DB) return env.SHADOWFAX_DB;
  if (chosen && isDatabase(chosen)) return chosen;
  try {
    const noted = fs.readFileSync(path.join(folder, "database.txt"), "utf8").replace(/^\ufeff/, "").trim();
    if (path.isAbsolute(noted) && isDatabase(noted)) return noted;
  } catch { /* the start script was never used here */ }
  return path.join(folder, "shadowfax.db");
}

function portBusy(port) {
  return new Promise((resolve) => {
    const s = net.connect({ port, host: "127.0.0.1" });
    const done = (busy) => { s.destroy(); resolve(busy); };
    s.setTimeout(1000, () => done(false));
    s.once("connect", () => done(true));
    s.once("error", () => done(false));
  });
}

class LocalServer {
  constructor({ dir, logFile, onStopped = () => {} }) {
    this.dir = dir;
    this.logFile = logFile;
    this.onStopped = onStopped;
    this.child = null;
    this.starting = null;
    this.stopping = false;
    this.lastLines = [];
  }

  get python() {
    return path.join(this.dir || "", "python", process.platform === "win32" ? "python.exe" : "bin/python3");
  }

  get available() {
    return Boolean(this.dir) && isFile(this.python) && isFile(path.join(this.dir, "serve.py"));
  }

  get running() {
    return Boolean(this.child);
  }

  spawn(args, database) {
    fs.mkdirSync(path.dirname(database), { recursive: true });
    // -I: nothing from this computer's own Python, its settings or the
    // current folder can change what runs.
    return spawn(this.python, ["-I", "-X", "utf8", path.join(this.dir, "serve.py"), ...args], {
      cwd: path.dirname(database), windowsHide: true, stdio: ["pipe", "pipe", "pipe"],
      env: { ...process.env, SHADOWFAX_DB: database },
    });
  }

  // Calls `said` with each message for the app; the rest goes to `log`.
  static listen(child, said, log) {
    for (const stream of [child.stdout, child.stderr]) {
      let rest = "";
      stream.setEncoding("utf8");
      stream.on("data", (chunk) => {
        const lines = (rest + chunk).split(/\r?\n/);
        rest = lines.pop().slice(-65536);
        for (const line of lines) {
          if (stream === child.stdout && line.startsWith("SFX ")) {
            try {
              said(JSON.parse(line.slice(4)));
            } catch { /* not ours after all, and it may hold a secret: dropped */ }
          } else log(line);
        }
      });
    }
  }

  // { ok: true, version, first } or { ok: false, error }. `first` is the new
  // account and its password, only on a database that had no accounts.
  start({ port, database }) {
    if (!this.starting) {
      this.starting = this.launch(port, database).finally(() => { this.starting = null; });
    }
    return this.starting;
  }

  async launch(port, database) {
    if (!this.available) return { ok: false, error: "This copy of the app doesn't have a server in it." };
    if (await portBusy(port)) {
      return { ok: false, error: `Another program on this computer is using port ${port}, which Shadowfax needs. Close it and try again.` };
    }
    let log = null;
    let written = 0;
    try {
      log = fs.createWriteStream(this.logFile);
      log.on("error", () => { log = null; });
    } catch { /* no log, then */ }
    this.lastLines = [];
    this.stopping = false;
    return new Promise((resolve) => {
      let child;
      try {
        child = this.spawn(["run", "--port", String(port)], database);
      } catch (err) {
        resolve({ ok: false, error: `Couldn't start Shadowfax (${err.code || err.message}).` });
        return;
      }
      this.child = child;
      let ready = false;
      let over = false;
      const timer = setTimeout(() => child.kill(), START_MS);
      LocalServer.listen(child, (msg) => {
        if (!msg.ready || ready) return;
        ready = true;
        clearTimeout(timer);
        resolve({ ok: true, version: String(msg.version || ""), first: msg.first || null });
      }, (line) => {
        if (line.trim()) this.lastLines = [...this.lastLines.slice(-19), line];
        written += line.length + 1;
        if (log && written < MAX_LOG) log.write(`${line}\n`);
      });
      const ended = (why) => {
        if (over) return;
        over = true;
        clearTimeout(timer);
        if (this.child === child) this.child = null;
        if (log) log.end();
        const asked = this.stopping;
        if (!ready) resolve({ ok: false, error: `Shadowfax didn't start${why}. ${this.reason()}` });
        else if (!asked) this.onStopped(`Shadowfax stopped by itself. ${this.reason()}`);
      };
      child.stdin.on("error", () => {});
      child.on("error", (err) => ended(` (${err.code || err.message})`));
      child.on("close", () => ended(""));
    });
  }

  reason() {
    const line = [...this.lastLines].reverse().find((l) => /error|exception|refused|denied/i.test(l));
    return `${line ? `It said: ${line.trim().slice(0, 200)}. ` : ""}The details are in ${this.logFile}`;
  }

  // A new password for an account, made and shown once: recover.py, the same
  // way back in as from a command window, with the same alert and record.
  recover({ database, username, removeTwoFactor }) {
    return new Promise((resolve) => {
      let answer = null;
      const problem = { ok: false, error: "Couldn't make a new password. Try again." };
      let child;
      try {
        // "--" so that no user name can be read as an option.
        child = this.spawn(["recover", ...(removeTwoFactor ? ["--remove-2fa"] : []), "--", username], database);
      } catch {
        resolve(problem);
        return;
      }
      const timer = setTimeout(() => child.kill(), 60000);
      LocalServer.listen(child, (msg) => { answer = msg; }, () => {});
      child.stdin.on("error", () => {});
      child.stdin.end();
      child.on("error", () => { clearTimeout(timer); resolve(problem); });
      child.on("close", () => { clearTimeout(timer); resolve(answer || problem); });
    });
  }

  stop() {
    const child = this.child;
    if (!child) return Promise.resolve();
    this.stopping = true;
    return new Promise((resolve) => {
      const timer = setTimeout(() => child.kill(), STOP_MS);
      child.once("close", () => { clearTimeout(timer); resolve(); });
      child.stdin.end();
    });
  }
}

module.exports = { LocalServer, findDatabase, isDatabase, dataFolder, portBusy };
