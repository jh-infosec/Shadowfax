// Put a whole Shadowfax server inside the desktop app (v1.58).
//
//     node make-server.js win      (or linux; the default is this computer)
//
// Writes desktop/server/, which electron-builder copies into the installer:
//
//   python/   a Python of its own, so nothing has to be installed first
//   lib/      the server's packages, exactly the ones in requirements.lock
//   app/      the server's code and the dashboard, built from this checkout
//   serve.py  what the app starts (see local-server.js)
//
// Nothing is taken on trust. The Python is one named file with its SHA-256
// written here, and every package has to match its hash in requirements.lock.
// The Python comes from python-build-standalone, the builds the uv tool
// installs. To move to a newer one, change the four lines below; the hashes
// are in the release's SHA256SUMS.

"use strict";

const { spawnSync } = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const PYTHON = "3.13.18";
const BUILD = "20261215";
const TARGETS = {
  win: { file: "x86_64-pc-windows-msvc", exe: "python.exe", platforms: ["win_amd64"],
         sha256: "8eeb270d51cc9cd544cb6c314719f170b251859b61016ec7915494d016ef5932" },
  linux: { file: "x86_64-unknown-linux-gnu", exe: "bin/python3", platforms: ["manylinux_2_28_x86_64", "manylinux_2_17_x86_64", "manylinux2014_x86_64"],
           sha256: "ff74eb4cbfedf13968cb04545b4626bbcd1c05bf976f7dbaa625cb5143ef44b7" },
};
// Parts of Python the server never uses: its tests, its editor, and the
// tools for installing more packages.
const UNUSED = ["test", "idlelib", "tkinter", "turtledemo", "ensurepip", "lib2to3", "site-packages"];

const HERE = __dirname;
const ROOT = path.join(HERE, "..");
const OUT = path.join(HERE, "server");
const CACHE = path.join(HERE, "node_modules", ".cache", "shadowfax");

function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { stdio: "inherit", ...opts });
  if (r.error) throw r.error;
  if (r.status !== 0) throw new Error(`${path.basename(cmd)} failed (exit ${r.status})`);
}

async function python(target) {
  const name = `cpython-${PYTHON}+${BUILD}-${target.file}-install_only_stripped.tar.gz`;
  const file = path.join(CACHE, name);
  const matches = (bytes) => crypto.createHash("sha256").update(bytes).digest("hex") === target.sha256;
  if (!fs.existsSync(file) || !matches(fs.readFileSync(file))) {
    console.log(`downloading ${name}`);
    const res = await fetch("https://github.com/astral-sh/python-build-standalone/releases/download/"
      + `${BUILD}/${encodeURIComponent(name)}`);
    if (!res.ok) throw new Error(`the Python download answered ${res.status}`);
    const bytes = Buffer.from(await res.arrayBuffer());
    if (!matches(bytes)) throw new Error("the Python download doesn't match its SHA-256, so it wasn't kept");
    fs.mkdirSync(CACHE, { recursive: true });
    fs.writeFileSync(file, bytes);
  }
  // Windows has had tar since Windows 10. A bare file name, because GNU tar
  // reads "C:" as the name of another computer.
  run("tar", ["-xzf", name, "-C", path.relative(CACHE, OUT)], { cwd: CACHE });
}

// The Python that installs the packages: the one just unpacked when it runs
// on this computer, otherwise (a Windows build made on Linux) this computer's.
function pip(target, exe) {
  const own = (process.platform === "win32") === (target === TARGETS.win);
  const platforms = target.platforms.flatMap((p) => ["--platform", p]);
  run(own ? exe : "python3", ["-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--no-compile",
    "--no-deps", "--require-hashes", "--only-binary=:all:", ...platforms, "--python-version", PYTHON,
    "--implementation", "cp", "--target", path.join(OUT, "lib"), "-r", path.join(ROOT, "requirements.lock")]);
}

function strip(target) {
  const lib = path.join(OUT, "python", target === TARGETS.win ? "Lib" : `lib/python${PYTHON.replace(/\.\d+$/, "")}`);
  for (const name of UNUSED) fs.rmSync(path.join(lib, name), { recursive: true, force: true });
  for (const name of ["tcl", "include", "libs", "Scripts", "share"]) {
    fs.rmSync(path.join(OUT, "python", name), { recursive: true, force: true });
  }
  fs.rmSync(path.join(OUT, "lib", "bin"), { recursive: true, force: true });
}

function dashboard() {
  const front = path.join(ROOT, "frontend");
  const npm = (args) => run(process.platform === "win32" ? "npm.cmd" : "npm", args,
    { cwd: front, shell: process.platform === "win32", env: { ...process.env, VITE_API_BASE: "" } });
  if (!process.argv.includes("--dashboard-is-built")) {
    npm(["ci", "--no-audit", "--no-fund"]);
    npm(["run", "build"]);
  }
  fs.cpSync(path.join(front, "dist"), path.join(OUT, "app", "frontend", "dist"), { recursive: true });
}

function code() {
  // The same rule as the Docker image: the modules, minus what only
  // developers run.
  const skip = /^(test_|demo_gif|screenshots|make_|bench|noise|release|bundle_server|smoke_local|supply_chain)/;
  fs.mkdirSync(path.join(OUT, "app"), { recursive: true });
  for (const f of fs.readdirSync(ROOT)) {
    if ((f.endsWith(".py") && !skip.test(f)) || f === "attack_registry.json" || f === "LICENSE") {
      fs.copyFileSync(path.join(ROOT, f), path.join(OUT, "app", f));
    }
  }
  fs.copyFileSync(path.join(HERE, "serve.py"), path.join(OUT, "serve.py"));
}

async function main() {
  const name = process.argv.slice(2).find((a) => !a.startsWith("--")) || (process.platform === "win32" ? "win" : "linux");
  const target = TARGETS[name];
  if (!target) throw new Error(`make-server.js knows ${Object.keys(TARGETS).join(" and ")}, not ${name}`);
  fs.rmSync(OUT, { recursive: true, force: true });
  fs.mkdirSync(OUT, { recursive: true });
  await python(target);
  pip(target, path.join(OUT, "python", target.exe));
  strip(target);
  code();
  dashboard();
  console.log(`desktop/server is ready (${name}, Python ${PYTHON})`);
}

main().catch((err) => {
  console.error(`make-server: ${err.message}`);
  process.exit(1);
});
