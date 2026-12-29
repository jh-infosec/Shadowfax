// The connect page (v0.38). Plain script, no framework: it asks main.js to
// check an address and open it. Everything shown is set with textContent, so
// nothing a server or a settings file says can become markup.

"use strict";

// v1.42: the frequency core behind the form (core.js, the dashboard's own),
// started first so nothing below can keep it from moving. It sits behind the
// form, so it isn't one to touch.
const coreCanvas = document.getElementById("core");
if (coreCanvas && window.ShadowfaxCore) {
  window.ShadowfaxCore.start(coreCanvas, { speed: 0.8, stars: 0, fps: 24, calm: true, world: true,
                                          art: { inside: "scene/inside-side.webp", see: [-2.7, -2.7, 5.4] },
                                          anchor: document.getElementById("core-spot"),
                                          under: document.getElementById("core-still") });
}

const api = window.shadowfaxConnect;
const $ = (id) => document.getElementById(id);
const form = $("form");
const input = $("address");
const button = $("connect");
const statusBox = $("status");
const warning = $("warning");
let pending = null;   // an address waiting for "Connect anyway"

function say(text, kind) {
  statusBox.hidden = !text;
  statusBox.textContent = text || "";
  statusBox.className = `status ${kind || ""}`;
}

function busy(on) {
  button.disabled = on;
  input.disabled = on;
  button.textContent = on ? "Checking…" : "Connect";
}

async function connect(address, confirmed) {
  warning.hidden = true;
  busy(true);
  say("Checking…", "");
  let result;
  try {
    result = await api.check(address);
  } catch {
    result = { ok: false, error: "Something went wrong checking that address." };
  }
  busy(false);
  if (!result.ok) {
    say(result.error, "error");
    input.focus();
    return;
  }
  if (result.plainRemote && !confirmed) {
    say("", "");
    pending = result.origin;
    warning.hidden = false;
    $("anyway").focus();
    return;
  }
  say(`Shadowfax ${result.version} found. Opening…`, "ok");
  const opened = await api.open(result.origin);
  if (!opened) say("Couldn't open it. Try again.", "error");
}

function renderRecent(servers) {
  const list = $("recent");
  list.replaceChildren();
  $("recent-box").hidden = servers.length === 0;
  for (const origin of servers) {
    const li = document.createElement("li");
    const go = document.createElement("button");
    go.type = "button";
    go.className = "server";
    go.textContent = origin;
    go.addEventListener("click", () => {
      input.value = origin;
      connect(origin, false);
    });
    const forget = document.createElement("button");
    forget.type = "button";
    forget.className = "forget";
    forget.title = `Forget ${origin}`;
    forget.setAttribute("aria-label", `Forget ${origin}`);
    forget.textContent = "×";
    forget.addEventListener("click", async () => renderRecent(await api.forget(origin)));
    li.append(go, forget);
    list.append(li);
  }
}

form.addEventListener("submit", (e) => {
  e.preventDefault();
  connect(input.value, false);
});
$("anyway").addEventListener("click", () => {
  if (pending) connect(pending, true);
});
api.onMessage((text) => say(text, "error"));

// v1.58: the server inside the app. main.js says which view to show; a
// password is on the page only while its view is, and is cleared after.
const VIEWS = ["form", "starting", "password", "reset"];
function show(view) {
  const name = VIEWS.includes(view.name) ? view.name : "form";
  for (const v of VIEWS) $(`view-${v}`).hidden = v !== name;
  $("own").hidden = !view.local;
  $("docker-hint").hidden = Boolean(view.local);
  $("form-title").textContent = view.local ? "Or another server" : "Connect to your Shadowfax";
  $("form-title").classList.toggle("second", Boolean(view.local));
  document.querySelector(".tagline").hidden = name !== "form";
  if (name !== "form") say("", "");
  $("pw-user").value = name === "password" ? view.username : "";
  $("pw-value").value = name === "password" ? view.password : "";
  $("pw-copy").textContent = "Copy";
  if (name === "password") {
    const first = view.why === "first";
    $("pw-title").textContent = first ? "Welcome to Shadowfax" : "Your new password";
    $("pw-why").textContent = first ? "Shadowfax is running. This is your account, with a password made just for you."
      : `You'll choose your own after signing in.${view.twoFactor ? " You still need your two-factor code." : ""}`;
    $("pw-data").hidden = !first;
  }
  if (name === "reset") $("reset-user").focus();
}
api.onView(show);

$("own-start").addEventListener("click", () => { say("", ""); api.startLocal(); });
$("pw-copy").addEventListener("click", async () => {
  if (await api.copy()) $("pw-copy").textContent = "Copied";
});
$("pw-go").addEventListener("click", () => api.proceed());
$("pw-choose").addEventListener("click", () => api.chooseData());
$("reset-back").addEventListener("click", () => api.proceed());
$("reset-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("reset-go").disabled = true;
  say("Making a new password…", "");
  const r = await api.reset($("reset-user").value, $("reset-2fa").checked);
  $("reset-go").disabled = false;
  if (!r.ok) say(r.error, "error");
});

(async () => {
  show(await api.view());
  const params = new URLSearchParams(window.location.search);
  const message = params.get("message");
  if (message) say(message, "error");
  const servers = await api.recent();
  renderRecent(servers);
  // v1.18: started with a plain-http address for another computer: nothing is
  // opened until "Connect anyway", which checks it like any other address.
  const warnFor = params.get("warn");
  if (warnFor) {
    input.value = warnFor;
    pending = warnFor;
    warning.hidden = false;
    $("anyway").focus();
    return;
  }
  if (servers.length) input.value = servers[0];
  input.focus();
  input.select();
})();
