import React, { useCallback, useEffect, useRef, useState } from "react";
import * as api from "../api.js";
import Core from "./Core.jsx";
// v1.56: the machine and its room, rendered in 3D (scene/render.py makes
// them), in layers so the near ones move more than the far ones.
import wall from "../scene/wall.webp";
import cables from "../scene/cables.webp";
import ring from "../scene/ring.webp";
import dome from "../scene/dome.webp";
import terminalArt from "../scene/terminal.webp";
import panelArt from "../scene/panel.webp";
import plateArt from "../scene/plate.webp";
import nameArt from "../scene/name.webp";
import inside from "../scene/inside.webp";
import switchOn from "../scene/switch-on.webp";
import switchOff from "../scene/switch-off.webp";

// Set round the core's rim, and the lines in the panel beside it: what it
// does, never anything from this server (nobody has signed in yet).
const LABELS = ["AGENTS WATCHED", "LEDGER VERIFIED"];
const LIT = { inside };
const TERMINAL = [
  ["dim", "$ shadowfax watch --all"],
  ["", "policy   deterministic, 60+ detectors"],
  ["", "ledger   hash-chained, tamper-evident"],
  ["ok", "explain  every alert, in plain words"],
  ["warn", "alert    raised and routed to you"],
];

// v1.55: the panel's two switches. They work: MOTION holds the core still
// (remembered in this browser), SHOW shows the password while it's up.
function Toggle({ label, on, onChange }) {
  return (
    <button type="button" className={`toggle ${on ? "on" : ""}`} role="switch" aria-checked={on} aria-label={label}
            onClick={() => onChange(!on)}>
      <span className="toggle-word">{label}</span>
      <span className="toggle-seat" aria-hidden="true">
        <img src={switchOff} alt="" style={{ opacity: on ? 0 : 1 }} /><img src={switchOn} alt="" style={{ opacity: on ? 1 : 0 }} />
      </span>
      <span className="toggle-word">{on ? "ON" : "OFF"}</span>
    </button>
  );
}

const MOTION = "shadowfax.motion";
function savedMotion() {
  try { return localStorage.getItem(MOTION) !== "off"; } catch { return true; }
}

export default function Login({ onAuthenticated }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  // v0.25: the second step, for accounts with two-factor on. The password stays
  // in memory for the second request and is dropped with the component.
  const [needsCode, setNeedsCode] = useState(false);
  const [code, setCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  // v0.44: on a public demo, anyone can look around read-only.
  const [demo, setDemo] = useState(null);
  // v1.58: in the desktop app, with its own server, the app makes a new
  // password. Anywhere else this says what to run, and where.
  const [forgot, setForgot] = useState(false);
  const askForgot = () => {
    const app = window.shadowfaxDesktop;
    if (app && app.forgotPassword) app.forgotPassword();
    else setForgot(!forgot);
  };
  const spot = useRef(null);
  const screen = useRef(null);
  // Where the core sits, handed to the styles that lay the pictures round it.
  const place = useCallback((x, y, r) => {
    const el = screen.current;
    if (!el) return;
    el.style.setProperty("--cx", `${x}px`);
    el.style.setProperty("--cy", `${y}px`);
    el.style.setProperty("--r", `${r}px`);
  }, []);
  // You're looking into a room: it shifts as the pointer moves. The core
  // calls this for each frame it draws; once the view has settled nothing
  // more is touched, so a still room costs only the orb.
  const look = useRef({ x: 0, y: 0, tx: 0, ty: 0 });
  const calm = useRef(typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches);
  const sway = useCallback(() => {
    const el = screen.current;
    const l = look.current;
    if (!el || calm.current || Math.abs(l.tx - l.x) + Math.abs(l.ty - l.y) < 0.004) return;
    l.x += (l.tx - l.x) * 0.11;
    l.y += (l.ty - l.y) * 0.11;
    el.style.setProperty("--mx", l.x.toFixed(4));
    el.style.setProperty("--my", l.y.toFixed(4));
  }, []);
  const turn = (e) => {
    look.current.tx = (e.clientX / window.innerWidth) * 2 - 1;
    look.current.ty = (e.clientY / window.innerHeight) * 2 - 1;
  };
  const [motion, setMotion] = useState(savedMotion);
  const [show, setShow] = useState(false);
  const switchMotion = (on) => {
    setMotion(on);
    try { localStorage.setItem(MOTION, on ? "on" : "off"); } catch { /* private window: this visit only */ }
  };
  useEffect(() => {
    api.getDemo().then((d) => d && d.enabled && setDemo(d)).catch(() => {});
  }, []);

  const lookAround = async () => {
    setBusy(true);
    setError(null);
    try {
      onAuthenticated(await api.visitor());
    } catch (err) {
      setError(typeof err.detail === "string" ? err.detail : err.message);
      setBusy(false);
    }
  };

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setShow(false);
    setError(null);
    const second = !needsCode ? {}
      : useRecovery ? { recovery_code: code.trim() } : { totp_code: code.trim() };
    try {
      const user = await api.login(username.trim(), password, second);
      onAuthenticated(user);
    } catch (err) {
      if (err.status === 401 && err.detail?.mfa_required) {
        setNeedsCode(true);
      } else if (err.status === 429) {
        setError(typeof err.detail === "string" ? err.detail : "Too many attempts; wait and try again.");
      } else if (err.status === 401) {
        setError(needsCode ? (useRecovery ? "That recovery code did not work." : "That code did not work.")
          : "Invalid username or password.");
      } else if (err.status === 403 && typeof err.detail === "string") {
        setError(err.detail);
      } else {
        setError(err.message);
      }
      setCode("");
      setBusy(false);
    }
  };

  const startOver = () => {
    setNeedsCode(false);
    setPassword("");
    setCode("");
    setError(null);
  };

  return (
    <div className="login-screen" data-room ref={screen} onPointerMove={turn}>
      {/* The far things first. The live core draws between the ring and its
          glass; its canvas covers the screen, so signals run in from the edges. */}
      <div className="login-scene">
        <img className="sc-wall" src={wall} alt="" />
        <img className="sc-cables" src={cables} alt="" />
        <img className="sc-ring" src={ring} alt="" />
        <Core className="login-core" anchor={spot} interactive labels={LABELS} world art={LIT} hold={!motion} onPlace={place} onFrame={sway} />
        <img className="sc-dome" src={dome} alt="" />
        <img className="sc-terminal" src={terminalArt} alt="" />
        <div className="login-terminal" aria-hidden="true">
          <div className="lt-bar"><span>shadowfax &bull; watch</span><span className="lt-live">live</span></div>
          {TERMINAL.map(([k, line]) => (
            <div key={line} className={`lt-line ${k}`}>{line}</div>
          ))}
          <div className="lt-line"><span className="lt-cursor">_</span></div>
        </div>
      </div>
      <div className="login-frame" aria-hidden="true" />
      <div className="login-world"><div className="login-core-spot" ref={spot} /></div>
      <div className="login-side">
        <div className="login-hero" style={{ "--name": `url(${nameArt})` }}>
          <div className="eyebrow">AI agent security operations</div>
          <h1 className="login-title"><span>Shadow</span><span className="hl">fax</span></h1>
          <p className="login-lede">
            Watches what your AI agents actually do, raises what goes wrong, and explains every alert.
            Detection stays deterministic; the language models only explain.
          </p>
        </div>
      <form className="login-card" onSubmit={submit} style={{ "--panel": `url(${panelArt})`, "--plate": `url(${plateArt})` }}>
        <div className="login-brand">
          <div className="radar">
            <div className="radar-ring" />
            <div className="radar-sweep" />
            <div className="radar-dot" />
          </div>
          <div>
            <div className="brand-name">SIGN IN</div>
            <div className="brand-sub">to the Shadowfax console</div>
          </div>
          <div className="login-switches">
            <Toggle label="MOTION" on={motion} onChange={switchMotion} />
            {!needsCode && <Toggle label="SHOW" on={show} onChange={setShow} />}
          </div>
        </div>

        {needsCode ? (
          <>
            <div className="login-step">
              Two-factor is on for <b>{username.trim()}</b>.{" "}
              {useRecovery ? "Enter one of your recovery codes." : "Enter the 6-digit code from your authenticator app."}
            </div>
            <label className="login-label">
              {useRecovery ? "Recovery code" : "Code"}
              <input
                className="login-input login-code"
                type="text"
                autoFocus
                inputMode={useRecovery ? "text" : "numeric"}
                autoComplete="one-time-code"
                value={code}
                onChange={(e) => setCode(e.target.value)}
              />
            </label>
            <div className="login-links">
              <button type="button" className="link-btn"
                      onClick={() => { setUseRecovery(!useRecovery); setCode(""); setError(null); }}>
                {useRecovery ? "Use the authenticator app" : "Use a recovery code"}
              </button>
              <button type="button" className="link-btn" onClick={startOver}>Start over</button>
            </div>
          </>
        ) : (
        <>
        <label className="login-label">
          Username
          <input
            className="login-input"
            type="text"
            autoFocus
            autoComplete="username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
          />
        </label>

        <div className="login-word">
        {!demo && (
          <button type="button" className="link-btn login-forgot" onClick={askForgot} aria-expanded={forgot}>Forgot your password?</button>
        )}
        <label className="login-label">
          Password
          <input
            className="login-input"
            type={show ? "text" : "password"}
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </label>
        </div>
        {forgot && (
          <p className="login-way-back">On the computer Shadowfax runs on, in its folder, run <code>python recover.py admin</code> with
            your own user name. It shows a new password once.</p>
        )}
        </>
        )}

        {error && <div className="login-error">{error}</div>}

        <button className="btn primary login-submit" type="submit" disabled={busy}>
          <span>{busy ? "Signing in…" : needsCode ? "Verify" : "Sign in"}</span>
        </button>

        {demo && !needsCode && (
          <div className="login-demo">
            <div className="login-demo-note">
              This is a public demo. Look around without an account: you can see everything and
              change nothing, and the data resets every {demo.reset_minutes} minutes with a fresh
              run of the scripted attack.
            </div>
            <button type="button" className="btn login-visitor" onClick={lookAround} disabled={busy}>
              Look around as a visitor
            </button>
          </div>
        )}
      </form>
      </div>
    </div>
  );
}
