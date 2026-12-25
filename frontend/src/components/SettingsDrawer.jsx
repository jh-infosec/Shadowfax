import React, { useEffect, useState } from "react";
import Icon from "./icons.jsx";
import Toggle from "./Toggle.jsx";
import { playCue } from "./ThreatMeter.jsx";
import { usePref } from "../prefs.js";
import { desktopBridge } from "../desktop.js";

// Settings (v1.62): what you can choose for yourself, in one place. It was a
// speaker in the top bar, a switch on the sign-in, a box beside the filters
// and a line in the desktop app's menu. What the detectors do isn't here:
// that's policy, the same for everyone, and kept in the ledger.

function Row({ title, note, children }) {
  return (
    <div className="set-row">
      <div className="set-what">
        <div className="set-title">{title}</div>
        <div className="set-note">{note}</div>
      </div>
      <div className="set-control">{children}</div>
    </div>
  );
}

// Keys side by side; the one that's chosen stays in.
function Choice({ label, value, options, onChange }) {
  const move = (e) => {
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
    if (!step) return;
    e.preventDefault();
    const at = options.findIndex(([v]) => v === value);
    const next = (at + step + options.length) % options.length;
    onChange(options[next][0]);
    e.currentTarget.children[next].focus();
  };
  return (
    <div className="set-choice" role="radiogroup" aria-label={label} onKeyDown={move}>
      {options.map(([v, text]) => (
        <button key={v} type="button" className="btn" role="radio" aria-checked={v === value}
                tabIndex={v === value ? 0 : -1} onClick={() => onChange(v)}>{text}</button>
      ))}
    </div>
  );
}

export default function SettingsDrawer({ user, version, onClose, onChangePassword, onTwoFactor }) {
  const [sound, setSound] = usePref("sound");
  const [soundFrom, setSoundFrom] = usePref("soundFrom");
  const [notify, setNotify] = usePref("notify");
  const [motion, setMotion] = usePref("motion");
  const [blocks, setBlocks] = usePref("blocks");
  const flip = (set) => (on) => set(on ? "on" : "off");

  // The desktop app's own two, which it only offers for the server inside it.
  const bridge = desktopBridge();
  const [app, setApp] = useState(null);
  useEffect(() => {
    if (bridge && bridge.options) bridge.options().then(setApp).catch(() => {});
  }, [bridge]);
  const setOption = (name) => (on) => bridge.setOption(name, on).then(setApp).catch(() => {});
  const visitor = user.username === "visitor";

  return (
    <>
      <div className="drawer-overlay" onClick={onClose} />
      <div className="drawer settings-drawer" role="dialog" aria-label="Settings">
        <div className="drawer-head">
          <div className="drawer-actor">Settings</div>
          <button className="drawer-close" onClick={onClose} aria-label="Close"><Icon name="close" size={14} /></button>
        </div>
        <p className="set-intro">Yours, and nobody else's. Each one takes effect as you change it.</p>

        <section className="set-group">
          <h2 className="risk-label">New alerts</h2>
          <Row title="Sound" note="A short tone when something new is detected.">
            <Toggle label="Sound" word={false} on={sound === "on"} onChange={flip(setSound)} />
          </Row>
          {sound === "on" && (
            <Row title="Play it for" note="Choose one and you hear it.">
              <Choice label="Play a sound for" value={soundFrom} onChange={(v) => { setSoundFrom(v); playCue(v); }}
                      options={[["critical", "Critical"], ["high", "High and up"], ["medium", "Medium and up"]]} />
            </Row>
          )}
          {bridge && (
            <Row title="Notifications" note="Pop-ups, even with this window closed to the tray.">
              <Choice label="Notifications" value={notify} onChange={setNotify}
                      options={[["off", "Off"], ["critical", "Critical"], ["high", "High and up"]]} />
            </Row>
          )}
          <Row title="Building blocks" note="Show small background alerts, such as an agent seen for the first time, in the table.">
            <Toggle label="Building blocks" word={false} on={blocks === "on"} onChange={flip(setBlocks)} />
          </Row>
        </section>

        <section className="set-group">
          <h2 className="risk-label">Look</h2>
          <Row title="Motion" note="The orb, the light in the logo and the room behind. Off uses less of your computer.">
            <Toggle label="Motion" word={false} on={motion === "on"} onChange={flip(setMotion)} />
          </Row>
        </section>

        {app && Object.keys(app).length > 0 && (
          <section className="set-group">
            <h2 className="risk-label">Desktop app</h2>
            {"atLogin" in app && (
              <Row title="Start with Windows" note="Shadowfax starts quietly in the tray when you sign in to this computer.">
                <Toggle label="Start with Windows" word={false} on={app.atLogin} onChange={setOption("atLogin")} />
              </Row>
            )}
            {"closeToTray" in app && (
              <Row title="Keep watching when closed" note="Closing the window leaves Shadowfax in the tray. Off, closing it stops Shadowfax.">
                <Toggle label="Keep watching when closed" word={false} on={app.closeToTray} onChange={setOption("closeToTray")} />
              </Row>
            )}
          </section>
        )}

        <section className="set-group">
          <h2 className="risk-label">Your account</h2>
          {visitor ? <Row title="Visitor" note="Everyone looking at this demo shares this account, so it can't be changed." /> : (
            <>
              <Row title="Password" note={`For ${user.username}. Changing it signs out your other sessions.`}>
                <button type="button" className="btn" onClick={onChangePassword}>Change</button>
              </Row>
              <Row title="Two-factor" note={user.totp_enabled ? "On. Signing in needs a code from your phone."
                : "Off. A code from your phone as well as the password keeps out someone who has the password."}>
                <button type="button" className="btn" onClick={onTwoFactor}>{user.totp_enabled ? "Manage" : "Turn on"}</button>
              </Row>
            </>
          )}
        </section>
        {version && <div className="set-foot">Shadowfax v{version}</div>}
      </div>
    </>
  );
}
