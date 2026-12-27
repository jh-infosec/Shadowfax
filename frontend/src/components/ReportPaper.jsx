import React from "react";

// The activity report on paper (v1.65). Drawn twice from the same data: in the
// panel, to read, and beside the page for the printer. Everything on it is
// worked out by report.py; this only lays it out.

const MARK = "M373.7 340.4L347.9 355.5L329.2 363.6L303.2 371.5L283.1 375.2L262.8 376.8L242.4 376.5L222.1 374.2L195.7 368.0L176.5 361.1L158.0 352.4L140.5 341.9L119.0 325.4L104.3 311.2L91.1 295.6L79.5 278.9L67.2 256.0L129.8 256.0L139.5 267.4L150.7 278.3L163.0 288.1L176.2 296.6L190.1 303.7L204.7 309.5L219.7 313.8L235.2 316.6L261.2 317.9L276.8 316.6L292.3 313.8L317.1 305.8L343.3 291.9ZM309.0 259.5L307.3 269.7L303.6 279.5L298.1 288.3L291.0 295.9L282.6 302.0L273.1 306.3L262.9 308.6L252.5 309.0L242.3 307.3L232.5 303.6L223.7 298.1L216.1 291.0L210.0 282.6L205.7 273.1L203.4 262.9L203.0 252.5L204.7 242.3L208.4 232.5L213.9 223.7L221.0 216.1L229.4 210.0L238.9 205.7L249.1 203.4L259.5 203.0L269.7 204.7L279.5 208.4L288.3 213.9L295.9 221.0L302.0 229.4L306.3 238.9L308.6 249.1ZM152.1 162.9L176.5 150.9L195.7 144.0L215.5 139.0L235.6 136.1L256.0 135.1L276.4 136.1L296.5 139.0L316.3 144.0L335.5 150.9L354.0 159.6L371.5 170.1L393.0 186.6L407.7 200.8L420.9 216.4L432.5 233.1L444.8 256.0L382.2 256.0L372.5 244.6L361.3 233.7L349.0 223.9L335.8 215.4L321.9 208.3L307.3 202.5L292.3 198.2L276.8 195.4L261.2 194.1L245.6 194.4L219.7 198.2L194.9 206.2L168.7 220.1L138.3 171.6Z";
const SEVERITY = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };

function day(iso) {
  const d = new Date(`${String(iso).slice(0, 10)}T00:00:00Z`);
  return d.toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
}
const stamp = (iso) => {
  const d = new Date(`${String(iso).slice(0, 19)}Z`);
  return `${d.toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" })}, ${String(iso).slice(11, 16)}`;
};
const n = (x) => Number(x || 0).toLocaleString("en-GB");
const some = (count, one, many) => `${n(count)} ${count === 1 ? one : many || `${one}s`}`;

const ONE = { "files changed": "file changed", "files read": "file read" };
const did = (k) => `${n(k.n)} ${k.n === 1 ? ONE[k.kind] || k.kind.replace(/s$/, "") : k.kind}`;

function Sev({ level }) {
  return <span className={`rp-sev ${level}`}><i /><i /><i /><i />{SEVERITY[level]}</span>;
}

function Section({ title, intro, children }) {
  return (
    <section className="rp-section">
      <h2>{title}</h2>
      {intro && <p className="rp-intro">{intro}</p>}
      {children}
    </section>
  );
}

// The answer first, in two or three plain sentences.
function summary(doc) {
  const f = doc.figures;
  if (f.agents === 0) return ["No AI agent reported anything to Shadowfax in this period."];
  const serious = f.critical + f.high;
  const out = [`${some(f.agents, "AI agent")} worked on the computers Shadowfax watches, and it recorded ${some(f.actions, "action")}.`];
  if (f.alerts === 0) out.push("Nothing Shadowfax looks for was seen.");
  else if (serious === 0) out.push(`Shadowfax raised ${some(f.alerts, "alert")}, none critical or high.`);
  else {
    out.push(`Shadowfax raised ${some(f.alerts, "alert")}, ${n(serious)} of them critical or high.`);
    out.push(f.serious_open === 0 ? "A person has dealt with every one of those."
      : f.serious_open === serious ? "None of those has been dealt with yet."
      : `${n(serious - f.serious_open)} of those ${serious - f.serious_open === 1 ? "has" : "have"} been dealt with and ${n(f.serious_open)} ${f.serious_open === 1 ? "is" : "are"} still open.`);
  }
  if (f.waited) out.push(`${some(f.waited, "time")}, an agent was made to wait for a person's yes before a command ran.`);
  return out;
}

export default function ReportPaper({ doc }) {
  const f = doc.figures;
  const l = doc.ledger;
  return (
    <article className="rp" lang="en">
      <header className="rp-head">
        <svg viewBox="60 120 392 272" aria-hidden="true"><path d={MARK} /></svg>
        <div>
          <div className="rp-brand">Shadowfax</div>
          <div className="rp-kind">AI agent activity report</div>
        </div>
        <div className="rp-dates">{day(doc.period.start)}<br />to {day(doc.period.end)}</div>
      </header>

      <dl className="rp-about">
        {doc.prepared_for && <div><dt>For</dt><dd>{doc.prepared_for}</dd></div>}
        {doc.prepared_by && <div><dt>Prepared by</dt><dd>{doc.prepared_by}</dd></div>}
        <div><dt>Made</dt><dd>{day(doc.made_at)}, {doc.made_at.slice(11, 16)} UTC</dd></div>
        <div><dt>Report number</dt><dd className="rp-code">{doc.number || "given when it's saved"}</dd></div>
      </dl>

      <p className="rp-summary">{summary(doc).join(" ")}</p>

      <div className="rp-figures">
        <div><b>{n(f.agents)}</b><span>AI agents</span></div>
        <div><b>{n(f.actions)}</b><span>actions recorded</span></div>
        <div className={f.critical ? "bad" : ""}><b>{n(f.critical)}</b><span>critical alerts</span></div>
        <div className={f.high ? "warn" : ""}><b>{n(f.high)}</b><span>high alerts</span></div>
        <div className={f.serious_open ? "bad" : "good"}><b>{n(f.serious_open)}</b><span>of those still open</span></div>
        <div className={l.ok ? "good" : "bad"}><b>{l.ok ? "Intact" : "Broken"}</b><span>the record</span></div>
      </div>

      <Section title="The agents" intro="Every AI agent that reported to Shadowfax, and what it did. Work done by an agent's own helpers is counted under it.">
        {doc.agents.length === 0 ? <p className="rp-none">None in this period.</p> : (
          <table>
            <thead><tr><th>Agent</th><th>Active</th><th className="num">Actions</th><th>Mostly</th><th className="num">Critical, high</th><th className="num">Open</th></tr></thead>
            <tbody>
              {doc.agents.map((a) => (
                <tr key={a.id}>
                  <td className="rp-code">{a.id}{!a.profile && <small>no list of what it may do</small>}</td>
                  <td>{stamp(a.first).split(",")[0]}{a.first.slice(0, 10) !== a.last.slice(0, 10) && ` to ${stamp(a.last).split(",")[0]}`}</td>
                  <td className="num">{n(a.actions)}</td>
                  <td>{a.kinds.slice(0, 3).map(did).join(", ") || "no tool calls"}</td>
                  <td className="num">{n(a.serious)}</td>
                  <td className="num">{n(a.open)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>

      <Section title="What was found" intro="Grouped by kind, the most serious first. “Open” means nobody has marked it as dealt with.">
        {doc.groups.length === 0 ? <p className="rp-none">Nothing in this period.</p> : (
          <table>
            <thead><tr><th>Worst</th><th>Kind</th><th>Agents</th><th className="num">Alerts</th><th className="num">Open</th></tr></thead>
            <tbody>
              {doc.groups.map((g) => (
                <tr key={g.category}>
                  <td><Sev level={g.severity} /></td><td>{g.title}</td>
                  <td className="rp-code">{g.agents.slice(0, 3).join(", ")}{g.agents.length > 3 && ` and ${g.agents.length - 3} more`}</td>
                  <td className="num">{n(g.count)}</td><td className="num">{n(g.open)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>

      {doc.serious.length > 0 && (
        <Section title="Critical and high alerts, one by one"
                 intro={doc.usual_time && `Of the ${n(doc.timed)} with a time on record, half were dealt with within ${doc.usual_time}.`}>
          <table className="rp-list">
            <thead><tr><th>When</th><th>Level</th><th>What happened</th><th>Dealt with</th></tr></thead>
            <tbody>
              {doc.serious.map((a, i) => (
                <tr key={i}>
                  <td>{stamp(a.at)}</td><td><Sev level={a.severity} /></td>
                  <td><b>{a.title}</b><span className="rp-what">{a.what}</span><small className="rp-code">{a.agent}</small></td>
                  <td>{a.open ? <span className="rp-open">Open</span> : <>{a.by || "Yes"}{a.took && <small>in {a.took}</small>}</>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Section>
      )}

      {doc.waited.length > 0 && (
        <Section title="Stopped to ask" intro="Commands that were made to wait for a person's yes. “Not run” means Shadowfax wasn't told of it running in the hour after.">
          <table>
            <thead><tr><th>When</th><th>Agent</th><th>What it was about to do</th><th>Then</th></tr></thead>
            <tbody>
              {doc.waited.map((w, i) => (
                <tr key={i}><td>{stamp(w.at)}</td><td className="rp-code">{w.agent}</td><td>{w.what}</td><td>{w.ran ? "Allowed, and ran" : "Not run"}</td></tr>
              ))}
            </tbody>
          </table>
        </Section>
      )}

      <Section title="Changes to Shadowfax itself" intro="Who changed what it looks for, who can sign in, and what it keeps quiet about.">
        {doc.short && doc.changes_total > 0 ? <p className="rp-none">{some(doc.changes_total, "change")} in this period, each with a name and a time in the full report.</p>
          : doc.changes.length === 0 ? <p className="rp-none">None in this period.</p> : (
          <table>
            <thead><tr><th>When</th><th>Who</th><th>What</th></tr></thead>
            <tbody>
              {doc.changes.map((c, i) => (
                <tr key={i}><td>{stamp(c.at)}</td><td>{c.who}</td><td>{c.what[0].toUpperCase() + c.what.slice(1)}{c.more && <small>{c.more}</small>}</td></tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>

      <Section title="Can this be trusted?">
        <p className={l.ok ? "rp-seal" : "rp-seal broken"}>
          <b>{l.ok ? "The record is intact." : "The record has been changed."}</b>{" "}
          {l.ok ? `Each of the ${n(l.entries)} entries in Shadowfax's record is locked to the one before it. All of them were checked when this report was made and every one still fits, which it wouldn't if any had been edited, removed or moved.`
            : `Checking it when this report was made found a break: ${l.summary}. The figures here can't be relied on until that's explained.`}
        </p>
        <p className="rp-intro">The last entry's fingerprint is <span className="rp-code rp-hash">{l.head}</span>.
          {doc.number ? " This report's number and figures were added to the record after that, so a copy with other figures in it can be told from this one: ask whoever made it to look up the number in Shadowfax."
            : " This is a preview. When it's saved it gets a number, and its figures go into the record."}</p>
        <h3>What this report can't tell you</h3>
        <ul>{doc.limits.map((x, i) => <li key={i}>{x}</li>)}</ul>
        <p className="rp-intro">All times are UTC. Every figure was counted from the record, and no AI wrote any of this. It describes one period on the computers
          Shadowfax was watching. It is not a certificate or a security audit.</p>
      </Section>
      <footer className="rp-foot">Shadowfax {doc.version}{doc.number && <> · Report <span className="rp-code">{doc.number}</span></>}</footer>
    </article>
  );
}
