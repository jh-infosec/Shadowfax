import React from "react";

// The activity report on paper (v1.65). Drawn twice from the same data: in the
// panel, to read, and beside the page for the printer. Everything on it is
// worked out by report.py; this only lays it out.

const MARK = "M64.1 265.9L66.1 243.0L67.4 237.8L69.7 233.2L78.5 219.8L91.3 203.3L96.6 197.5L104.1 192.6L114.7 187.6L125.9 183.9L134.9 182.0L146.8 180.9L156.1 181.0L167.9 182.5L176.9 184.7L188.0 188.8L196.9 193.5L198.0 195.1L198.2 197.2L197.4 199.0L191.6 205.7L186.9 212.3L183.0 219.2L179.8 226.5L177.2 234.2L175.5 242.0L174.5 250.0L174.3 258.0L175.5 269.9L178.4 281.8L183.9 294.4L190.3 304.7L196.7 312.3L202.7 318.0L210.6 324.0L219.2 329.0L230.5 333.7L243.9 336.8L255.9 337.7L269.9 337.1L284.3 348.6L295.2 355.6L307.4 361.7L321.5 367.2L323.1 369.4L323.0 372.1L320.8 374.3L314.0 376.3L303.5 379.0L288.0 381.9L266.7 384.0L245.4 384.0L224.2 381.9L203.3 377.7L182.9 371.6L167.9 365.6L148.8 356.0L130.8 344.6L114.0 331.4L98.6 316.7L88.2 305.0L81.4 296.3L72.6 283.5L66.9 273.9L65.1 270.1ZM299.1 258.1L297.8 266.5L295.0 274.4L290.6 281.7L285.0 288.0L278.2 293.0L270.5 296.6L262.3 298.7L253.9 299.1L245.5 297.8L237.6 295.0L230.3 290.6L224.0 285.0L219.0 278.2L215.4 270.5L213.3 262.3L212.9 253.9L214.2 245.5L217.0 237.6L221.4 230.3L227.0 224.0L233.8 219.0L241.5 215.4L249.7 213.3L258.1 212.9L266.5 214.2L274.4 217.0L281.7 221.4L288.0 227.0L293.0 233.8L296.6 241.5L298.7 249.7ZM190.2 144.6L189.1 143.0L188.8 141.0L189.4 139.2L190.5 138.1L208.5 133.0L224.0 130.1L239.9 128.4L255.9 127.8L266.7 128.0L282.5 129.4L293.1 130.9L313.9 135.6L334.3 142.3L348.8 148.6L358.4 153.4L367.8 158.7L381.0 167.4L389.7 173.8L401.8 184.0L409.7 191.5L420.3 202.9L433.7 220.1L445.1 238.1L447.7 244.9L448.0 249.2L446.7 264.0L445.3 271.6L443.7 276.3L430.7 296.2L415.8 314.1L405.5 320.7L394.5 325.5L383.2 328.8L374.3 330.4L365.2 331.1L356.1 331.0L347.1 330.0L338.0 328.1L329.5 325.4L318.9 320.7L314.6 317.9L313.9 316.5L313.9 314.4L325.0 299.8L331.5 287.4L335.8 273.8L337.1 266.0L337.7 258.0L336.9 244.1L334.2 232.2L329.0 219.3L321.7 207.4L315.2 199.7L307.9 192.8L299.8 187.0L291.0 182.1L279.8 177.8L268.0 175.1L256.1 174.3L242.1 174.9L227.7 163.4L216.8 156.4L205.2 150.5Z";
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
        <svg viewBox="60 126 392 260" aria-hidden="true"><path d={MARK} /></svg>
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

      {doc.owasp && doc.agents.length > 0 && (
        <Section title="Against OWASP's list of agent risks"
                 intro={`The same alerts, sorted by the ${doc.owasp.source}. One that fits two risks is counted under both. Which alert belongs where is Shadowfax's own reading, not OWASP's. A nought means Shadowfax saw nothing, so the last column says what it can't see.`}>
          <table className="rp-owasp">
            <thead><tr><th>Risk</th><th className="num">Alerts</th><th className="num">Critical, high</th><th className="num">Open</th><th>What it can't see</th></tr></thead>
            <tbody>
              {doc.owasp.risks.map((r) => (
                <tr key={r.id} className={r.count ? "" : "none"}>
                  <td><span className="rp-code">{r.id}</span> <b>{r.name}</b><small>{r.plain}</small></td>
                  <td className="num">{n(r.count)}</td><td className="num">{n(r.serious)}</td><td className="num">{n(r.open)}</td>
                  <td className="rp-unseen">{r.unseen}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Section>
      )}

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
