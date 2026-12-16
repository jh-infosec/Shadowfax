import React, { useEffect, useRef, useState } from "react";
import { SEVERITIES, ACTOR_TYPES, SEVERITY_COLOUR, CATEGORY_FAMILIES } from "../constants.js";
import Icon from "./icons.jsx";

// The filter bar above the table (v1.33), the way Elastic puts its filters:
// a search box, then one button per filter that says what it's set to and
// opens a list, then the switches. Nothing is hidden that changes what the
// table shows.

function Popover({ label, value, children, wide }) {
  const [open, setOpen] = useState(false);
  const ref = useRef(null);
  useEffect(() => {
    if (!open) return undefined;
    const away = (e) => { if (ref.current && !ref.current.contains(e.target)) setOpen(false); };
    const esc = (e) => {
      if (e.key === "Escape") { e.preventDefault(); setOpen(false); }
    };
    document.addEventListener("mousedown", away);
    window.addEventListener("keydown", esc, true);
    return () => { document.removeEventListener("mousedown", away); window.removeEventListener("keydown", esc, true); };
  }, [open]);
  return (
    <div className={`fb-pop${open ? " open" : ""}`} ref={ref}>
      <button type="button" className="fb-button" aria-expanded={open} onClick={() => setOpen(!open)}>
        <span className="fb-name">{label}</span>
        <span className="fb-value">{value}</span>
        <Icon name="chevron" size={12} />
      </button>
      {open && <div className={`fb-panel${wide ? " wide" : ""}`} role="dialog" aria-label={label}>{children}</div>}
    </div>
  );
}

function summary(selected, all, noneMeansAll) {
  if (noneMeansAll && selected.size === 0) return "all";
  if (selected.size === all.length) return "all";
  if (selected.size === 0) return "none";
  return `${selected.size} of ${all.length}`;
}

export default function FilterBar({ filters, onFiltersChange, categories, showMuted, onShowMuted, mutedCount,
                                    showBlocks, onShowBlocks }) {
  const [catQuery, setCatQuery] = useState("");
  const toggle = (group, value) => {
    const set = new Set(filters[group]);
    set.has(value) ? set.delete(value) : set.add(value);
    onFiltersChange({ ...filters, [group]: set });
  };
  const setFamily = (cats, on) => {
    const set = new Set(filters.category);
    cats.forEach((c) => (on ? set.add(c) : set.delete(c)));
    onFiltersChange({ ...filters, category: set });
  };
  const families = (cats) => {
    const known = new Set(CATEGORY_FAMILIES.flatMap(([, members]) => members));
    const out = CATEGORY_FAMILIES.map(([name, members]) => [name, members.filter((c) => cats.includes(c))]);
    out.push(["Other", cats.filter((c) => !known.has(c))]);
    return out.filter(([, members]) => members.length > 0);
  };
  const reset = () => onFiltersChange({
    severity: new Set(SEVERITIES), actorType: new Set(ACTOR_TYPES), category: new Set(), search: "",
  });
  const shownCats = categories.filter((c) => c.includes(catQuery.trim().toLowerCase().replace(/\s+/g, "_")));
  const changed = filters.severity.size !== SEVERITIES.length || filters.actorType.size !== ACTOR_TYPES.length
    || filters.category.size > 0 || filters.search;

  return (
    <div className="filterbar" role="search">
      <label className="fb-search">
        <Icon name="search" />
        <input className="search" type="text" placeholder="Filter by actor, target, category…"
               value={filters.search} onChange={(e) => onFiltersChange({ ...filters, search: e.target.value })} />
      </label>

      <Popover label="Severity" value={summary(filters.severity, SEVERITIES)}>
        {SEVERITIES.map((s) => (
          <label className="check-row" key={s}>
            <input type="checkbox" checked={filters.severity.has(s)} onChange={() => toggle("severity", s)} />
            <span className="dot" style={{ background: SEVERITY_COLOUR[s] }} />
            {s}
          </label>
        ))}
      </Popover>

      <Popover label="Actor" value={summary(filters.actorType, ACTOR_TYPES)}>
        {ACTOR_TYPES.map((t) => (
          <label className="check-row" key={t}>
            <input type="checkbox" checked={filters.actorType.has(t)} onChange={() => toggle("actorType", t)} />
            {t.replace("_", " ")}
          </label>
        ))}
      </Popover>

      <Popover label="Category" value={summary(filters.category, categories, true)} wide>
        <input className="search fb-cat-search" type="text" placeholder="Find a category" value={catQuery}
               onChange={(e) => setCatQuery(e.target.value)} aria-label="Find a category" />
        <div className="fb-list">
          {categories.length === 0 && <div className="fb-empty">none yet</div>}
          {/* v1.41: grouped by family; a family's own box ticks all of it. */}
          {families(shownCats).map(([family, cats]) => {
            const ticked = cats.filter((c) => filters.category.has(c)).length;
            return (
              <div className="fb-family" key={family}>
                <label className="check-row fb-family-head">
                  <input type="checkbox" checked={ticked === cats.length}
                         ref={(el) => { if (el) el.indeterminate = ticked > 0 && ticked < cats.length; }}
                         onChange={() => setFamily(cats, ticked !== cats.length)} />
                  {family}
                  <span className="fb-family-count">{cats.length}</span>
                </label>
                {cats.map((c) => (
                  <label className="check-row fb-family-item" key={c}>
                    <input type="checkbox" checked={filters.category.has(c)} onChange={() => toggle("category", c)} />
                    {c.replace(/_/g, " ")}
                  </label>
                ))}
              </div>
            );
          })}
        </div>
        <div className="fb-note">None ticked shows every category.</div>
      </Popover>

      <label className="check-row show-muted fb-switch">
        <input type="checkbox" checked={showMuted} onChange={(e) => onShowMuted(e.target.checked)} />
        Show muted{mutedCount ? ` (${mutedCount})` : ""}
      </label>

      {onShowBlocks && (
        <label className="check-row show-blocks fb-switch"
               title="Building blocks are context, like an agent with no declared profile: hidden unless you want them">
          <input type="checkbox" checked={showBlocks} onChange={(e) => onShowBlocks(e.target.checked)} />
          Building blocks
        </label>
      )}

      <button className="clear-link" onClick={reset} disabled={!changed}>Reset filters</button>
    </div>
  );
}
