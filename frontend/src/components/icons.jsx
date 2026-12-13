import React from "react";

// Line icons (v1.33), drawn on a 16-pixel grid in the current colour, one
// stroke weight, so every control reads as one family. Decorative: whatever
// they sit beside says what they mean.

const PATHS = {
  alerts: "M8 2.5 14 13H2zM8 6.5v3M8 11.2v.1",
  digest: "M3 3h10v10H3zM5.5 6h5M5.5 8.5h5M5.5 11h3",
  incidents: "M2.5 4.5h4l1.5 2h5.5v6h-11zM2.5 4.5v8",
  map: "M4 4.5a1.5 1.5 0 1 0 0-.01M12 4.5a1.5 1.5 0 1 0 0-.01M8 12a1.5 1.5 0 1 0 0-.01M5.3 5.4 7 10.6M10.7 5.4 9 10.6M5.5 4.5h5",
  subjects: "M2.5 3.5h11v6h-11zM6 13h4M8 9.5V13",
  inventory: "M2.5 3h11v7h-11zM5.5 13h5M8 10v3M5 5.5h2M5 7.5h4",
  intel: "M8 2 13 4v4c0 3-2.2 5-5 6-2.8-1-5-3-5-6V4zM8 5.5v3.5M8 10.8v.1",
  muted: "M3 6h2.5L9 3v10L5.5 10H3zM11 6l3 4m0-4-3 4",
  policy: "M4 2.5h6l2.5 2.5v8.5H4zM9.5 2.5V5h3M6 8h4.5M6 10.5h4.5",
  door: "M4 2.5h7v11H4zM9 8.2v.1M2.5 13.5h11",
  accounts: "M6 7a2 2 0 1 0 0-.01M2.5 13c.4-2.3 1.8-3.5 3.5-3.5s3.1 1.2 3.5 3.5M11 6.5a1.6 1.6 0 1 0 0-.01M11 9.5c1.4 0 2.3.9 2.6 2.6",
  search: "M7 3a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM10 10l3.5 3.5",
  spark: "M8 2v3.2M8 10.8V14M2 8h3.2M10.8 8H14M4 4l2 2M10 10l2 2M12 4l-2 2M6 10l-2 2",
  chevron: "M4.5 6.5 8 10l3.5-3.5",
  user: "M8 7.5a2.5 2.5 0 1 0 0-.01M3.5 13.5c.6-2.6 2.3-4 4.5-4s3.9 1.4 4.5 4",
  reset: "M3.5 8a4.5 4.5 0 1 0 1.4-3.3M3.5 2.5v3h3",
  key: "M6 9.5a3 3 0 1 1 2.6-1.5L13.5 13M11 10.5l1.5-1.5",
  shield: "M8 2 13 4v4c0 3-2.2 5-5 6-2.8-1-5-3-5-6V4z",
  out: "M9.5 3.5h3v9h-3M7 5.5 4.5 8 7 10.5M4.5 8h6",
  filter: "M2.5 3.5h11L9.5 8.5v4l-3 1.5v-5.5z",
};

export default function Icon({ name, size = 16 }) {
  return (
    <svg className={`icon icon-${name}`} viewBox="0 0 16 16" width={size} height={size} aria-hidden="true"
         focusable="false">
      <path d={PATHS[name] || ""} fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round"
            strokeLinejoin="round" />
    </svg>
  );
}
