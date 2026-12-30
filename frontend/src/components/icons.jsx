import React from "react";

// The dashboard's one icon set (v1.33; every control on it since v1.45).
// Line icons on a 16-pixel grid in the current colour, one stroke weight,
// square ends and sharp corners like the JHinfosec profile's type, so a
// button, a badge and a menu item read as one family. No text characters
// stand in for icons any more (the close cross, the tick, the pencil, the
// chain and the rest drew differently in every font). Decorative: whatever
// they sit beside, or the button's aria-label, says what they mean.

const PATHS = {
  // Navigation.
  alerts: "M8 2.5 14 13.5H2zM8 6.5v3.2M8 11.6v.1",
  digest: "M3 2.5h10v11H3zM5.5 5.5h5M5.5 8h5M5.5 10.5h3",
  incidents: "M2.5 4.5h4l1.5 1.5h5.5v7.5h-11zM2.5 4.5v9",
  map: "M4 3a1.5 1.5 0 1 0 0 3 1.5 1.5 0 0 0 0-3zM12 3a1.5 1.5 0 1 0 0 3 1.5 1.5 0 0 0 0-3zM8 10.5a1.5 1.5 0 1 0 0 3 "
     + "1.5 1.5 0 0 0 0-3zM5 5.8 7.2 10.6M11 5.8 8.8 10.6M5.5 4.5h5",
  subjects: "M2.5 3.5h11v6.5h-11zM5.5 13.5h5M8 10v3.5",
  inventory: "M2.5 3h11v7.5h-11zM5.5 13.5h5M8 10.5v3M5 5.5h2M5 7.8h4",
  intel: "M8 2 13 4v4c0 3-2.2 5-5 6-2.8-1-5-3-5-6V4zM8 5.5v3.5M8 10.8v.1",
  muted: "M2.5 6h2.5L8.5 3v10L5 10H2.5zM10.8 6.2l3.2 3.6m0-3.6-3.2 3.6",
  policy: "M4 2.5h6l2.5 2.5v8.5H4zM9.5 2.5V5h3M6 8h4.5M6 10.5h4.5",
  door: "M4 2.5h7v11H4zM9 8.2v.1M2.5 13.5h11",
  accounts: "M6 5a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM2.5 13.5c.4-2.3 1.8-3.5 3.5-3.5s3.1 1.2 3.5 3.5M11 4.9a1.6 1.6 0 1 0 "
          + "0 3.2 1.6 1.6 0 0 0 0-3.2zM11 9.9c1.4 0 2.3.9 2.6 2.6",
  // Controls.
  search: "M7 3a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM10 10l3.5 3.5",
  spark: "M8 2v3.2M8 10.8V14M2 8h3.2M10.8 8H14M4 4l2 2M10 10l2 2M12 4l-2 2M6 10l-2 2",
  chevron: "M4.5 6.5 8 10l3.5-3.5",
  up: "M4.5 9.5 8 6l3.5 3.5",
  user: "M8 3a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM3.5 13.5c.6-2.6 2.3-4 4.5-4s3.9 1.4 4.5 4",
  reset: "M3.5 8a4.5 4.5 0 1 0 1.4-3.3M3.5 2.5v3h3",
  key: "M6 9.5a3 3 0 1 1 2.6-1.5L13.5 13M11 10.5l1.5-1.5",
  shield: "M8 2 13 4v4c0 3-2.2 5-5 6-2.8-1-5-3-5-6V4z",
  out: "M9.5 3.5h3v9h-3M7 5.5 4.5 8 7 10.5M4.5 8h6",
  filter: "M2.5 3.5h11L9.5 8.5v4l-3 1.5v-5.5z",
  // v1.45: what text characters used to draw.
  close: "M4 4l8 8M12 4l-8 8",
  check: "M3 8.5 6.5 12 13 4.5",
  explain: "M8 2l1.4 4.6L14 8l-4.6 1.4L8 14l-1.4-4.6L2 8l4.6-1.4z",
  note: "M10.5 2.5l3 3L6 13H3v-3zM9 4l3 3",
  mute: "M8 2.5a5.5 5.5 0 1 0 0 11 5.5 5.5 0 0 0 0-11zM4.2 4.2l7.6 7.6",
  chain: "M6.6 9.4l2.8-2.8M5.3 7.6 3.9 9a2.3 2.3 0 0 0 3.2 3.2l1.4-1.4M10.7 8.4 12.1 7a2.3 2.3 0 0 0-3.2-3.2L7.5 5.2",
  broken: "M8 2.5a5.5 5.5 0 1 0 0 11 5.5 5.5 0 0 0 0-11zM6 6l4 4m0-4-4 4",
  arrow: "M3 8h10M9.5 4.5 13 8l-3.5 3.5",
  external: "M6.5 3.5h-3v9h9v-3M9 3h4v4M13 3 7.5 8.5",
  copy: "M5.5 5.5h8v8h-8zM10.5 5.5v-3h-8v8h3",
  sessions: "M8 2.5a5.5 5.5 0 1 0 0 11 5.5 5.5 0 0 0 0-11zM6.7 5.6v4.8L10.6 8z",
  undo: "M5.5 3 2.5 6l3 3M2.5 6h7a4 4 0 0 1 0 8H6",
  try: "M2.5 3.5h11v9h-11zM5 6.2l2 1.8-2 1.8M8.5 10h2.5",
  report: "M5.5 3.5h-2v10h9v-10h-2M5.5 2.5h5v2.5h-5zM5.5 9.3l1.8 1.8 3.3-3.6",
  settings: "M2.5 4.5h5M10.5 4.5h3M7.5 3h3v3h-3zM2.5 11.5h2M7.5 11.5h6M4.5 10h3v3h-3z",
  sound: "M2 6h2.5L8 3v10L4.5 10H2zM10.5 5.5a3.5 3.5 0 0 1 0 5M12.5 3.5a6.4 6.4 0 0 1 0 9",
  soundOff: "M2 6h2.5L8 3v10L4.5 10H2zM10.5 6l4 4m0-4-4 4",
};

export const ICON_NAMES = Object.keys(PATHS);

export default function Icon({ name, size = 16, className = "" }) {
  return (
    <svg className={`icon icon-${name} ${className}`.trim()} viewBox="0 0 16 16" width={size} height={size}
         aria-hidden="true" focusable="false">
      <path d={PATHS[name] || ""} fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="square"
            strokeLinejoin="miter" strokeMiterlimit="4" />
    </svg>
  );
}
