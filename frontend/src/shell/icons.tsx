/** Navigation glyphs: line drawings in the text colour, decoration only. */
const CIRCLE = "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z";
const PATHS: Record<string, string[]> = {
  Dashboard: ["M4 4h7v9H4zM13 4h7v5h-7zM13 11h7v9h-7zM4 15h7v5H4z"],
  Indicators: ["M12 3 4.5 6v5.5c0 4.4 3 8.3 7.5 9.5 4.5-1.2 7.5-5.1 7.5-9.5V6L12 3Z", "M12 8.5v4.5M12 16h.01"],
  Sources: ["M4 6c0-1.1 3.6-2 8-2s8 .9 8 2-3.6 2-8 2-8-.9-8-2Z", "M4 6v6c0 1.1 3.6 2 8 2s8-.9 8-2V6", "M4 12v6c0 1.1 3.6 2 8 2s8-.9 8-2v-6"],
  Destinations: ["M4 12h12", "m12 7 5 5-5 5", "M20 4v16"],
  Allowlist: [CIRCLE, "m8.5 12.2 2.4 2.4 4.6-5"],
  Overview: [CIRCLE, "M12 7.5a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9Z", "M12 12h.01"],
  Findings: ["M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14Z", "m20 20-4.05-4.05"],
  Assets: ["m12 4 8 4-8 4-8-4 8-4Z", "m4 12 8 4 8-4", "m4 16 8 4 8-4"],
  Notifications: ["M6 10a6 6 0 0 1 12 0c0 4.5 1.5 6 2 6.5H4c.5-.5 2-2 2-6.5Z", "M10 19.5a2 2 0 0 0 4 0"],
  Activity: ["M3 12h4l2.5-6.5 4.5 13 2.5-6.5H21"],
  Settings: [
    "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6Z",
    "M19.4 13.5a7.6 7.6 0 0 0 0-3l1.8-1.4-1.8-3.1-2.1.8a7.6 7.6 0 0 0-2.6-1.5L14.3 3h-3.6l-.4 2.3a7.6 7.6 0 0 0-2.6 1.5l-2.1-.8-1.8 3.1 1.8 1.4a7.6 7.6 0 0 0 0 3l-1.8 1.4 1.8 3.1 2.1-.8a7.6 7.6 0 0 0 2.6 1.5l.4 2.3h3.6l.4-2.3a7.6 7.6 0 0 0 2.6-1.5l2.1.8 1.8-3.1-1.8-1.4Z",
  ],
  Menu: ["M4 7h16M4 12h16M4 17h16"],
};

export function NavIcon({ name }: { name: string }) {
  const paths = PATHS[name];
  if (paths === undefined) return <span aria-hidden="true" className="size-5 shrink-0" />;
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" className="size-5 shrink-0" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round">
      {paths.map((d) => (
        <path key={d} d={d} />
      ))}
    </svg>
  );
}
