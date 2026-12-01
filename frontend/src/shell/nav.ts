/** The menu: threat intel pages first, then DarkWatch, then administration. */
export interface NavItem {
  label: string;
  to: string;
  icon: string;
  hint: string;
  admin?: boolean;
}

export interface NavSection {
  title: string;
  items: NavItem[];
}

export const SECTIONS: NavSection[] = [
  {
    title: "Threat intel",
    items: [
      { label: "Dashboard", to: "/", icon: "Dashboard", hint: "Health of the pipeline and today's numbers" },
      { label: "Indicators", to: "/indicators", icon: "Indicators", hint: "Every malicious IP, range, domain and URL with its score" },
      { label: "Sources", to: "/sources", icon: "Sources", hint: "Threat-intel feeds and lookup services, their keys and schedules" },
      { label: "Destinations", to: "/destinations", icon: "Destinations", hint: "SIEM (Elasticsearch), webhooks, syslog and firewall block lists" },
      { label: "Allowlist", to: "/allowlist", icon: "Allowlist", hint: "Addresses and domains that must never be blocked" },
    ],
  },
  {
    title: "DarkWatch",
    items: [
      { label: "Overview", to: "/darkwatch", icon: "Overview", hint: "Dark-web and leak monitoring of your organisation" },
      { label: "Findings", to: "/darkwatch/findings", icon: "Findings", hint: "What was found about your assets, to triage" },
      { label: "Assets", to: "/darkwatch/assets", icon: "Assets", hint: "Your domains, emails, brands and keywords to watch" },
      { label: "Notifications", to: "/notifications", icon: "Notifications", hint: "Slack, Teams, email and webhook alerts" },
    ],
  },
  {
    title: "Administration",
    items: [
      { label: "Activity", to: "/activity", icon: "Activity", hint: "Every job run and the audit log" },
      { label: "Settings", to: "/settings", icon: "Settings", hint: "Scoring, expiry, retention and users", admin: true },
    ],
  },
];
