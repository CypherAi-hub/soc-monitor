# SOC Monitor — Network Threat Console

A SOC/NOC-style **defensive** network monitoring and alert system. It produces a
deterministic stream of simulated network events, evaluates them against a small
rules engine, and surfaces the results in a polished analyst console — dashboard,
alerts, events, hosts, rules.

> Defensive simulation only. No live capture, no offensive tooling, no external
> calls. All threat-intel matches use reserved demo IPs and the `.example` TLD.

## Features

- **Dashboard** — 8 metric cards, events-over-time area chart, alerts-by-severity
  bar chart, protocol distribution pie, top source IPs, top destination ports,
  recent incidents timeline, deterministic auto-generated analyst summary.
- **Alerts** — filter by severity/status, search by IP/title/rule/category,
  three sort modes, click for full detail with evidence and recommended action,
  acknowledge / resolve / mark false-positive / reopen, export to JSON or CSV.
- **Events** — filter by event type, minimum risk score, free-text search;
  shows live tags, formatted bytes, and which alert each event triggered.
- **Hosts** — inventory with role, OS, status, open ports, risk score, active
  alerts, last-seen, owner; sort by risk, alerts, or hostname.
- **Detection Rules** — 7 deterministic rules with documented thresholds:
  port scan, brute force, suspicious DNS, large outbound transfer, simulated
  malware callback, unusual protocol, repeated blocked connections.
- **Live mode** — toggleable 12s refresh tick; manual `Refresh` and `New Seed`
  buttons. Alert status changes persist in `localStorage` so triage state
  survives reloads.

## Screenshots

_Add screenshots of the dashboard, alert detail drawer, and rules page to a
`docs/img/` directory and reference them here._

## Tech stack

- Vite + React 18 + TypeScript
- Tailwind CSS v4 (CSS-first config in `src/index.css`)
- React Router v6
- Recharts for visualizations
- Vitest + @testing-library/react for unit tests
- ESLint v9 (flat config)

## Architecture

```
src/
  types/index.ts            domain models
  data/threatIntel.ts       demo IP/domain lists, risky ports
  lib/
    mockData.ts             seeded PRNG event generator
    detectionRules.ts       7 rules + thresholds + dedupe
    metrics.ts              pure metric helpers
    incidentTimeline.ts     timeline + analyst summary builders
    storage.ts              localStorage for alert status / seed
    state.ts                useSocState hook (single source of truth)
    utils.ts                formatters, CSV, download helper
  components/
    layout/                 Sidebar, TopBar, AppShell
    common/                 SeverityBadge, StatusBadge, MetricCard, …
    dashboard/              DashboardPage
    alerts/                 AlertsPage + AlertDetailDrawer
    events/                 EventsPage
    hosts/                  HostsPage
    rules/                  RulesPage
    charts/                 EventsOverTimeChart, SeverityBarChart, ProtocolPieChart
  App.tsx                   router
  main.tsx                  entrypoint
  tests/                    vitest suites
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the data-flow diagram.

## How to run

Requires Node 20+.

```bash
npm install
npm run dev          # http://localhost:5173
```

## How to test

```bash
npm test             # one-shot vitest run
npm run test:watch   # watch mode
npm run typecheck    # tsc --noEmit
npm run lint         # eslint
npm run build        # production build (dist/)
```

## Example alerts

The default seed `1337` produces an alert mix that includes:

- **Possible Port Scan Detected** — 25–45 distinct ports hit on `web-01` from
  one external source within the 5-minute detection window.
- **Brute Force Login Pattern** — 18–28 failed SSH/HTTPS auth attempts against
  `vpn-01` from one source.
- **Simulated Malware Callback** — `ws-fin-07` contacting an IP on the demo
  threat intel list (severity: critical).
- **Large Outbound Data Transfer** — `db-01` streaming 250–900 MB to an
  external IP in a single flow.
- **Suspicious DNS Query** — `ws-fin-07` resolving a long random-looking
  `.example` domain consistent with DGA behavior.
- **Repeated Blocked Connections** — firewall blocking 12–22 attempts from one
  source IP in a 10-minute window.
- **Unusual Protocol Activity** — traffic on a risky port (e.g. 3389, 445).

Detection logic is documented per-rule in
[`docs/DETECTION_RULES.md`](docs/DETECTION_RULES.md).

## Demo workflow

1. Open the dashboard. Note the metric cards and the events-over-time chart.
2. Click `Alerts`. Filter to **critical** severity. Click an alert to see the
   evidence trail and recommended action.
3. Acknowledge one alert, resolve another. Reload the page — the status sticks.
4. Click `Events`, filter event type to `failed_login`, raise the min-risk
   slider, and observe how the events that triggered the brute-force alert are
   tagged with `triggered`.
5. Click `Hosts`, sort by risk; the host with the most active alerts surfaces
   on top.
6. Click `Detection Rules` to see thresholds and the rule catalog.
7. Hit `New Seed` in the top bar to regenerate the dataset.

A 3–5 minute presentation script lives in
[`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md).

## Future improvements

- Replace mock generator with an optional ingestion endpoint that accepts JSON
  events from a Suricata/Zeta-style emitter.
- Persist alerts and history to IndexedDB or a small Node/SQLite backend.
- Add MITRE ATT&CK technique tagging per rule.
- Add a host detail page with per-host event/alert history and a sparkline.
- Per-rule enable/disable toggle with thresholds editable in the UI.
- Authenticated multi-user mode with shared triage state.

## Ethics & safety note

This project is **defensive monitoring simulation**. It does not capture real
traffic, contact external services, or implement any offensive capability.
Threat intel matches use reserved demo IPs and the `.example` TLD so nothing
here resolves or attacks anything. It is intended as a portfolio piece and as
a teaching aid for how detection pipelines are wired together — not as a
substitute for a real SIEM or production monitoring platform.
