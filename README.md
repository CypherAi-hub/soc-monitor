# SOC Monitor — Network Threat Console

A SOC/NOC-style **defensive** network monitoring + investigation platform. It
produces a deterministic stream of simulated network events, evaluates them
against a small rules engine, surfaces the results in a polished analyst
console, and provides a Wireshark-style packet investigation layer for
following individual conversations end-to-end.

> Defensive simulation only. No live capture, no offensive tooling, no external
> calls. All threat-intel matches use reserved demo IPs and the `.example` TLD.
> See [`docs/SAFETY_MODEL.md`](docs/SAFETY_MODEL.md).

## Features

### SOC dashboard
- **Dashboard** — 12 metric cards (events + packets + flows + alerts +
  hosts), events-over-time area chart, alerts-by-severity bar chart, protocol
  distribution pie, top source IPs, top destination ports, **top suspicious
  flows panel**, recent incidents timeline, auto-generated analyst summary.
- **Alerts** — filter by severity/status, search by IP/title/rule/category,
  three sort modes, click for full detail with evidence and recommended action,
  acknowledge / resolve / mark false-positive / reopen, **deep link to the
  packet evidence for any alert**, export to JSON or CSV.
- **Events** — filter by event type, minimum risk score, free-text search;
  shows live tags, formatted bytes, and which alert each event triggered.
- **Hosts** — inventory with role, OS, status, open ports, risk score, active
  alerts, last-seen, owner; sort by risk/alerts/hostname; **one-click
  Packets → drill-in to the Packet Explorer pre-filtered to that host**.
- **Detection Rules** — 7 deterministic rules with documented thresholds.

### Packet investigation layer (Wireshark-style)
- **Packet Explorer (`/packets`)** — 3-pane analyst console:
  packet list (No. / Time / Source / Destination / Proto / Length / Info /
  Risk / Alerts), expandable **Protocol Tree** with suspicious-field
  highlighting, and a 16-byte-per-row **Hex / ASCII viewer** for the
  simulated payload. A correlation panel surfaces linked alerts, linked
  hosts, and a `Follow Stream →` link.
- **Display filter language** — safe Wireshark-style query bar:
  `protocol == DNS and risk >= 70`,
  `ip.addr == 10.0.0.20`,
  `tcp.flags.syn == true`,
  `payload contains login`,
  `dns.qry.name contains suspicious`,
  `direction == external_to_internal`,
  and free-text fallback. Hand-written tokenizer + recursive-descent parser —
  no `eval`, no user-input regex. See
  [`docs/PACKET_EXPLORER.md`](docs/PACKET_EXPLORER.md).
- **Flows (`/flows`)** — conversation aggregation with Top Conversations and
  Suspicious Flows panels.
- **Flow Detail + Follow Stream (`/flows/:flowId`)** — chat-style transcript
  with client/server direction, sanitized payload previews, suspicious-message
  highlighting, copy-to-clipboard, and download-as-text. Bucketed packet
  timeline rendered through Recharts. See
  [`docs/FLOW_INVESTIGATION.md`](docs/FLOW_INVESTIGATION.md).
- **Ingest (`/ingest`)** — offline import of JSON packets, Zeek `conn.log`
  tab-separated text, or Suricata EVE JSON. One-click demo scenario loader.
  Imported packets persist in `localStorage`. PCAP is intentionally **not**
  supported. See [`docs/IMPORT_FORMATS.md`](docs/IMPORT_FORMATS.md).

### Operational
- **Live mode** — toggleable 12s refresh tick; manual `Refresh` and `New Seed`
  buttons. Alert status and imported packets persist in `localStorage`.

## Screenshots

_Add screenshots of the dashboard, alert detail drawer, and rules page to a
`docs/img/` directory and reference them here._

## Tech stack

- Vite + React 18 + TypeScript
- Tailwind CSS v4 (CSS-first config in `src/index.css`)
- React Router v6
- Recharts for visualizations
- Vitest + @testing-library/react for unit tests (114 tests)
- ESLint v9 (flat config)

## Architecture

```
src/
  types/index.ts            domain models (events, alerts, hosts, packets, flows)
  data/threatIntel.ts       demo IP/domain lists, risky ports
  lib/
    mockData.ts             seeded PRNG event generator
    detectionRules.ts       7 rules + thresholds + dedupe
    metrics.ts              pure event/alert metric helpers
    packets.ts              packet generator + correlation (Wave 1, Agent A)
    packetFilters.ts        display filter parser/evaluator (Wave 1, Agent C)
    flows.ts                flow aggregation + follow-stream builder (Agent D)
    packetImport.ts         JSON / Zeek / Suricata parsers (Agent E)
    packetMetrics.ts        packet/flow snapshot helpers
    packetCorrelation.ts    alert↔packet and host↔packet lookups
    incidentTimeline.ts     timeline + analyst summary builders
    storage.ts              localStorage for alert status / seed / imported data
    state.ts                useSocState hook (single source of truth)
    utils.ts                formatters, CSV, download helper
  components/
    layout/                 Sidebar, TopBar, AppShell
    common/                 SeverityBadge, StatusBadge, MetricCard, Panel, …
    dashboard/              DashboardPage
    alerts/                 AlertsPage + AlertDetailDrawer
    events/                 EventsPage
    hosts/                  HostsPage
    rules/                  RulesPage
    charts/                 EventsOverTimeChart, SeverityBarChart, ProtocolPieChart
    packets/                PacketExplorer, PacketList, ProtocolTree,
                            HexViewer, PacketFilterBar, PacketSummaryBar,
                            PacketCorrelationPanel, FilterHelpPanel,
                            PacketDetailPane
    flows/                  FlowTable, FlowSummary, FollowStream, FlowTimeline
    ingest/                 ImportDropzone, ImportResultSummary
  pages/
    PacketExplorerPage.tsx  /packets
    FlowsPage.tsx           /flows
    FlowDetailPage.tsx      /flows/:flowId
    IngestPage.tsx          /ingest
  App.tsx                   router
  main.tsx                  entrypoint
  tests/                    vitest suites (10 files, 114 tests)
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the data-flow diagram,
[`docs/PACKET_EXPLORER.md`](docs/PACKET_EXPLORER.md) for the Wireshark-style
explorer, [`docs/FLOW_INVESTIGATION.md`](docs/FLOW_INVESTIGATION.md) for the
flow + follow-stream layer, [`docs/IMPORT_FORMATS.md`](docs/IMPORT_FORMATS.md)
for the offline ingest workflow, and [`docs/SAFETY_MODEL.md`](docs/SAFETY_MODEL.md)
for the defensive boundaries this project intentionally never crosses.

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
