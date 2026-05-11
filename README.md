# SOC Monitor — Network Threat Console

![Packet Explorer — Wireshark-style 3-pane investigation](docs/img/02-packet-explorer.png)

> A browser-based SOC analyst console. Simulated network telemetry, rule-based
> detection, **Wireshark-style packet investigation**, MITRE ATT&CK mapping,
> follow-stream conversation reconstruction, analyst case notes, and timeline
> replay — all in a single static React app.
>
> **Defensive simulation only.** No live capture, no scanning, no offensive
> tooling. Threat-intel matches use reserved documentation IPs and the
> `.example` TLD.

[![tests](https://img.shields.io/badge/tests-126%20passing-emerald)](#verification)
[![typescript](https://img.shields.io/badge/TypeScript-strict-blue)](#)
[![bundle](https://img.shields.io/badge/initial%20bundle-20%20KB%20gzip-success)](#)
[![safety](https://img.shields.io/badge/safety-defensive%20only-informational)](docs/SAFETY_MODEL.md)
[![demo](https://img.shields.io/badge/demo-60s%20script-blueviolet)](docs/DEMO_60S.md)

**Quick links:** [60-second demo](docs/DEMO_60S.md) · [Case study](docs/CASE_STUDY.md) · [Deployment](docs/DEPLOYMENT.md) · [Safety model](docs/SAFETY_MODEL.md)

---

## Screenshots

![Dashboard](docs/img/01-dashboard.png)
*Twelve metric cards across events / alerts / packets / flows, plus the live "Top suspicious flows" drill-in panel.*

![Follow Stream](docs/img/03-follow-stream.png)
*Chat-style stream reconstruction with sanitized payload previews and a synthetic system message when a detection threshold trips inside the conversation.*

![MITRE ATT&CK](docs/img/04-mitre-attack.png)
*Every detection rule mapped to one or more ATT&CK techniques (T1046, T1110, T1071.004, T1568.002, T1041, T1071, T1573, T1571, T1595) with click-through to attack.mitre.org.*

![Alert detail](docs/img/05-alert-detail.png)
*Alert evidence trail, MITRE techniques, packet-evidence deep link, and per-alert analyst notes that persist in `localStorage`.*

![Ingest](docs/img/06-ingest.png)
*Offline import — paste, drop, or upload JSON, Zeek `conn.log`, or Suricata EVE JSON. PCAP intentionally not supported.*

![Replay mode](docs/img/07-replay.png)
*Scrubbable timeline replay — every surface (dashboard, alerts, packets, flows) re-filters to "what was visible at this moment."*

---

## Why this project

Most "fitness tracker for cybersecurity" portfolio projects stop at a static
dashboard. This one goes two layers deeper:

- **A real detection pipeline.** Seven deterministic rules over a seeded
  event stream, with stable alert IDs that survive re-evaluation and a
  state-overlay pattern that lets analyst triage decisions persist.
- **A real investigation surface.** Wireshark-style 3-pane explorer with a
  hand-written display filter language (no `eval`), flow aggregation,
  Follow-Stream transcripts, offline Zeek / Suricata import, MITRE ATT&CK
  mapping, and per-alert / per-flow case notes.
- **Production-shaped engineering.** TypeScript strict, 126 unit + component
  tests, ESLint clean, code-split routes (initial bundle 20 KB gzip),
  responsive layout, accessible markup, deterministic mock data so demos
  don't drift.

It's intentionally **defensive only** — there is no live capture, no
scanning, no `libpcap`, no offensive code. Everything is simulated, imported
from offline samples, or rendered as sanitized metadata. See
[`docs/SAFETY_MODEL.md`](docs/SAFETY_MODEL.md).

## What's inside

### SOC dashboard
- Twelve metric cards across events, alerts, packets, flows, and hosts.
- Events-over-time area chart, alerts-by-severity bar chart, protocol
  distribution pie, top source IPs / destination ports.
- Auto-generated analyst summary (deterministic from seed).
- Top suspicious flows panel — drill-in to the flow detail page.

### Alerts, Events, Hosts, Detection Rules
- Filter / search / sort everything. Click any alert for full evidence,
  recommended action, MITRE technique mapping, packet-evidence deep link,
  and an analyst notes field.
- Acknowledge / resolve / mark false positive / reopen — status persists
  in `localStorage`.
- Hosts page links each row to a packet-explorer filter on that host's IP.
- Detection Rules page shows thresholds, MITRE coverage tactics, and each
  rule's ATT&CK technique(s) with a click-through to the public
  attack.mitre.org page.

### Packet Explorer (Wireshark-inspired, `/packets`)
- Three-pane analyst console: packet list ↦ protocol tree ↦ hex/ASCII
  viewer + correlation panel.
- **Display filter language**: `protocol == DNS and risk >= 70`,
  `ip.addr == 10.0.0.20`, `tcp.flags.syn == true`,
  `payload contains login`, `dns.qry.name contains suspicious`,
  `direction == external_to_internal`, with `and` / `or` and free-text
  fallback.
- Built-in + user-saved filters (Suspicious only, Alert-linked, DNS
  queries, SYN scan candidates, possible exfil, …).
- Click `Follow Stream →` to land on the flow detail page.
- Export filtered packets as JSON or CSV.

### Flows + Follow Stream (`/flows`, `/flows/:id`)
- Deterministic conversation aggregation: both directions of a TCP
  conversation share one flow id.
- Chat-style **Follow Stream** transcript with client/server direction,
  sanitized 120-char payload previews, suspicious-message highlighting,
  copy-to-clipboard, download-as-text. Trailing system message when a
  detection threshold trips inside the conversation.
- Per-10s-bucket packet timeline.
- Analyst notes per flow.

### Timeline replay mode
- Click "⏵ Enter replay mode" in the top bar. A slider scrubs the playhead
  through the simulated 30-minute window. Every downstream surface
  (dashboard cards, alerts, packets, flows) re-filters to "what was visible
  at this moment." Play button advances at 20× speed.

### Offline ingest (`/ingest`)
- Paste / drop / upload **JSON packets**, **Zeek conn.log** (tab-separated),
  or **Suricata EVE JSON**. 5 MB file ceiling, 500-record batch ceiling,
  per-record validation (bad IPs / ports get warned and dropped, batch
  still succeeds).
- One-click demo scenario loader.
- Imported packets persist in `localStorage` and merge into the regular
  investigation surface.
- **PCAP is intentionally not supported** — see safety model.

## Tech stack

| Layer            | Choice                                        |
| ---------------- | --------------------------------------------- |
| UI               | React 18 + TypeScript (strict)                |
| Styling          | Tailwind CSS v4 (CSS-first config)            |
| Routing          | React Router v6, route-level `React.lazy`     |
| Charts           | Recharts (vendor-chunked, lazy)               |
| Tests            | Vitest + @testing-library/react (126 tests)   |
| Lint             | ESLint v9 flat config                         |
| Build            | Vite                                          |

## Quick start

```bash
cd ~/soc-monitor
npm install
npm run dev          # http://localhost:5173
```

### All checks

<a name="verification"></a>

```bash
npm run typecheck    # tsc --noEmit
npm test             # 126 tests
npm run lint         # 0 errors, 0 warnings
npm run build        # dist/ — initial bundle 20 KB gzip
```

### Deploy

Push to GitHub, then one click on Vercel or Netlify — SPA-fallback configs
are committed at `vercel.json` and `netlify.toml`. Full instructions in
[`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md).

### Capture portfolio screenshots

```bash
npm run dev               # in one terminal
npm run screenshots       # in another — writes docs/img/*.png at 1440×900 @2x
```

## Architecture at a glance

```
useSocState  →  events  →  detection rules  →  alerts
                  ↓                              ↓
              packets (deterministic mock)   status overlay (localStorage)
                  ↓                              ↓
              flows  →  follow-stream transcript
                  ↓
              dashboard / explorer / alert drawer / flow page
```

- **Pure logic** (`src/lib/`) is unit-tested and React-free. Detection rules,
  packet generation, filter parser, flow aggregation, import parsers,
  metrics, MITRE map, notes, saved filters, and replay window all live here.
- **UI** consumes `useSocState` — the single source of truth.
- **State overlay**: alert status, imported packets, and analyst notes live
  in `localStorage` so triage decisions survive reloads.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the data flow diagram.

## Deep-dive docs

| Doc                                                       | What's inside                                                                       |
| --------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| [`ARCHITECTURE.md`](docs/ARCHITECTURE.md)                 | Data flow diagram, folder map, determinism rationale                                |
| [`DETECTION_RULES.md`](docs/DETECTION_RULES.md)           | Each rule's trigger, threshold, severity, recommended action                        |
| [`PACKET_EXPLORER.md`](docs/PACKET_EXPLORER.md)           | 3-pane layout, filter grammar, hex viewer safety                                    |
| [`FLOW_INVESTIGATION.md`](docs/FLOW_INVESTIGATION.md)     | Flow aggregation, transcript rules, system terminator                               |
| [`IMPORT_FORMATS.md`](docs/IMPORT_FORMATS.md)             | JSON / Zeek / Suricata schemas, validation rules                                    |
| [`SAFETY_MODEL.md`](docs/SAFETY_MODEL.md)                 | What this app is, what it deliberately is not, reviewer checklist                   |
| [`CASE_STUDY.md`](docs/CASE_STUDY.md)                     | The "why I built this" portfolio narrative                                          |
| [`DEMO_60S.md`](docs/DEMO_60S.md)                         | One-minute demo for recruiter screen-shares                                         |
| [`DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md)                   | 3–5 minute technical walkthrough                                                    |
| [`DEPLOYMENT.md`](docs/DEPLOYMENT.md)                     | Vercel / Netlify / Cloudflare / generic-host instructions                           |
| [`SCREENSHOTS.md`](docs/SCREENSHOTS.md)                   | What to capture for the portfolio page                                              |

## Future work

- **Optional Express backend** mirroring the same parsers (frontend already
  structured for the swap).
- **MITRE ATT&CK Navigator JSON export** of the rule-set's coverage matrix.
- **Saved investigations** — bundle a filter + notes + selected packets into
  a named case file.
- **Optional safe WebAssembly PCAP parser** gated behind a feature flag
  and the safety-model checklist.

## Ethics

This is a portfolio + teaching artifact. Threat-intel matches use reserved
documentation IP ranges and the `.example` TLD so nothing here ever resolves
or attacks anything. Anyone using this code as a base for a real monitoring
tool must add the live-capture layer themselves — and read
[`docs/SAFETY_MODEL.md`](docs/SAFETY_MODEL.md) before they do.
