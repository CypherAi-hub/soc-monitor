# Technical Demo Script (3–5 minutes)

The full technical walkthrough for an interviewer who wants to see the SOC
dashboard layer **and** the Wireshark-style packet investigation layer in
depth. For a tighter recruiter-friendly version, see
[`DEMO_60S.md`](DEMO_60S.md).

## 0:00 – Set the stage (15s)

> "This is **SOC Monitor** — a SOC-style network monitoring console with a
> Wireshark-inspired packet investigation layer. It simulates network events,
> runs them through a detection engine, gives an analyst a place to triage
> what comes out, and then lets them drill all the way down to individual
> packets and follow a TCP conversation end-to-end. Everything is defensive —
> no live capture, no scanning, no offensive tooling."

## 0:15 – Dashboard (45s)

Open the app. Stay on the Dashboard.

- Point at the **metric cards** along the top.
  > "Twelve metric cards: events, alerts, severity breakdown, hosts, plus the
  > new packet/flow row — packets observed, active flows, suspicious flows,
  > and packets linked to alerts."
- Point at **events over time**.
  > "Last 30 minutes of simulated traffic."
- Point at **top suspicious flows**.
  > "This is the new panel — it surfaces flows with risk ≥ 60 or alert
  > linkage, sorted by risk. Each row is a click-through to flow detail."
- Point at the **analyst summary**.
  > "Deterministic — same seed, same summary. An on-call analyst could lift
  > this directly into a shift handoff."

## 1:00 – Alerts → packets handoff (45s)

Click `Alerts` in the sidebar. Filter severity to **critical**.

- Click one row to open the detail drawer.
  > "Each alert carries an evidence trail and a recommended action. New in
  > this build: the **Packet Evidence** section."
- Click `View related packets →`.
  > "That URL is a pre-baked filter — `alert == true and (ip.addr ==
  > 10.0.0.20 or ip.addr == 45.83.12.91)`. We drop the analyst into the
  > Packet Explorer with the right rows already on screen."

## 1:45 – Packet Explorer (90s)

You should now be on `/packets` with the filter applied.

- Point at the filter bar.
  > "Wireshark-style display filter. Same grammar — `protocol == DNS`,
  > `ip.addr ==`, `risk >=`, `tcp.flags.syn == true`, `payload contains
  > login`. The whole thing is a hand-written parser, no eval, no
  > user-input regex."
- Click `Help`. Click one of the example filters.
  > "Each example is clickable — pops straight into the input."
- Clear the filter. Apply `protocol == DNS and risk >= 70`.
  > "Two operands, `and` binds tighter than `or` like real Wireshark.
  > Suspicious DNS queries surface."
- Click one suspicious DNS row.
  > "Three panes, classic Wireshark layout. Left: packet list. Bottom-left:
  > expandable protocol tree — Frame, Ethernet II, IPv4, UDP, DNS — with
  > each suspicious field highlighted. Bottom-right: 16-byte-per-row hex
  > viewer with ASCII gutter. The note at the top reminds the analyst this
  > is a simulated payload preview."
- Point at the correlation panel.
  > "Linked alerts, linked hosts, and a `Follow Stream →` link."

## 3:15 – Follow Stream (45s)

Click `Follow Stream →` on a suspicious packet.

- You land on `/flows/<flowId>`.
  > "Flow summary up top — source, destination, protocol, packet count,
  > bytes, risk. Then **Follow Stream** — a chat-style transcript with
  > client/server direction, sanitized payload previews, and a system
  > message at the end when a threshold is crossed."
- Scroll to the system message at the bottom.
  > "For a brute-force flow you'd see `Brute force threshold exceeded, alert
  > generated`. The system message is synthetic — it gives the analyst a
  > clear visual anchor for when the detection engine got involved."
- Point at the bucketed timeline.
  > "Per-10-second packet counts across the flow window."

## 4:00 – Ingest (60s)

Click `Import` in the sidebar.

- Click `Load Suricata sample`.
  > "Newline-delimited JSON — exactly what Suricata's EVE format emits.
  > DNS, HTTP, TLS, and an alert event."
- Click `Parse & import`. Then `Apply & open Packet Explorer`.
  > "Five hundred records max per batch. Bad IPs and bad ports get warned
  > and dropped — they don't kill the batch. Imported packets are tagged
  > `imported` + `suricata-import` so you can filter on them later."
- Back in the Packet Explorer, apply `tag contains suricata-import`.
  > "There they are. Same surface, same filters, same correlations as the
  > simulated data."

## 4:55 – Close (10s)

- Final line:
  > "Defensive only — no live capture, no PCAP support by design, no offensive
  > code. Threat-intel matches use reserved demo IPs and `.example` domains.
  > 114 tests, eight test files, all green on typecheck/lint/build. Code's
  > under `src/lib/` and `src/components/packets/` and `src/components/flows/`."

## Backup filters to demo if questioned

```
protocol == DNS                          → DNS subset
protocol == HTTPS and risk >= 60         → suspicious encrypted
ip.addr == 10.0.0.20                     → web-01 traffic
ip.addr == 45.83.12.91                   → known-bad source
tcp.flags.syn == true                    → SYN packets (scan-ish)
alert == true                            → packets that triggered alerts
direction == external_to_internal        → inbound only
payload contains login                   → mock credential-bearing
flow.id == <id>                          → exact conversation
```

## Backup commands

If the app is not running:

```bash
cd ~/soc-monitor
npm install
npm run dev
```

Tests:

```bash
npm test          # 114 tests across 10 files
npm run typecheck
npm run lint
npm run build
```
