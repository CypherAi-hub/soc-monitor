# Demo Script (3–5 minutes)

A walkthrough you can deliver in a portfolio review or interview screen-share.

## 0:00 – Set the stage (15s)

> "This is **SOC Monitor** — a SOC-style network monitoring console. It
> simulates network events, runs them through a detection engine, and gives
> an analyst a place to triage what comes out. The point of the project is to
> show how the parts of a real detection pipeline fit together — generator,
> rules engine, alerts, host inventory, dashboard — without needing live
> packet capture or a backend."

## 0:15 – Dashboard (60s)

Open the app. Stay on the Dashboard.

- Point at the **metric cards** along the top.
  > "Eight metric cards, severity-colored where it matters: critical
  > incidents in red, suspicious sources in amber, total events neutral."
- Point at **events over time**.
  > "Last 30 minutes of simulated traffic, bucketed."
- Point at **alerts by severity**.
  > "Distribution across the seven detection rules currently firing."
- Point at the **recent incidents** panel.
  > "A timeline of detection events. Each item shows the rule, source,
  > destination, and how long ago it fired."
- Point at the **analyst summary**.
  > "An auto-generated, deterministic summary an on-call analyst could lift
  > directly into a shift handoff."

## 1:15 – Alerts (90s)

Click `Alerts` in the sidebar.

- Filter severity to **critical**.
  > "These are the must-act alerts. The two on top are simulated malware
  > callbacks — internal hosts contacting IPs that match the demo threat
  > intel list."
- Click one row to open the detail drawer.
  > "Each alert carries an evidence trail — what we saw, when, and against
  > which threshold — plus a recommended action. This is the part that
  > matters in a real workflow: an analyst should not have to guess what to
  > do next."
- Click **Acknowledge**, close the drawer.
- Reload the page.
  > "Status persists in localStorage. In a real deployment that would be a
  > database; the contract from the UI's point of view is the same."

## 2:45 – Events (45s)

Click `Events`.

- Filter event type to `failed_login`. Raise the min-risk slider to ~50.
  > "These are the events that triggered the brute-force alert against
  > `vpn-01`. The `triggered` tag in the right column tells you which raw
  > events rolled up into which alert — the audit trail you'd need for any
  > post-incident review."

## 3:30 – Hosts (30s)

Click `Hosts`. Sort by **risk**.

- Point at the top host.
  > "Inventory with role, OS, open ports, last seen, owner. The host with
  > the highest active alert count surfaces on top, so an analyst doesn't
  > have to go hunting."

## 4:00 – Detection Rules (30s)

Click `Detection Rules`.

- Scroll once.
  > "Seven rules — port scan, brute force, suspicious DNS, large transfer,
  > simulated malware callback, unusual protocol, repeated blocked
  > connections. Each one's threshold is tunable, and each one has a unit
  > test that exercises both sides of the threshold so I can refactor
  > without losing detection coverage."

## 4:30 – Determinism + close (30s)

Click `New Seed` in the top bar.

- The whole dataset and the alerts shift.
  > "The data generator is seeded, so the same seed produces the same
  > events and the same alerts. That makes the project demo-reliable and
  > the detection rules genuinely testable."

- Final line:
  > "Defensive simulation only — no live capture, no offensive code, no
  > external calls. The threat-intel matches use reserved demo IPs and the
  > .example TLD. Code's in `src/lib/` if you want to look at the rules."

## Backup commands

If the app is not running:

```bash
cd ~/soc-monitor
npm install
npm run dev
```

Tests:

```bash
npm test
```
