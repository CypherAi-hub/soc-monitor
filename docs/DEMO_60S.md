# 60-Second Demo Script

A tight one-minute walkthrough for recruiters or interviewers who want to see
the project in motion without the deep technical detail. Pair it with the
3-minute version ([`DEMO_SCRIPT.md`](DEMO_SCRIPT.md)) for follow-up.

## Pre-roll (do this once before recording)

1. Reset state: clear the browser's `localStorage` for this origin.
2. Hit `/` and confirm the dashboard's 12 metric cards are populated.
3. Bookmark `localhost:5173/` and `localhost:5173/packets` so you can jump
   between them without typing.

## The 60-second beat sheet

### 0:00 – 0:08 — Open on the dashboard

> "SOC Monitor — a browser-based SOC analyst console. Everything you see
> here is simulated, no live capture. Twelve metric cards across events,
> alerts, packets, and flows."

Hover over **Suspicious Flows** card briefly.

### 0:08 – 0:25 — Packet Explorer

Click `Packet Explorer` in the sidebar.

> "Wireshark-style 3-pane investigation. Filter language —"

Type into the filter bar:

```
protocol == DNS and risk >= 70
```

Hit Enter.

> "— same grammar as Wireshark. The parser is hand-written, no `eval`."

Click the top row.

> "Click any packet. Protocol tree expands; hex viewer renders 16 bytes per
> row with the simulated-payload safety note."

### 0:25 – 0:40 — Follow Stream

In the right pane, click `Follow Stream →`.

> "Follow Stream — a chat-style transcript of the conversation, client to
> server. Down at the bottom there's a synthetic system message because
> the detection engine tripped during this flow."

Scroll down so the system terminator is visible.

### 0:40 – 0:52 — MITRE ATT&CK + notes

Click `Detection Rules` in the sidebar.

> "Every detection rule is mapped to MITRE ATT&CK techniques. Click any
> badge to jump to attack.mitre.org. And every alert has a free-text case
> notes field that persists in localStorage."

### 0:52 – 1:00 — Close on impact

> "126 tests, TypeScript strict, 20 KB gzip initial bundle. Three layers:
> SOC dashboard, Wireshark investigation, and the production polish that
> makes it demo-ready. Defensive only — no scanning, no live capture, no
> offensive code anywhere."

## If you're recording it as a GIF

Use [Kap](https://getkap.co/), record the screen at 1440×900, 12 fps.
Capture sequence:

| Time | Action |
|------|--------|
| 0:00 | Dashboard loads |
| 0:03 | Click `Packet Explorer` |
| 0:06 | Filter input gets `protocol == DNS and risk >= 70` |
| 0:08 | Press Enter, list narrows |
| 0:10 | Click first packet row |
| 0:12 | Protocol tree visible, hex visible |
| 0:14 | Click `Follow Stream →` |
| 0:17 | Transcript visible, system message at bottom |

Hold the last frame for 2 seconds so the GIF loop has a still that tells
the story. Export as MP4, then `ffmpeg -i in.mp4 -vf "fps=12,scale=900:-1" demo.gif`.

## What to leave out at 60 seconds

These belong in the 3-minute version:

- Replay mode
- Ingest workflow
- The CSV/JSON export
- The host page drill-down
- The tests / typecheck / build numbers

Save the headline metrics ("126 tests passing", "20 KB gzip", "126 component
tests for the explorer alone") for the verbal close — they land better as
proof at the end than as setup at the start.
