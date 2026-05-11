# Case Study — SOC Monitor

> A SOC-style network monitoring + investigation platform with a Wireshark-inspired
> packet investigation layer, MITRE ATT&CK mapping, replay mode, and analyst
> case notes. Built solo as a portfolio piece.

![Packet Explorer](img/02-packet-explorer.png)

## The problem I wanted to solve

Most "cybersecurity portfolio dashboard" projects stop at fake alerts and a few
charts. They prove the candidate can wire a UI together, but they don't prove
the candidate understands what an analyst's day actually looks like — the drill
from a high-level alert into the raw packet evidence, the conversation
reconstruction, the case notes that get added during triage, the deep links
that let the analyst jump from "this alert is suspicious" to "show me every
packet involved" without losing context.

I wanted to build the smallest project that demonstrates the full shape of
that workflow, end to end, with no live capture and no offensive code — so
the project is safe to share publicly, safe to demo, and safe to leave
running on a recruiter's laptop.

## What I built

A 100% client-side React app that:

1. **Generates a deterministic stream of simulated network events** from a
   seeded PRNG so demos are reproducible — same seed, same alerts, same
   packets, every time.
2. **Evaluates events against a 7-rule detection engine** with stable alert
   IDs that survive re-evaluation (so analyst triage state — ack / resolve /
   false-positive — actually persists).
3. **Surfaces the results through a SOC dashboard** — 12 metric cards,
   events-over-time, alerts-by-severity, top suspicious flows, deterministic
   auto-generated analyst summary.
4. **Provides a Wireshark-style 3-pane packet investigation layer** with a
   hand-written display filter language (no `eval`), expandable protocol
   tree, and 16-byte-per-row hex viewer.
5. **Reconstructs conversations as flows** with a Follow-Stream chat-style
   transcript including a synthetic system terminator when a detection
   threshold trips inside the conversation.
6. **Imports offline samples** in JSON / Zeek conn.log / Suricata EVE JSON
   formats. PCAP is intentionally not supported — see the safety model.
7. **Maps every detection rule to MITRE ATT&CK techniques** with click-through
   to attack.mitre.org.
8. **Lets the analyst attach free-text case notes** to any alert or flow,
   persisted in `localStorage`.
9. **Replays the simulated timeline** — a scrubbable playhead filters every
   surface to "what was visible at this moment."

![Dashboard](img/01-dashboard.png)

## Architectural choices and why

### Single source of truth: `useSocState`

Everything — events, alerts, packets, flows, metrics, replay state, imported
data, alert status overlay — flows through one hook. Pages receive `state`
as a prop. This made it trivial to add the replay-mode filter (one hook
returns either the full data or the playhead-filtered subset) and to keep
pages free of cross-cutting state management.

### Deterministic everything

A seeded PRNG (mulberry32) drives the event generator. Detection rules
produce stable alert IDs derived from `(ruleId, source, dest, time-bucket)`.
The packet generator's flow IDs are computed once and reused so reverse-
direction packets land on the same conversation. This means:

- Demos don't drift.
- Tests can assert specific rule triggers without flake.
- A reviewer who hits "New Seed" sees how the system behaves on different
  data without any change in code.

### Pure logic, React-free

Every detection rule, packet generator, filter parser, flow aggregator, and
import parser lives under `src/lib/` with zero React imports. They're unit-
tested in isolation. The UI consumes them through `useSocState`. This is the
boundary that lets the project have **111 logic tests + 12 component tests**
without any of them being slow or flaky.

### Safe by construction

The display filter language is a hand-written tokenizer + recursive-descent
parser. Zero `eval`, zero `new Function`, zero user-input regex. There's a
test that opens the filter source file and asserts both substrings are
absent. The hex viewer renders inside `<pre>` only — never via
`dangerouslySetInnerHTML`. Threat-intel matches use reserved documentation
IPs and the `.example` TLD so nothing here resolves or attacks anything. See
[`SAFETY_MODEL.md`](SAFETY_MODEL.md).

### Code-split routes

Initial bundle is **20 KB gzip** (67 KB raw). Recharts and React+Router live
in separate vendor chunks that cache forever. Each route page is 3–14 KB
gzip and lazy-loads on first navigation.

## What it taught me

- **State overlay over derived data is the right pattern when a user can
  edit derived results.** Alert status changes don't mutate the detection
  output — they overlay it. This made the code that needed to handle both
  "the rules just ran" and "the analyst clicked Acknowledge" significantly
  simpler than a mutation-based approach.
- **Deterministic mock data is dramatically easier to demo than realistic
  random data.** The "realistic" temptation costs you reproducibility.
- **A hand-written parser was faster to write and debug than reaching for a
  parser combinator library.** It also passes the security review (no
  dependencies, no `eval`).
- **Component tests for visual surfaces add the most value when they assert
  on user flows, not on pixel layout.** The 12 PacketExplorer tests cover
  filter typing, row selection, and error states. They don't try to assert
  styling.

## Tech stack

- Vite + React 18 + TypeScript (strict)
- Tailwind CSS v4 (CSS-first config)
- React Router v6 (route-level `React.lazy`)
- Recharts (vendor-chunked)
- Vitest + @testing-library/react (126 tests across 11 files)
- ESLint v9 (flat config)
- Playwright (screenshot capture only — not in the test pipeline)

## Verification

| Check | Result |
|---|---|
| `npm run typecheck` | ✅ clean |
| `npm test` | ✅ 126/126 |
| `npm run lint` | ✅ 0 errors / 0 warnings |
| `npm run build` | ✅ initial bundle 20 KB gzip |
| Fresh-clone reproducibility | ✅ `rm -rf node_modules && npm ci` builds clean |

## What I deliberately did not build

- **Live packet capture.** The whole point of the safety model is that this
  is a defensive demo. Adding a real capture layer would break that.
- **Backend persistence.** The state machine is structured so adding one is
  mechanical (replace `generateDataset` with `fetch("/api/events")`) but
  keeping the project static makes it free to host and cheap to demo.
- **PCAP import.** Either it would require a native dependency (added
  attack surface) or a WebAssembly parser (encourages users to feed real
  captured traffic through the tool, which breaks the safety story). The
  Zeek and Suricata text imports cover the same workflow safely.

## Links

- **README:** [`../README.md`](../README.md)
- **Architecture diagram:** [`ARCHITECTURE.md`](ARCHITECTURE.md)
- **Detection rules:** [`DETECTION_RULES.md`](DETECTION_RULES.md)
- **Packet Explorer:** [`PACKET_EXPLORER.md`](PACKET_EXPLORER.md)
- **Flow investigation:** [`FLOW_INVESTIGATION.md`](FLOW_INVESTIGATION.md)
- **Import formats:** [`IMPORT_FORMATS.md`](IMPORT_FORMATS.md)
- **Safety model:** [`SAFETY_MODEL.md`](SAFETY_MODEL.md)
- **Demo scripts:** [`DEMO_60S.md`](DEMO_60S.md) (one-minute) · [`DEMO_SCRIPT.md`](DEMO_SCRIPT.md) (three-minute technical)
- **Deployment:** [`DEPLOYMENT.md`](DEPLOYMENT.md)
