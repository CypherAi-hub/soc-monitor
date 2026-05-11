# Safety Model

SOC Monitor is a **defensive simulation** portfolio project. Everything here
exists to demonstrate the shape of a real detection / investigation pipeline
without any of the surface that makes such a tool dangerous.

## What this app does

- Generates a deterministic stream of simulated network events from a seeded
  PRNG.
- Evaluates those events against a small rules engine (7 rules) and emits
  alerts with stable IDs.
- Renders the result through a SOC-style dashboard, alert/event/host pages, a
  Wireshark-style Packet Explorer, a Flows / Follow Stream view, and an
  offline import workflow.
- Persists analyst state (alert acknowledgements, imported packets, saved
  seed) in `localStorage`.

## What this app does NOT do

- **No live packet capture.** There is no `libpcap` dependency, no Node
  raw-socket call, no `pcap.js`. Browsers cannot capture traffic and the app
  does not try.
- **No promiscuous-mode interfaces.** Not even as a placeholder.
- **No network scanning.** No port probes, no host discovery, no nmap-style
  features. None of the code reaches outside the browser.
- **No external requests.** Every parser, generator, and analyzer runs in the
  browser tab. The dev server is local; the production build is a static
  bundle.
- **No credential extraction.** Payload previews are mock strings keyed by
  event id. Even when a `failed_login` event surfaces, the payload says
  "Failed login attempt for mock user" — there is no real credential anywhere
  in the codebase.
- **No exploit payloads.** Suspicious-payload events surface as severity
  signals only; the payload string is non-executable mock metadata.
- **No `eval`.** No `new Function()`. No `dangerouslySetInnerHTML`. No
  user-input regex construction. The filter parser is a hand-written
  tokenizer + recursive-descent parser.

## Threat intel is demo-only

Everything in [`src/data/threatIntel.ts`](../src/data/threatIntel.ts) is
intentionally non-routable / non-resolvable:

- IPs are inside **reserved documentation ranges** (`203.0.113.0/24`,
  `198.51.100.0/24`) or scoped demo lists.
- Domains use the **reserved `.example` TLD**, which by RFC 2606 will never
  resolve in any real DNS.

If a packet appears to "communicate with `suspicious-c2-demo.example`", that
is a label, not a network event. Nothing happens behind the scenes.

## Why no PCAP support

A real `pcap` import path would require either:

1. A native dependency to parse libpcap files in Node, which adds an attack
   surface the project does not need, or
2. A WebAssembly pcap parser, which is fine technically but encourages users
   to feed the tool real captured traffic — and the moment someone does that
   on a machine they don't own, the project's defensive posture is gone.

Both options trade off too much for a portfolio piece. The Zeek `conn.log`
and Suricata EVE JSON paths are strictly better for the same workflow:

- They contain the structured fields a SOC actually triages.
- They are routinely exported from existing IDS deployments.
- They contain no payload bytes, so importing them does not risk re-exposing
  sensitive captures.

## What we will never accept as a PR

- Adding a live capture path of any kind (browser, Node, native helper).
- Adding scanning, fingerprinting, or active probing of any external host.
- Adding `eval`, `Function`, or any dynamic-code surface.
- Importing user-provided text into a `<script>` or innerHTML render.
- Removing the threat-intel demo lists in favor of real IPs/domains.

## How to challenge the safety model

We welcome adversarial reviews. If you find a way to make this app:

- Touch the network beyond `localhost` static asset serving,
- Render user-supplied text as HTML,
- Execute user-supplied code through any code path,
- Surface real PII or real captured data,

…open an issue with a minimal reproduction. Treat it as a security finding,
not a feature request.

## Reviewer checklist

Before merging anything that touches packets, parsers, or filters, walk this
list:

- [ ] No `eval`, no `new Function`, no dynamic regex from user input.
- [ ] No `dangerouslySetInnerHTML`.
- [ ] No `fetch`, `XMLHttpRequest`, or WebSocket creation in the new code.
- [ ] No new native dependency in `package.json`.
- [ ] Any "raw payload" surface explicitly renders as plain text inside
      `<pre>` or React text nodes.
- [ ] Imports still reject malformed input as warnings, not exceptions.
- [ ] Threat-intel lists still use reserved IPs and `.example` domains only.
