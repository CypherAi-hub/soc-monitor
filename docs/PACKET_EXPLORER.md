# Packet Explorer

A Wireshark-inspired three-pane investigation experience built into the SOC
Monitor app. Lives at `/packets`.

> **Defensive simulation only.** No live capture, no `libpcap`, no admin
> privileges. The packets you see are either deterministically generated from
> the simulated event stream or imported offline from JSON / Zeek / Suricata
> samples. See [`SAFETY_MODEL.md`](SAFETY_MODEL.md).

## Layout

```
┌────────────────────────────────────────────────────────────┐
│ Filter bar  │ Help │ Sample │ Export JSON │ Export CSV     │
├────────────────────────────────────────────────────────────┤
│  PacketList                                                │
│  No.  Time  Source        Destination     Proto  Len  Info │
│  …                                                         │
├──────────────────────────┬─────────────────────────────────┤
│  ProtocolTree            │  HexViewer                      │
│   ▾ Frame                │  0x0000  45 00 00 3c …  |E..< | │
│   ▾ Ethernet II          │  …                              │
│   ▾ IPv4                 │  PacketCorrelationPanel         │
│   ▾ TCP / DNS / HTTP     │   • Linked alerts               │
│                          │   • Linked hosts                │
│                          │   • Follow Stream →             │
└──────────────────────────┴─────────────────────────────────┘
```

## Filter language

A safe Wireshark-style display filter parser lives in
[`src/lib/packetFilters.ts`](../src/lib/packetFilters.ts). No `eval`,
no `new Function`, no user-input regex.

### Supported fields

| Field                | Operator(s)                       | Example                             |
|----------------------|-----------------------------------|-------------------------------------|
| `protocol`           | `==` `!=`                         | `protocol == DNS`                   |
| `ip.src`             | `==` `!=`                         | `ip.src == 10.0.0.20`               |
| `ip.dst`             | `==` `!=`                         | `ip.dst == 203.0.113.77`            |
| `ip.addr`            | `==` `!=`                         | `ip.addr == 10.0.0.20` (either side)|
| `tcp.port`           | `==` `!=` `>` `>=` `<` `<=`       | `tcp.port == 22`                    |
| `udp.port`           | `==` `!=` `>` `>=` `<` `<=`       | `udp.port == 53`                    |
| `port`               | `==` `!=` `>` `>=` `<` `<=`       | `port == 443` (either side)         |
| `risk`               | `==` `!=` `>` `>=` `<` `<=`       | `risk >= 70`                        |
| `length`             | `==` `!=` `>` `>=` `<` `<=`       | `length > 1000`                     |
| `alert`              | `== true` / `== false`            | `alert == true`                     |
| `tag`                | `contains`                        | `tag contains scan`                 |
| `payload`            | `contains`                        | `payload contains login`            |
| `dns.qry.name`       | `contains`                        | `dns.qry.name contains suspicious`  |
| `http.host`          | `contains`                        | `http.host contains example`        |
| `tcp.flags.syn` etc. | `== true` / `== false`            | `tcp.flags.syn == true`             |
| `direction`          | `==` `!=`                         | `direction == external_to_internal` |
| `flow.id`            | `==` `!=`                         | `flow.id == flow-x-y-22-54211-TCP`  |

### Logical combinators

`and` binds tighter than `or` (matches Wireshark). Parentheses are supported.

```
protocol == DNS and risk >= 70
ip.addr == 10.0.0.20 or ip.addr == 10.0.0.30
alert == true and (ip.src == 45.83.12.91 or ip.dst == 45.83.12.91)
```

### Free-text fallback

If the input does not parse as a structured filter (no operators, no known
field), it is treated as a lowercase substring search across each packet's
source/destination/protocol/info/tags/payload-preview text — see
`getPacketSearchText` in [`src/lib/packetFilters.ts`](../src/lib/packetFilters.ts).

### Errors

Filter errors render inline below the input — they never throw:

- `Unknown filter field: tcp.flagz.syn`
- `risk expects a number`
- `Unexpected operator '~=' near …`

## Selecting a packet

Click any row. The protocol tree (left/bottom) expands to the layers parsed
for that packet, and the hex/ASCII viewer (right/bottom) renders 16 bytes per
row. Suspicious fields (threat-intel matches, risky ports, large transfers)
get a warning style inside the protocol tree.

If no packet is selected, the explorer auto-selects the first row of the
filtered list.

## Hex viewer safety

`packet.rawHex` is generated deterministically from a non-cryptographic FNV-1a
hash so demos are reproducible. The hex is rendered as plain text inside a
`<pre>` — never via `dangerouslySetInnerHTML`. ASCII bytes outside `0x20–0x7E`
are replaced with `.`. A small `ⓘ Simulated payload preview` note sits above
the viewer so analysts cannot mistake the rendering for a true capture.

## Correlation panel

For the selected packet:

- **Linked alerts** — alerts whose source/destination IP overlaps and whose
  timestamp lands in the same 5-minute bucket. Each entry shows severity +
  title and links to the alert.
- **Linked hosts** — hosts whose `ip` matches either side of the packet.
- **Follow Stream →** opens `/flows/<flowId>` for the conversation this
  packet belongs to.
- **Quick filter buttons** narrow the explorer to packets that share the
  source IP, destination IP, or flow.

## Export

- **Export JSON** — `packets.json` containing the currently filtered set.
- **Export CSV** — `packets.csv` with `number, timestamp, sourceIp,
  destinationIp, protocol, length, riskScore, info, relatedAlertIds, tags`.

## Performance notes

- The list caps at 500 visible rows; narrow the filter when you see the "narrow
  the filter" hint at the top of the table.
- The bottom split renders only the selected packet's data — no virtualization
  needed.
- The whole state graph (events → alerts → packets → flows) is memoized in
  `useSocState`. Filter typing does not re-evaluate detection rules or
  re-build the packet array; it only re-runs the filter pass.
