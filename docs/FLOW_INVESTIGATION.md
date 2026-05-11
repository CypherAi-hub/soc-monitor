# Flow Investigation

A flow is a deterministic grouping of packets that share the same
`(source-ip, destination-ip, port-pair, protocol)` conversation, regardless of
direction. The flow id is computed once in `src/lib/packets.ts` (so reverse
packets land on the same flow) and re-used everywhere — `flow.id ==` filters,
follow-stream links, and dashboard panels all key on the same string.

Lives at `/flows` (list) and `/flows/:flowId` (detail).

## Building flows

`buildFlowsFromPackets(packets)` in [`src/lib/flows.ts`](../src/lib/flows.ts)
groups packets by `flowId` and aggregates:

- `startTime` = min packet timestamp
- `endTime` = max packet timestamp
- `sourceIp` / `destinationIp` / `sourcePort` / `destinationPort` from the
  first packet sorted by `packet.number` (so the "client side" stays stable)
- `protocol` = most common across the flow (ties broken deterministically)
- `packetCount`, `totalBytes` = sums
- `riskScore` = max risk in the flow
- `relatedAlertIds`, `relatedHostIds`, `tags` = sorted unions

## Top-N helpers

- `getTopConversations(flows, limit)` — sorted by packet count, then bytes.
- `getSuspiciousFlows(flows)` — risk ≥ 60 OR non-empty `relatedAlertIds`,
  sorted descending.
- `getFlowTimeline(flow, packets)` — packet count per 10-second bucket within
  the flow window. Falls back to a single bucket for flows under 10s.

## Follow Stream

The marquee feature. `buildStreamTranscript(flow, packets)` returns an ordered
`StreamMessage[]`:

- One message per packet, ordered by `packet.number`.
- `direction`:
  - `client_to_server` — packet originated at the flow's `sourceIp`.
  - `server_to_client` — packet originated at the flow's `destinationIp`.
  - `system` — synthetic terminator (see below).
- `summary` — `packet.info` if set, otherwise built from the layers.
- `payloadPreview` — `packet.payloadPreview` sanitized: any byte outside
  printable ASCII becomes `.`, capped at 120 chars.
- `suspicious` — true if `packet.riskScore >= 70` or any layer field has
  `suspicious: true`.

### System terminator

A trailing `system` message is inserted when one of these holds:

- The flow has any packet tagged `brute_force` / `auth_failure` and
  `packetCount >= 8`:
  > "Brute force threshold exceeded, alert generated"
- Otherwise, if `flow.riskScore >= 70` and `relatedAlertIds.length > 0`:
  > "Flow risk threshold exceeded, see related alert"

The system message id is `sys-<flow.id>` so duplicate inserts cannot occur.

### Renderer

`<FollowStream>` renders the transcript as a chat-style log:

- Client messages left-aligned with a `→` cue.
- Server messages right-aligned with a `←` cue.
- System messages centered with a `system` badge.
- Suspicious messages get a red-ish accent border.
- Two utility buttons:
  - **Copy transcript** — plain text via `navigator.clipboard.writeText`.
  - **Download .txt** — `flow-<id>.txt`.

All payload text passes through React text rendering — no HTML rendering, no
`dangerouslySetInnerHTML`.

## Sample transcript

For a brute-force flow against `vpn-01`:

```
client → server  TCP SYN to 22
server → client  TCP SYN/ACK
client → server  SSH protocol negotiation
client → server  Failed login attempt for mock user
client → server  Failed login attempt for mock user
…  (× 18 more)
system           Brute force threshold exceeded, alert generated
```

Real credentials are never reconstructed — payload previews are mock strings
seeded by event id.

## Flow detail page

`/flows/:flowId` shows:

1. Header with the flow id (mono, truncated), severity badge if any related
   alerts exist, and a "View in Packet Explorer" link to `/packets?filter=
   flow.id == <id>`.
2. `<FlowSummary>` — six key-fact cards plus the analyst summary line from
   `summarizeFlow`.
3. `<FollowStream>` — the transcript described above.
4. `<FlowTimeline>` — Recharts area chart of the per-bucket packet counts.
5. **Related alerts** — list with severity + title.
6. **Related hosts** — hostname + ip + role.
7. **Packets in this flow** — compact table.

## Empty cases

- Orphan `flowId` param → `<EmptyState title="Flow not found" />` with a back
  link.
- Flow with zero packets → empty transcript card; copy/download still work.
- Flow under 10 s → timeline shows a single-bucket fallback card.
