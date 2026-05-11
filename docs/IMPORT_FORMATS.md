# Import Formats

The Ingest page (`/ingest`) accepts three offline formats plus a one-click
demo scenario. Parsing happens entirely in the browser — no network calls,
no native dependencies, no `eval`. All parsers live in
[`src/lib/packetImport.ts`](../src/lib/packetImport.ts).

> **PCAP is intentionally not supported.** Browser-side `libpcap` would
> require a native dependency, and the project deliberately avoids that
> surface. Use Zeek conn.log or Suricata EVE JSON instead — those are the
> exact artifacts you would feed to a SOC anyway.

## Universal validation

Before any record is accepted, the batch must pass:

- **Shape** — must be a JSON array, a newline-delimited stream, or
  tab-separated rows depending on the parser.
- **Size** — max **500 records per batch**. Anything larger rejects with
  `Import too large: N records (max 500)`.
- **IP** — `/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/` and each octet 0–255.
  Malformed IPs drop the record into `warnings`; the rest of the batch still
  succeeds.
- **Port** — integer 0–65535 if present; otherwise drop + warn.
- **Length** — clamped to 0..1_500_000 (1.5 MB / packet). Beyond clamp: a
  `length-clamped` tag is added so the UI can flag it.
- **Risk score** — clamped 0..100.
- **Timestamps** — missing → `new Date().toISOString()`.
- **IDs** — missing → `imp-<sourceTag>-<idx>-<fnv1a>` (deterministic; calling
  the parser twice on the same input yields the same id).
- **Tags** — every imported record gets `imported` plus the source tag.

The top-level result shape is:

```ts
{
  ok: boolean;          // false only on whole-batch failure (parse error,
                        // too large, fundamentally bad shape).
  packets: PacketRecord[];
  events: NetworkEvent[];
  source: ImportSource; // "json-import" | "zeek-import" | "suricata-import" | "scenario"
  errors: string[];
  warnings: string[];
}
```

Per-record problems are warnings, never thrown.

## 1. JSON packets

A JSON array of objects with at least `sourceIp`, `destinationIp`,
`protocol`, `length`, and `timestamp`. Everything else is optional and gets
sensible defaults. Tagged `imported` + `json-import`.

Build a representative sample with `buildPacketImportSample()`. It returns 5
records covering DNS / HTTPS / TCP SYN / failed SSH login / large transfer.

Minimal example:

```json
[
  {
    "sourceIp": "10.0.1.45",
    "destinationIp": "1.1.1.1",
    "protocol": "DNS",
    "destinationPort": 53,
    "length": 84,
    "timestamp": "2026-05-11T10:00:00Z",
    "info": "DNS query github.com"
  }
]
```

## 2. Zeek `conn.log`

Tab-separated. Lines starting with `#` are ignored (including the
`#fields …` header). Each accepted row produces one PacketRecord.

Expected columns, in order:

```
ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes conn_state
```

Notes:

- `ts` is unix seconds (with optional fractional part); the parser converts to
  ISO automatically.
- `service` and `conn_state` are folded into the `info` line, e.g.
  `"TCP 10.0.0.20:54211 → 203.0.113.77:22 (ssh, SF) — imported via Zeek"`.
- Tagged `imported` + `zeek-import`.

Build a sample with `buildZeekConnSample()`.

## 3. Suricata EVE JSON

Newline-delimited JSON. Each line may include `timestamp`, `event_type`,
`src_ip`, `src_port`, `dest_ip`, `dest_port`, `proto`, `alert.signature`,
`alert.severity`, `dns.rrname`, `http.hostname`, `http.url`, `tls.sni`.

Event-type → output mapping:

| `event_type` | PacketRecord protocol | Also emits a `NetworkEvent`? |
|--------------|------------------------|-------------------------------|
| `dns`        | DNS                    | no                            |
| `http`       | HTTP                   | no                            |
| `tls`        | TLS                    | no                            |
| `flow`       | (proto from `proto`)   | no                            |
| `alert`      | (proto from `proto`)   | **yes** — type `suspicious_payload` |

Suricata `alert.severity` → packet risk score:

| severity | risk |
|----------|------|
| 1        | 90   |
| 2        | 70   |
| 3        | 50   |
| 4        | 30   |
| other    | 20   |

Tagged `imported` + `suricata-import`. Build a sample with
`buildSuricataEveSample()`.

## 4. Demo scenario

The "Demo scenario" button calls `buildPacketImportSample()` then
`parsePacketJson` and rewrites the source/tag to `scenario`. Used for the
demo script — one click loads a believable mix of activity into the
investigation surfaces.

## Persistence

Imported packets and any synthesized events persist in `localStorage`:

- `soc-monitor:imported-packets:v1`
- `soc-monitor:imported-events:v1`

`useSocState.importPackets(packets, events)` appends; `clearImported()`
wipes both keys. The Ingest page shows current counts above the dropzone:

> "Currently 12 imported packets and 3 imported events stored in your browser."

## File upload safety

The Ingest page accepts file drops or file-picker selection but enforces a
**5 MB ceiling** before calling `FileReader.readAsText`. The file extension
sets the format heuristic:

| Extension                | Format         |
|--------------------------|----------------|
| `.eve` / `.ndjson` / `eve.json` | Suricata |
| `.log` / `.tsv`          | Zeek           |
| `.json`                  | JSON packets   |
| anything else            | keep current   |

Binary files (e.g. a `.pcap`) will pass the `readAsText` step and produce
garbage text — the parsers reject it with a friendly error. The page never
tries to validate by MIME type.
