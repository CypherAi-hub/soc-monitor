# Architecture

## Data flow

```
                ┌──────────────────────┐
                │  Seed (localStorage  │
                │  or "New Seed" btn)  │
                └──────────┬───────────┘
                           │
                           ▼
                ┌──────────────────────┐
                │  generateDataset()   │ ← src/lib/mockData.ts
                │  (deterministic)     │
                └──────────┬───────────┘
                           │
              ┌────────────┴────────────┐
              ▼                         ▼
  ┌──────────────────┐         ┌──────────────────┐
  │  NetworkEvent[]  │         │     Host[]       │
  └────────┬─────────┘         └────────┬─────────┘
           │                            │
           ▼                            │
  ┌──────────────────┐                  │
  │ evaluateAllRules │ ← src/lib/       │
  │   (7 rules)      │   detectionRules │
  └────────┬─────────┘                  │
           │                            │
           ▼                            │
  ┌──────────────────┐                  │
  │     Alert[]      │                  │
  └────────┬─────────┘                  │
           │                            │
           ▼                            │
  ┌──────────────────┐                  │
  │  status overlay  │ ← src/lib/       │
  │  (localStorage)  │   storage.ts     │
  └────────┬─────────┘                  │
           │                            │
           └─────────┬──────────────────┘
                     ▼
           ┌──────────────────┐
           │  buildSnapshot() │ ← src/lib/metrics.ts
           └────────┬─────────┘
                    │
                    ▼
           ┌──────────────────┐
           │   useSocState    │ ← src/lib/state.ts
           │  (single hook)   │
           └────────┬─────────┘
                    │
        ┌───────────┼───────────┬──────────┬──────────┐
        ▼           ▼           ▼          ▼          ▼
   Dashboard    Alerts      Events      Hosts      Rules
```

## Rendering layers

- **`useSocState`** is the single source of truth. Pages receive the full state
  object and pull what they need. Memoized so changing severity filters does not
  re-evaluate detection rules.
- **Detection** is a pure function over the event array. Identical input → identical
  output. Alert IDs are deterministic (`ruleId::source->dest@bucket`) so triage
  state survives re-evaluation.
- **Status overlay** is applied last so user actions (ack/resolve/false-positive)
  do not require regenerating the dataset. The base alert objects come from the
  detection engine; the overlay reads from `localStorage`.
- **Live mode** triggers a 12-second internal tick. Each tick re-evaluates
  with the same seed, so output is stable except where the relative-time
  formatter advances.

## Why no backend

This is a portfolio defensive-simulation app. A backend adds operational cost
(install, run, port conflicts) without changing what the project demonstrates.
The frontend code is structured so adding one is mechanical:

- Replace `generateDataset()` with `fetch("/api/events")`.
- Replace `evaluateAllRules()` with a server-side rules engine returning alerts.
- Replace `setAlertStatus()` with a `PATCH /api/alerts/:id/status`.

Nothing else needs to change. Components consume `useSocState` only.

## Why deterministic

Demos die when the data drifts. A seeded PRNG means:

- Tests can assert specific rule triggers without flakiness.
- A reviewer can hit `Refresh` and see exactly the same alerts.
- A reviewer can hit `New Seed` and see how the system behaves on different data.

## Folder map

| Folder                      | Purpose                                                |
| --------------------------- | ------------------------------------------------------ |
| `src/types/`                | Domain models (`Alert`, `NetworkEvent`, `Host`, etc.)  |
| `src/data/`                 | Static demo threat intel (safe lists)                  |
| `src/lib/`                  | All non-React logic — pure, unit-tested                |
| `src/components/layout/`    | Sidebar, TopBar, AppShell                              |
| `src/components/common/`    | Reusable primitives (badges, panels, search input)     |
| `src/components/charts/`    | Recharts wrappers                                      |
| `src/components/dashboard/` | DashboardPage                                          |
| `src/components/alerts/`    | AlertsPage + AlertDetailDrawer                         |
| `src/components/events/`    | EventsPage                                             |
| `src/components/hosts/`     | HostsPage                                              |
| `src/components/rules/`     | RulesPage                                              |
| `src/tests/`                | Vitest suites                                          |

## Test surface

- `detectionRules.test.ts` — every rule fires on its trigger, none fire on benign
  traffic, and alert IDs are stable across re-evaluation.
- `metrics.test.ts` — counters, top-N, totals, and snapshot composition.
- `mockData.test.ts` — generator is deterministic and emits enough variety for
  the rules engine to fire.
- `storage.test.ts` — localStorage round-trip for alert status and seed.
