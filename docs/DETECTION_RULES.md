# Detection Rules

All rules live in [`src/lib/detectionRules.ts`](../src/lib/detectionRules.ts).
Each rule is a pure function: `(events) → Alert[]`. Alerts have stable IDs
derived from `(ruleId, source, destination, time-bucket)` so triage state is
preserved across re-evaluation.

Thresholds are defined in `DEFAULT_THRESHOLDS` and surfaced in the Rules page.

## RULE-001-PORT-SCAN — Possible Port Scan Detected

- **Severity:** high (escalates to critical at ≥30 distinct ports)
- **Category:** Reconnaissance
- **Trigger:** A single source IP attempts `connection_attempt` events on
  **≥ 15 distinct destination ports** of a single destination host within a
  **5-minute** window.
- **Why:** Scans are recon precursors to exploitation. Counting distinct ports
  per `(src, dst)` over a tight window catches the pattern while ignoring noisy
  but normal multi-port chatter.
- **Recommended action:** Review firewall logs for the source IP, validate
  whether the target should be externally reachable, consider a temporary block.

## RULE-002-BRUTE-FORCE — Brute Force Login Pattern

- **Severity:** high (escalates to critical at ≥20 failures)
- **Category:** Credential Access
- **Trigger:** **≥ 8 `failed_login` events** from one source against one
  destination within **5 minutes**.
- **Why:** Repeated auth failures from a single source against one service is the
  load-bearing pattern for password-spray and brute-force attempts. Bucketing
  by `(src, dst, window)` avoids cross-source false positives.
- **Recommended action:** Check authentication logs, lock or rotate
  credentials if confirmed, add a temporary source-IP block.

## RULE-003-SUSPICIOUS-DNS — Suspicious DNS Query

- **Severity:** medium (high if the domain matches the demo intel list)
- **Category:** Command and Control
- **Trigger:** A `dns_query` event whose domain matches the demo C2 list **or**
  matches the DGA pattern `^[a-z0-9]{10,}\.example$`.
- **Why:** Beaconing malware often resolves algorithmically generated domains;
  IOC-list matches are a classic high-confidence signal.
- **Recommended action:** Review DNS query logs and endpoint telemetry,
  isolate the host if a callback pattern is confirmed.

## RULE-004-LARGE-TRANSFER — Large Outbound Data Transfer

- **Severity:** high (critical when bytes > 500 MB)
- **Category:** Exfiltration
- **Trigger:** A single `data_transfer` event whose `bytes` exceed
  **100 MB**.
- **Why:** Bulk outbound transfers from internal hosts to external destinations
  are the textbook exfiltration footprint.
- **Recommended action:** Confirm the transfer was expected, identify the
  user/process, block the destination if unauthorized.

## RULE-005-MALWARE-CALLBACK — Simulated Malware Callback

- **Severity:** critical
- **Category:** Command and Control
- **Trigger:** Any event whose destination IP matches the demo threat intel
  list.
- **Why:** A direct IOC match is the highest-confidence detection signal in the
  catalog and warrants immediate triage.
- **Recommended action:** Isolate the host, capture forensics, rotate any
  credentials it held.

## RULE-006-UNUSUAL-PORT — Unusual Protocol Activity

- **Severity:** medium
- **Category:** Policy Violation
- **Trigger:** Traffic on a port from the risky-port set
  (`23, 445, 1433, 3306, 3389, 5985, 6667`) excluding events already flagged as
  `blocked_connection` (those are caught by RULE-007).
- **Why:** These ports are commonly abused (Telnet, SMB, MSSQL, MySQL, RDP,
  WinRM, IRC) and rarely justified on modern internal networks.
- **Recommended action:** Confirm whether the port should be in use, review
  firewall posture, disable legacy services.

## RULE-007-BLOCKED-FLOOD — Repeated Blocked Connections

- **Severity:** medium (high at ≥18 blocks)
- **Category:** Network Abuse
- **Trigger:** **≥ 8 `blocked_connection` events** from one source IP within a
  **10-minute** window.
- **Why:** Many blocked connections from a single source typically indicates
  probing or a noisy adversary that has not yet found a way in.
- **Recommended action:** Check the source IP reputation, extend the block
  duration, document the pattern.

## Tuning

All thresholds live in `DEFAULT_THRESHOLDS` in `src/lib/detectionRules.ts`.
Adjust there and rerun `npm test` — the test suite has cases that exercise both
sides of every threshold, so accidental disabling of a rule will surface as a
failing test.
