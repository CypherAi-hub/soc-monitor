// MITRE ATT&CK technique mapping for the SOC Monitor detection rules.
// Maps each rule id to one or more ATT&CK techniques. URLs link to the
// public MITRE ATT&CK knowledge base.
//
// This is reference data only — no MITRE API call is ever made.

export interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
  url: string;
  rationale: string;
}

export const MITRE_BY_RULE: Record<string, MitreTechnique[]> = {
  "RULE-001-PORT-SCAN": [
    {
      id: "T1046",
      name: "Network Service Discovery",
      tactic: "Discovery",
      url: "https://attack.mitre.org/techniques/T1046/",
      rationale: "Sweeping multiple TCP ports on a single host to enumerate listening services.",
    },
  ],
  "RULE-002-BRUTE-FORCE": [
    {
      id: "T1110",
      name: "Brute Force",
      tactic: "Credential Access",
      url: "https://attack.mitre.org/techniques/T1110/",
      rationale: "Repeated authentication failures from a single source against one service.",
    },
    {
      id: "T1110.001",
      name: "Password Guessing",
      tactic: "Credential Access",
      url: "https://attack.mitre.org/techniques/T1110/001/",
      rationale: "Specific sub-technique when guesses are sequential against a single account.",
    },
  ],
  "RULE-003-SUSPICIOUS-DNS": [
    {
      id: "T1071.004",
      name: "Application Layer Protocol: DNS",
      tactic: "Command and Control",
      url: "https://attack.mitre.org/techniques/T1071/004/",
      rationale: "Beaconing or data exfiltration over DNS to attacker-controlled domains.",
    },
    {
      id: "T1568.002",
      name: "Domain Generation Algorithms",
      tactic: "Command and Control",
      url: "https://attack.mitre.org/techniques/T1568/002/",
      rationale: "Long random-looking domains consistent with DGA-style C2.",
    },
  ],
  "RULE-004-LARGE-TRANSFER": [
    {
      id: "T1041",
      name: "Exfiltration Over C2 Channel",
      tactic: "Exfiltration",
      url: "https://attack.mitre.org/techniques/T1041/",
      rationale: "Large outbound transfer from an internal host to an external destination.",
    },
  ],
  "RULE-005-MALWARE-CALLBACK": [
    {
      id: "T1071",
      name: "Application Layer Protocol",
      tactic: "Command and Control",
      url: "https://attack.mitre.org/techniques/T1071/",
      rationale: "Internal host contacting an IP on the threat-intel list — textbook C2 callback.",
    },
    {
      id: "T1573",
      name: "Encrypted Channel",
      tactic: "Command and Control",
      url: "https://attack.mitre.org/techniques/T1573/",
      rationale: "C2 over HTTPS/TLS encrypts the payload to evade content inspection.",
    },
  ],
  "RULE-006-UNUSUAL-PORT": [
    {
      id: "T1571",
      name: "Non-Standard Port",
      tactic: "Command and Control",
      url: "https://attack.mitre.org/techniques/T1571/",
      rationale: "Traffic on risky/legacy ports (Telnet, SMB, RDP, WinRM) often indicates policy violation or lateral movement.",
    },
  ],
  "RULE-007-BLOCKED-FLOOD": [
    {
      id: "T1595",
      name: "Active Scanning",
      tactic: "Reconnaissance",
      url: "https://attack.mitre.org/techniques/T1595/",
      rationale: "Many blocked attempts from one source typically indicate probing or reconnaissance.",
    },
  ],
};

export function getMitreForRule(ruleId: string): MitreTechnique[] {
  return MITRE_BY_RULE[ruleId] ?? [];
}

export function getMitreForAlert(alertRuleId: string): MitreTechnique[] {
  return getMitreForRule(alertRuleId);
}

export function getAllUniqueTactics(): string[] {
  const set = new Set<string>();
  for (const techniques of Object.values(MITRE_BY_RULE)) {
    for (const t of techniques) set.add(t.tactic);
  }
  return [...set].sort();
}
