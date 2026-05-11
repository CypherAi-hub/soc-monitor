export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type AlertStatus = "open" | "acknowledged" | "resolved" | "false_positive";

export type Protocol = "TCP" | "UDP" | "ICMP" | "DNS" | "HTTP" | "HTTPS" | "SSH" | "RDP" | "SMB";

export type EventType =
  | "connection_attempt"
  | "dns_query"
  | "http_request"
  | "tls_connection"
  | "port_scan"
  | "failed_login"
  | "suspicious_payload"
  | "data_transfer"
  | "malware_callback_simulated"
  | "brute_force_attempt"
  | "unusual_protocol"
  | "blocked_connection";

export type HostRole =
  | "workstation"
  | "server"
  | "database"
  | "domain_controller"
  | "web_server"
  | "firewall"
  | "router"
  | "vpn_gateway"
  | "file_server";

export type HostStatus = "online" | "offline" | "degraded" | "unknown";

export interface NetworkEvent {
  id: string;
  timestamp: string;
  sourceIp: string;
  destinationIp: string;
  protocol: Protocol;
  port?: number;
  bytes: number;
  packets: number;
  eventType: EventType;
  riskScore: number;
  tags: string[];
  host?: string;
  userAgent?: string;
  geo?: string;
  domain?: string;
}

export interface Alert {
  id: string;
  timestamp: string;
  title: string;
  description: string;
  severity: Severity;
  status: AlertStatus;
  sourceIp?: string;
  destinationIp?: string;
  protocol?: Protocol;
  port?: number;
  ruleId: string;
  category: string;
  riskScore: number;
  evidence: string[];
  recommendedAction: string;
  eventIds?: string[];
}

export interface Host {
  id: string;
  hostname: string;
  ip: string;
  mac: string;
  role: HostRole;
  os: string;
  status: HostStatus;
  lastSeen: string;
  openPorts: number[];
  riskScore: number;
  activeAlerts: number;
  owner: string;
}

export interface DetectionRule {
  id: string;
  name: string;
  description: string;
  severity: Severity;
  category: string;
  recommendedAction: string;
  evaluate: (events: NetworkEvent[], context?: RuleContext) => Alert[];
}

export interface RuleContext {
  hosts?: Host[];
  now?: Date;
}

export interface MetricsSnapshot {
  totalEvents: number;
  totalAlerts: number;
  openAlerts: number;
  acknowledgedAlerts: number;
  resolvedAlerts: number;
  criticalAlerts: number;
  highAlerts: number;
  mediumAlerts: number;
  lowAlerts: number;
  monitoredHosts: number;
  suspiciousSources: number;
  averageRiskScore: number;
  totalBytes: number;
  rulesEnabled: number;
  lastUpdated: string;
}

export interface IncidentTimelineItem {
  id: string;
  timestamp: string;
  kind: "alert_created" | "alert_acknowledged" | "alert_resolved" | "rule_triggered" | "host_risk_changed" | "data_transfer_observed";
  title: string;
  detail: string;
  severity?: Severity;
  refId?: string;
}
