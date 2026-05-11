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

// ─── Packet Investigation Layer ──────────────────────────────────────────────
// Wireshark-inspired packet domain. All values are simulated or imported from
// offline Zeek/Suricata-style logs. There is no live capture anywhere.

export type PacketProtocol =
  | "ETH"
  | "ARP"
  | "IP"
  | "ICMP"
  | "TCP"
  | "UDP"
  | "DNS"
  | "HTTP"
  | "HTTPS"
  | "TLS"
  | "SSH"
  | "RDP"
  | "SMB"
  | "UNKNOWN";

export type PacketDirection =
  | "internal_to_internal"
  | "internal_to_external"
  | "external_to_internal"
  | "external_to_external";

export interface TcpFlags {
  syn?: boolean;
  ack?: boolean;
  fin?: boolean;
  rst?: boolean;
  psh?: boolean;
  urg?: boolean;
}

export interface ProtocolLayerField {
  key: string;
  label: string;
  value: string | number | boolean;
  suspicious?: boolean;
}

export interface ProtocolLayer {
  name: string;
  summary: string;
  fields: ProtocolLayerField[];
}

export interface PacketRecord {
  id: string;
  number: number;
  timestamp: string;
  sourceIp: string;
  destinationIp: string;
  sourcePort?: number;
  destinationPort?: number;
  protocol: PacketProtocol;
  length: number;
  direction: PacketDirection;
  tcpFlags?: TcpFlags;
  layers: ProtocolLayer[];
  payloadPreview?: string;
  rawHex?: string;
  asciiPreview?: string;
  riskScore: number;
  eventId?: string;
  relatedAlertIds: string[];
  relatedHostIds: string[];
  flowId: string;
  tags: string[];
  notes?: string;
  info?: string;
}

export interface FlowRecord {
  id: string;
  startTime: string;
  endTime: string;
  sourceIp: string;
  destinationIp: string;
  sourcePort?: number;
  destinationPort?: number;
  protocol: PacketProtocol;
  packetCount: number;
  totalBytes: number;
  riskScore: number;
  relatedAlertIds: string[];
  relatedHostIds: string[];
  tags: string[];
}

export interface StreamMessage {
  id: string;
  timestamp: string;
  direction: "client_to_server" | "server_to_client" | "system";
  protocol: PacketProtocol;
  sourceIp: string;
  destinationIp: string;
  sourcePort?: number;
  destinationPort?: number;
  summary: string;
  payloadPreview?: string;
  suspicious?: boolean;
}

export type ImportSource = "json-import" | "zeek-import" | "suricata-import" | "scenario";

export interface ImportResult {
  ok: boolean;
  packets: PacketRecord[];
  events: NetworkEvent[];
  source: ImportSource;
  errors: string[];
  warnings: string[];
}
