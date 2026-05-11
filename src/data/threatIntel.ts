// Mock threat intelligence data — used for safe local detection demos only.
// All IPs are inside documentation/reserved ranges or scoped for demo. All
// domains use the reserved .example TLD so nothing here resolves.

export const SUSPICIOUS_EXTERNAL_IPS: string[] = [
  "45.83.12.91",
  "91.240.118.22",
  "185.220.101.44",
  "203.0.113.77",
  "198.51.100.23",
];

export const C2_DOMAINS_DEMO: string[] = [
  "update-checker-login.example",
  "cdn-cache-security.example",
  "telemetry-sync-demo.example",
  "suspicious-c2-demo.example",
];

export const SUSPICIOUS_DGA_PATTERN = /^[a-z0-9]{10,}\.example$/i;

export const RISKY_PORTS = new Set<number>([23, 445, 1433, 3306, 3389, 5985, 6667]);

export const COMMON_SAFE_PORTS = new Set<number>([80, 443, 53, 22, 25, 587, 993]);

export function isSuspiciousIp(ip: string): boolean {
  return SUSPICIOUS_EXTERNAL_IPS.includes(ip);
}

export function isSuspiciousDomain(domain: string | undefined): boolean {
  if (!domain) return false;
  if (C2_DOMAINS_DEMO.includes(domain)) return true;
  if (SUSPICIOUS_DGA_PATTERN.test(domain)) return true;
  return false;
}
