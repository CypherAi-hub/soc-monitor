import { Panel } from "./common/Panel";

export function AboutPage() {
  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">About SOC Monitor</h1>
        <p className="text-sm text-[--color-text-dim]">
          A defensive simulation portfolio project — no live capture, no offensive tooling.
        </p>
      </div>

      <Panel title="What this is">
        <p className="text-sm leading-relaxed text-[--color-text]">
          SOC Monitor is a SOC/NOC-style network monitoring console that ingests a deterministic stream of
          simulated network events, evaluates them against a small set of detection rules, and surfaces the
          results as alerts you can triage in a familiar analyst workflow. The goal is to demonstrate the
          shape of a real lightweight detection pipeline without requiring packet capture, root privileges, or
          access to any production system.
        </p>
      </Panel>

      <Panel title="What this is not">
        <ul className="list-disc space-y-1 pl-5 text-sm text-[--color-text]">
          <li>It does not capture real network traffic from your machine.</li>
          <li>It does not contact any external services. All threat-intel matches use reserved demo IPs and the .example TLD.</li>
          <li>It does not implement any offensive capability — no scanning of public hosts, no exploit code, no credential theft.</li>
          <li>It is not a substitute for a real SIEM or production detection platform.</li>
        </ul>
      </Panel>

      <Panel title="How detection works">
        <p className="text-sm leading-relaxed text-[--color-text]">
          A seeded mock generator produces a baseline of normal traffic plus deliberate anomaly bursts (port scan,
          brute force, malware callback, large transfer, suspicious DNS, blocked-connection flood, unusual port).
          Seven deterministic rules in <span className="mono">src/lib/detectionRules.ts</span> evaluate the event
          set, group by source/destination/time bucket, and emit alerts with stable IDs so triage state survives
          re-evaluation. Status changes (acknowledge, resolve, false-positive, reopen) persist in localStorage.
        </p>
      </Panel>

      <Panel title="Tech">
        <ul className="list-disc space-y-1 pl-5 text-sm text-[--color-text]">
          <li>Vite + React 18 + TypeScript</li>
          <li>Tailwind CSS v4 for the dark SOC theme</li>
          <li>React Router for navigation</li>
          <li>Recharts for visualizations</li>
          <li>Vitest for unit tests on detection and metrics</li>
        </ul>
      </Panel>
    </div>
  );
}
