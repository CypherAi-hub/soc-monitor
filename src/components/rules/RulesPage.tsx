import { DETECTION_RULES, DEFAULT_THRESHOLDS } from "../../lib/detectionRules";
import { getAllUniqueTactics, getMitreForRule } from "../../lib/mitre";
import { Panel } from "../common/Panel";
import { SeverityBadge } from "../common/SeverityBadge";
import { MitreBadge } from "../common/MitreBadge";

export function RulesPage() {
  const tactics = getAllUniqueTactics();

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Detection Rules</h1>
        <p className="text-sm text-[--color-text-dim]">
          {DETECTION_RULES.length} rules enabled. All evaluations run locally against the simulated event stream.
        </p>
      </div>

      <Panel
        title="MITRE coverage"
        subtitle="Tactics represented across the enabled detection rules"
      >
        <ul className="flex flex-wrap gap-2">
          {tactics.map((tactic) => (
            <li key={tactic}>
              <span className="inline-flex items-center rounded border border-[--color-border] bg-[--color-panel-2] px-2 py-0.5 text-xs text-[--color-text]">
                {tactic}
              </span>
            </li>
          ))}
        </ul>
      </Panel>

      <Panel title="Thresholds" subtitle="Tunable in src/lib/detectionRules.ts">
        <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm md:grid-cols-3">
          <Threshold label="Port-scan unique ports" value={String(DEFAULT_THRESHOLDS.portScanUniquePorts)} />
          <Threshold label="Port-scan window" value={`${DEFAULT_THRESHOLDS.portScanWindowMs / 60000} min`} />
          <Threshold label="Brute-force failures" value={String(DEFAULT_THRESHOLDS.bruteForceFailures)} />
          <Threshold label="Brute-force window" value={`${DEFAULT_THRESHOLDS.bruteForceWindowMs / 60000} min`} />
          <Threshold label="Large transfer threshold" value={`${(DEFAULT_THRESHOLDS.largeTransferBytes / 1_000_000).toFixed(0)} MB`} />
          <Threshold label="Blocked-flood window" value={`${DEFAULT_THRESHOLDS.blockedConnectionsWindowMs / 60000} min`} />
        </dl>
      </Panel>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {DETECTION_RULES.map((rule) => {
          const techniques = getMitreForRule(rule.id);
          return (
            <Panel key={rule.id}>
              <div className="flex items-start justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={rule.severity} />
                    <span className="text-xs uppercase tracking-widest text-[--color-text-dim]">{rule.category}</span>
                  </div>
                  <h2 className="mt-2 text-sm font-semibold">{rule.name}</h2>
                  <div className="mono text-[10px] text-[--color-text-dim]">{rule.id}</div>
                </div>
              </div>
              <p className="mt-3 text-sm text-[--color-text]">{rule.description}</p>
              <div className="mt-3 rounded border border-[--color-border] bg-[--color-panel-2] p-3 text-xs text-[--color-text-dim]">
                <div className="font-semibold text-[--color-text]">Recommended action</div>
                <div className="mt-1">{rule.recommendedAction}</div>
              </div>
              {techniques.length > 0 && (
                <div className="mt-3">
                  <div className="text-[10px] font-semibold uppercase tracking-widest text-[--color-text-dim]">
                    MITRE ATT&amp;CK
                  </div>
                  <ul className="mt-2 space-y-2">
                    {techniques.map((technique) => (
                      <li key={technique.id} className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <MitreBadge technique={technique} />
                          <span className="text-[10px] uppercase tracking-widest text-[--color-text-dim]">
                            {technique.tactic}
                          </span>
                        </div>
                        <div className="text-xs text-[--color-text-dim]">{technique.rationale}</div>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </Panel>
          );
        })}
      </div>
    </div>
  );
}

function Threshold({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-[10px] uppercase tracking-widest text-[--color-text-dim]">{label}</dt>
      <dd className="mono text-[--color-text]">{value}</dd>
    </div>
  );
}
