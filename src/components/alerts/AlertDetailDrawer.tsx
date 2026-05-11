import { useEffect } from "react";
import { Link } from "react-router-dom";
import type { Alert, AlertStatus } from "../../types";
import { SeverityBadge } from "../common/SeverityBadge";
import { StatusBadge } from "../common/StatusBadge";
import { MitreBadge } from "../common/MitreBadge";
import { NotesPanel } from "../common/NotesPanel";
import { formatDateTime } from "../../lib/utils";
import { buildAlertFilterExpression } from "../../lib/packetCorrelation";
import { getMitreForAlert } from "../../lib/mitre";

interface Props {
  alert: Alert | null;
  onClose: () => void;
  onUpdate: (id: string, status: AlertStatus) => void;
}

export function AlertDetailDrawer({ alert, onClose, onUpdate }: Props) {
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") onClose();
    }
    if (alert) window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [alert, onClose]);

  if (!alert) return null;

  const mitreTechniques = getMitreForAlert(alert.ruleId);

  return (
    <div className="fixed inset-0 z-40 flex" role="dialog" aria-modal="true" aria-label="Alert details">
      <button
        type="button"
        aria-label="Close detail panel"
        onClick={onClose}
        className="flex-1 cursor-default bg-black/40 backdrop-blur-sm"
      />
      <div className="h-full w-full max-w-xl overflow-y-auto border-l border-[--color-border] bg-[--color-panel] p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <SeverityBadge severity={alert.severity} />
              <StatusBadge status={alert.status} />
            </div>
            <h2 className="mt-2 text-lg font-semibold">{alert.title}</h2>
            <div className="mt-1 text-xs text-[--color-text-dim] mono">
              {alert.ruleId} · {alert.category} · {formatDateTime(alert.timestamp)}
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="rounded border border-[--color-border] px-2 py-1 text-xs hover:border-[--color-accent] hover:text-[--color-accent]"
          >
            Close
          </button>
        </div>

        <p className="mt-4 text-sm leading-relaxed text-[--color-text]">{alert.description}</p>

        <div className="mt-5 grid grid-cols-2 gap-3 text-sm">
          <Field label="Source IP" value={alert.sourceIp ?? "—"} mono />
          <Field label="Destination IP" value={alert.destinationIp ?? "—"} mono />
          <Field label="Protocol" value={alert.protocol ?? "—"} />
          <Field label="Port" value={alert.port?.toString() ?? "—"} mono />
          <Field label="Risk Score" value={alert.riskScore.toString()} />
          <Field label="Events Linked" value={(alert.eventIds?.length ?? 0).toString()} />
        </div>

        <section className="mt-6">
          <h3 className="text-xs font-semibold uppercase tracking-widest text-[--color-text-dim]">Evidence</h3>
          <ul className="mt-2 space-y-1 text-sm">
            {alert.evidence.map((line, i) => (
              <li key={i} className="rounded border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 mono text-xs text-[--color-text]">
                {line}
              </li>
            ))}
          </ul>
        </section>

        <section className="mt-6">
          <h3 className="text-xs font-semibold uppercase tracking-widest text-[--color-text-dim]">Recommended Action</h3>
          <p className="mt-2 text-sm text-[--color-text]">{alert.recommendedAction}</p>
        </section>

        {mitreTechniques.length > 0 && (
          <section className="mt-6">
            <h3 className="text-xs font-semibold uppercase tracking-widest text-[--color-text-dim]">MITRE ATT&amp;CK</h3>
            <ul className="mt-2 space-y-2">
              {mitreTechniques.map((t) => (
                <li key={t.id} className="space-y-1">
                  <MitreBadge technique={t} />
                  <div className="text-xs text-[--color-text-dim]">{t.rationale}</div>
                </li>
              ))}
            </ul>
          </section>
        )}

        <section className="mt-6">
          <h3 className="text-xs font-semibold uppercase tracking-widest text-[--color-text-dim]">Packet Evidence</h3>
          <p className="mt-2 text-sm text-[--color-text-dim]">
            Investigate the packets that triggered this alert in the Wireshark-style explorer.
          </p>
          <Link
            to={`/packets?filter=${encodeURIComponent(buildAlertFilterExpression(alert))}`}
            className="mt-2 inline-block rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-xs text-[--color-accent] hover:border-[--color-accent]"
          >
            View related packets →
          </Link>
        </section>

        <NotesPanel kind="alert" refId={alert.id} />

        <div className="mt-6 flex items-center gap-2 border-t border-[--color-border] pt-4">
          <button
            type="button"
            onClick={() => onUpdate(alert.id, "acknowledged")}
            disabled={alert.status === "acknowledged"}
            className="rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-sm hover:border-amber-500 hover:text-amber-300 disabled:opacity-40"
          >
            Acknowledge
          </button>
          <button
            type="button"
            onClick={() => onUpdate(alert.id, "resolved")}
            disabled={alert.status === "resolved"}
            className="rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-sm hover:border-emerald-500 hover:text-emerald-300 disabled:opacity-40"
          >
            Resolve
          </button>
          <button
            type="button"
            onClick={() => onUpdate(alert.id, "false_positive")}
            disabled={alert.status === "false_positive"}
            className="rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-sm hover:border-slate-400 hover:text-slate-300 disabled:opacity-40"
          >
            Mark False Positive
          </button>
          <button
            type="button"
            onClick={() => onUpdate(alert.id, "open")}
            disabled={alert.status === "open"}
            className="ml-auto rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-sm text-[--color-text-dim] hover:border-[--color-accent] hover:text-[--color-accent] disabled:opacity-40"
          >
            Reopen
          </button>
        </div>
      </div>
    </div>
  );
}

function Field({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  return (
    <div>
      <div className="text-[10px] uppercase tracking-widest text-[--color-text-dim]">{label}</div>
      <div className={mono ? "mono text-[--color-text]" : "text-[--color-text]"}>{value}</div>
    </div>
  );
}
