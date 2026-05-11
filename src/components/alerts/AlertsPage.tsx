import { useMemo, useState } from "react";
import type { Alert, AlertStatus, Severity } from "../../types";
import type { SocStateValue } from "../../lib/state";
import { Panel } from "../common/Panel";
import { SeverityBadge } from "../common/SeverityBadge";
import { StatusBadge } from "../common/StatusBadge";
import { SearchInput } from "../common/SearchInput";
import { EmptyState } from "../common/EmptyState";
import { downloadFile, formatRelative, severityWeight, toCsv } from "../../lib/utils";
import { AlertDetailDrawer } from "./AlertDetailDrawer";

const SEV_OPTIONS: Array<Severity | "all"> = ["all", "critical", "high", "medium", "low", "info"];
const STATUS_OPTIONS: Array<AlertStatus | "all"> = ["all", "open", "acknowledged", "resolved", "false_positive"];

interface Props {
  state: SocStateValue;
}

export function AlertsPage({ state }: Props) {
  const { alerts, updateAlertStatus } = state;
  const [query, setQuery] = useState("");
  const [sev, setSev] = useState<Severity | "all">("all");
  const [status, setStatus] = useState<AlertStatus | "all">("all");
  const [sortBy, setSortBy] = useState<"newest" | "severity" | "risk">("newest");
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    let rows = alerts.filter((a) => {
      if (sev !== "all" && a.severity !== sev) return false;
      if (status !== "all" && a.status !== status) return false;
      if (!q) return true;
      const haystack = [
        a.title,
        a.description,
        a.ruleId,
        a.category,
        a.sourceIp,
        a.destinationIp,
        a.protocol,
        String(a.port ?? ""),
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });
    if (sortBy === "newest") {
      rows = rows.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
    } else if (sortBy === "severity") {
      rows = rows.sort((a, b) => severityWeight(b.severity) - severityWeight(a.severity));
    } else {
      rows = rows.sort((a, b) => b.riskScore - a.riskScore);
    }
    return rows;
  }, [alerts, query, sev, status, sortBy]);

  const selected = useMemo(
    () => filtered.find((a) => a.id === selectedId) ?? alerts.find((a) => a.id === selectedId) ?? null,
    [filtered, alerts, selectedId]
  );

  const exportJson = () => {
    downloadFile("alerts.json", JSON.stringify(filtered, null, 2), "application/json");
  };
  const exportCsv = () => {
    const rows = filtered.map((a) => ({
      id: a.id,
      timestamp: a.timestamp,
      severity: a.severity,
      status: a.status,
      title: a.title,
      ruleId: a.ruleId,
      category: a.category,
      sourceIp: a.sourceIp,
      destinationIp: a.destinationIp,
      protocol: a.protocol,
      port: a.port,
      riskScore: a.riskScore,
    }));
    downloadFile("alerts.csv", toCsv(rows), "text/csv");
  };

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Alerts</h1>
        <p className="text-sm text-[--color-text-dim]">
          {filtered.length} of {alerts.length} alerts shown
        </p>
      </div>

      <Panel
        title="Filters"
        actions={
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={exportCsv}
              className="rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-xs hover:border-[--color-accent] hover:text-[--color-accent]"
            >
              Export CSV
            </button>
            <button
              type="button"
              onClick={exportJson}
              className="rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-xs hover:border-[--color-accent] hover:text-[--color-accent]"
            >
              Export JSON
            </button>
          </div>
        }
      >
        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          <div className="md:col-span-2">
            <label className="mb-1 block text-xs uppercase tracking-wider text-[--color-text-dim]">Search</label>
            <SearchInput value={query} onChange={setQuery} placeholder="title, IP, rule, port…" />
          </div>
          <Select label="Severity" value={sev} onChange={(v) => setSev(v as Severity | "all")} options={SEV_OPTIONS} />
          <Select
            label="Status"
            value={status}
            onChange={(v) => setStatus(v as AlertStatus | "all")}
            options={STATUS_OPTIONS}
          />
        </div>
        <div className="mt-3 flex items-center gap-2 text-xs text-[--color-text-dim]">
          <span>Sort:</span>
          {(["newest", "severity", "risk"] as const).map((opt) => (
            <button
              key={opt}
              type="button"
              onClick={() => setSortBy(opt)}
              className={
                sortBy === opt
                  ? "rounded border border-[--color-accent] bg-[--color-accent]/10 px-2 py-0.5 text-[--color-accent]"
                  : "rounded border border-[--color-border] px-2 py-0.5 hover:border-[--color-accent] hover:text-[--color-accent]"
              }
            >
              {opt}
            </button>
          ))}
        </div>
      </Panel>

      {filtered.length === 0 ? (
        <EmptyState title="No alerts match your filters" hint="Try clearing the search or changing severity/status." />
      ) : (
        <Panel bodyClassName="p-0">
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-[--color-border] text-left text-[10px] uppercase tracking-widest text-[--color-text-dim]">
                  <th className="px-4 py-2">Severity</th>
                  <th className="px-4 py-2">Status</th>
                  <th className="px-4 py-2">Title</th>
                  <th className="px-4 py-2">Source</th>
                  <th className="px-4 py-2">Destination</th>
                  <th className="px-4 py-2">Rule</th>
                  <th className="px-4 py-2 text-right">Risk</th>
                  <th className="px-4 py-2 text-right">Time</th>
                  <th className="px-4 py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((a) => (
                  <AlertRow
                    key={a.id}
                    alert={a}
                    onSelect={() => setSelectedId(a.id)}
                    onUpdate={updateAlertStatus}
                  />
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      <AlertDetailDrawer
        alert={selected}
        onClose={() => setSelectedId(null)}
        onUpdate={updateAlertStatus}
      />
    </div>
  );
}

function Select({
  label,
  value,
  onChange,
  options,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  options: readonly string[];
}) {
  return (
    <div>
      <label className="mb-1 block text-xs uppercase tracking-wider text-[--color-text-dim]">{label}</label>
      <select
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="w-full rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-sm capitalize focus:border-[--color-accent] focus:outline-none"
      >
        {options.map((opt) => (
          <option key={opt} value={opt}>
            {opt.replace("_", " ")}
          </option>
        ))}
      </select>
    </div>
  );
}

function AlertRow({
  alert,
  onSelect,
  onUpdate,
}: {
  alert: Alert;
  onSelect: () => void;
  onUpdate: (id: string, status: AlertStatus) => void;
}) {
  return (
    <tr className="border-b border-[--color-border] transition-colors hover:bg-[--color-panel-2]">
      <td className="px-4 py-2">
        <SeverityBadge severity={alert.severity} />
      </td>
      <td className="px-4 py-2">
        <StatusBadge status={alert.status} />
      </td>
      <td className="px-4 py-2">
        <button
          type="button"
          onClick={onSelect}
          className="text-left font-medium text-[--color-text] hover:text-[--color-accent]"
        >
          {alert.title}
        </button>
        <div className="text-xs text-[--color-text-dim]">{alert.category}</div>
      </td>
      <td className="px-4 py-2 mono text-[--color-text-dim]">{alert.sourceIp ?? "—"}</td>
      <td className="px-4 py-2 mono text-[--color-text-dim]">
        {alert.destinationIp ?? "—"}
        {alert.port !== undefined && <span className="text-[--color-muted]">:{alert.port}</span>}
      </td>
      <td className="px-4 py-2 mono text-xs text-[--color-text-dim]">{alert.ruleId}</td>
      <td className="px-4 py-2 text-right mono">{alert.riskScore}</td>
      <td className="px-4 py-2 text-right mono text-xs text-[--color-text-dim]">{formatRelative(alert.timestamp)}</td>
      <td className="px-4 py-2 text-right">
        <RowActions alert={alert} onUpdate={onUpdate} />
      </td>
    </tr>
  );
}

function RowActions({ alert, onUpdate }: { alert: Alert; onUpdate: (id: string, status: AlertStatus) => void }) {
  return (
    <div className="flex items-center justify-end gap-1">
      {alert.status === "open" && (
        <button
          type="button"
          onClick={() => onUpdate(alert.id, "acknowledged")}
          className="rounded border border-[--color-border] px-2 py-0.5 text-xs hover:border-amber-500 hover:text-amber-300"
        >
          Ack
        </button>
      )}
      {alert.status !== "resolved" && (
        <button
          type="button"
          onClick={() => onUpdate(alert.id, "resolved")}
          className="rounded border border-[--color-border] px-2 py-0.5 text-xs hover:border-emerald-500 hover:text-emerald-300"
        >
          Resolve
        </button>
      )}
      {alert.status !== "false_positive" && alert.status !== "resolved" && (
        <button
          type="button"
          onClick={() => onUpdate(alert.id, "false_positive")}
          className="rounded border border-[--color-border] px-2 py-0.5 text-xs hover:border-slate-400 hover:text-slate-300"
        >
          False+
        </button>
      )}
    </div>
  );
}
