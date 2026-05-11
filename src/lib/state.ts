import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { Alert, AlertStatus, Host, MetricsSnapshot, NetworkEvent } from "../types";
import { generateDataset } from "./mockData";
import { DETECTION_RULES, evaluateAllRules } from "./detectionRules";
import { buildSnapshot } from "./metrics";
import {
  loadAlertStatusMap,
  loadSeed,
  saveSeed,
  setAlertStatus as persistAlertStatus,
} from "./storage";

export interface SocStateValue {
  events: NetworkEvent[];
  alerts: Alert[];
  hosts: Host[];
  metrics: MetricsSnapshot;
  generatedAt: string;
  seed: number;
  setSeed: (n: number) => void;
  regenerate: () => void;
  updateAlertStatus: (id: string, status: AlertStatus) => void;
  isLive: boolean;
  setLive: (live: boolean) => void;
  refresh: () => void;
}

function applyHostAlertCounts(hosts: Host[], alerts: Alert[]): Host[] {
  const open = alerts.filter((a) => a.status === "open" || a.status === "acknowledged");
  const counts = new Map<string, number>();
  for (const a of open) {
    if (a.destinationIp) counts.set(a.destinationIp, (counts.get(a.destinationIp) ?? 0) + 1);
    if (a.sourceIp) counts.set(a.sourceIp, (counts.get(a.sourceIp) ?? 0) + 1);
  }
  return hosts.map((h) => ({ ...h, activeAlerts: counts.get(h.ip) ?? 0 }));
}

export function useSocState(): SocStateValue {
  const [seed, setSeedState] = useState<number>(() => loadSeed());
  const [statusMap, setStatusMap] = useState<Record<string, AlertStatus>>(() => loadAlertStatusMap());
  const [tick, setTick] = useState(0);
  const [isLive, setLive] = useState(true);
  const liveRef = useRef(isLive);
  liveRef.current = isLive;

  const dataset = useMemo(
    () => generateDataset({ seed }),
    // tick is the live-refresh signal — bumping it forces re-evaluation.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [seed, tick]
  );

  const baseAlerts = useMemo(() => evaluateAllRules(dataset.events), [dataset.events]);

  const alerts = useMemo<Alert[]>(
    () => baseAlerts.map((a) => ({ ...a, status: statusMap[a.id] ?? a.status })),
    [baseAlerts, statusMap]
  );

  const hosts = useMemo<Host[]>(
    () => applyHostAlertCounts(dataset.hosts, alerts),
    [dataset.hosts, alerts]
  );

  const metrics = useMemo<MetricsSnapshot>(
    () => buildSnapshot(dataset.events, alerts, hosts, DETECTION_RULES.length),
    [dataset.events, alerts, hosts]
  );

  const updateAlertStatus = useCallback((id: string, status: AlertStatus) => {
    setStatusMap((prev) => {
      const next = { ...prev, [id]: status };
      persistAlertStatus(id, status);
      return next;
    });
  }, []);

  const regenerate = useCallback(() => {
    const next = Math.floor(Math.random() * 1_000_000);
    setSeedState(next);
    saveSeed(next);
  }, []);

  const setSeed = useCallback((n: number) => {
    setSeedState(n);
    saveSeed(n);
  }, []);

  const refresh = useCallback(() => setTick((t) => t + 1), []);

  useEffect(() => {
    if (!isLive) return;
    const id = window.setInterval(() => {
      if (liveRef.current) setTick((t) => t + 1);
    }, 12_000);
    return () => window.clearInterval(id);
  }, [isLive]);

  return {
    events: dataset.events,
    alerts,
    hosts,
    metrics,
    generatedAt: dataset.generatedAt,
    seed: dataset.seed,
    setSeed,
    regenerate,
    updateAlertStatus,
    isLive,
    setLive,
    refresh,
  };
}
