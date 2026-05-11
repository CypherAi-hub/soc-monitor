import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type {
  Alert,
  AlertStatus,
  FlowRecord,
  Host,
  MetricsSnapshot,
  NetworkEvent,
  PacketRecord,
} from "../types";
import { generateDataset } from "./mockData";
import { DETECTION_RULES, evaluateAllRules } from "./detectionRules";
import { buildSnapshot } from "./metrics";
import { generateMockPackets } from "./packets";
import { buildFlowsFromPackets } from "./flows";
import { buildPacketSnapshot, type PacketMetricsSnapshot } from "./packetMetrics";
import {
  computeReplayWindow,
  filterAlertsUpTo,
  filterEventsUpTo,
  filterFlowsUpTo,
  filterPacketsUpTo,
  recomputeHostAlertCounts,
  type ReplayWindow,
} from "./replay";
import {
  appendImportedEvents,
  appendImportedPackets,
  clearImportedEvents,
  clearImportedPackets,
  loadAlertStatusMap,
  loadImportedEvents,
  loadImportedPackets,
  loadSeed,
  saveSeed,
  setAlertStatus as persistAlertStatus,
} from "./storage";

export interface SocStateValue {
  // Simulation core (deterministic from seed)
  events: NetworkEvent[];
  alerts: Alert[];
  hosts: Host[];
  metrics: MetricsSnapshot;
  generatedAt: string;
  seed: number;

  // Packet investigation layer
  packets: PacketRecord[];
  flows: FlowRecord[];
  packetMetrics: PacketMetricsSnapshot;

  // Imported data (persisted in localStorage)
  importedPackets: PacketRecord[];
  importedEvents: NetworkEvent[];

  // Actions
  setSeed: (n: number) => void;
  regenerate: () => void;
  updateAlertStatus: (id: string, status: AlertStatus) => void;
  importPackets: (packets: PacketRecord[], events?: NetworkEvent[]) => void;
  clearImported: () => void;

  // UI controls
  isLive: boolean;
  setLive: (live: boolean) => void;
  refresh: () => void;

  // Replay mode — scrub through the simulated timeline.
  replayEnabled: boolean;
  setReplayEnabled: (v: boolean) => void;
  replayWindow: ReplayWindow;
  playheadMs: number;
  setPlayheadMs: (ms: number) => void;
  isPlaying: boolean;
  setPlaying: (v: boolean) => void;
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
  const [importedPackets, setImportedPackets] = useState<PacketRecord[]>(() => loadImportedPackets());
  const [importedEvents, setImportedEvents] = useState<NetworkEvent[]>(() => loadImportedEvents());
  const [replayEnabled, setReplayEnabled] = useState<boolean>(false);
  const [playheadMs, setPlayheadMs] = useState<number>(() => Date.now());
  const [isPlaying, setPlaying] = useState<boolean>(false);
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

  // Generate simulated packets from the seeded event stream, then merge with
  // any packets the user has imported. Imported packets sit on top so their
  // packet.number does not collide with the simulated set.
  const simulatedPackets = useMemo(
    () => generateMockPackets(dataset.events, alerts, hosts, { seed }),
    [dataset.events, alerts, hosts, seed]
  );

  const fullPackets = useMemo<PacketRecord[]>(() => {
    if (importedPackets.length === 0) return simulatedPackets;
    const offset = simulatedPackets.length;
    const renumbered = importedPackets.map((p, i) => ({ ...p, number: offset + i + 1 }));
    return [...simulatedPackets, ...renumbered];
  }, [simulatedPackets, importedPackets]);

  const fullFlows = useMemo<FlowRecord[]>(() => buildFlowsFromPackets(fullPackets), [fullPackets]);

  // Replay-mode filtering. When enabled, every downstream surface only sees
  // events/alerts/packets/flows whose timestamp is at or before the playhead.
  const replayWindow = useMemo<ReplayWindow>(
    () => computeReplayWindow(dataset.events),
    [dataset.events]
  );

  const displayedEvents = useMemo<NetworkEvent[]>(
    () => (replayEnabled ? filterEventsUpTo(dataset.events, playheadMs) : dataset.events),
    [replayEnabled, dataset.events, playheadMs]
  );

  const displayedAlerts = useMemo<Alert[]>(
    () => (replayEnabled ? filterAlertsUpTo(alerts, playheadMs) : alerts),
    [replayEnabled, alerts, playheadMs]
  );

  const displayedHosts = useMemo<Host[]>(
    () => (replayEnabled ? recomputeHostAlertCounts(hosts, displayedAlerts) : hosts),
    [replayEnabled, hosts, displayedAlerts]
  );

  const packets = useMemo<PacketRecord[]>(
    () => (replayEnabled ? filterPacketsUpTo(fullPackets, playheadMs) : fullPackets),
    [replayEnabled, fullPackets, playheadMs]
  );

  const flows = useMemo<FlowRecord[]>(
    () => (replayEnabled ? filterFlowsUpTo(fullFlows, playheadMs) : fullFlows),
    [replayEnabled, fullFlows, playheadMs]
  );

  const packetMetrics = useMemo<PacketMetricsSnapshot>(
    () => buildPacketSnapshot(packets, flows),
    [packets, flows]
  );

  const updateAlertStatus = useCallback((id: string, status: AlertStatus) => {
    setStatusMap((prev) => {
      const next = { ...prev, [id]: status };
      persistAlertStatus(id, status);
      return next;
    });
  }, []);

  const importPackets = useCallback(
    (newPackets: PacketRecord[], newEvents: NetworkEvent[] = []) => {
      if (newPackets.length > 0) {
        const merged = appendImportedPackets(newPackets);
        setImportedPackets(merged);
      }
      if (newEvents.length > 0) {
        const merged = appendImportedEvents(newEvents);
        setImportedEvents(merged);
      }
    },
    []
  );

  const clearImported = useCallback(() => {
    clearImportedPackets();
    clearImportedEvents();
    setImportedPackets([]);
    setImportedEvents([]);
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

  // When the replay window changes (e.g. new seed), snap the playhead so it
  // sits inside the new window. Without this the slider can be stuck off-end.
  useEffect(() => {
    if (playheadMs < replayWindow.startMs || playheadMs > replayWindow.endMs) {
      setPlayheadMs(replayWindow.endMs);
    }
  }, [replayWindow.startMs, replayWindow.endMs, playheadMs]);

  // Play button: advances the playhead at a steady cadence (5s sim-time per
  // 250 ms wall-time = 20x speed). Stops at the end.
  useEffect(() => {
    if (!isPlaying || !replayEnabled) return;
    const id = window.setInterval(() => {
      setPlayheadMs((prev) => {
        const next = prev + 5_000;
        if (next >= replayWindow.endMs) {
          setPlaying(false);
          return replayWindow.endMs;
        }
        return next;
      });
    }, 250);
    return () => window.clearInterval(id);
  }, [isPlaying, replayEnabled, replayWindow.endMs]);

  const metricsWithReplay = useMemo<MetricsSnapshot>(
    () =>
      replayEnabled
        ? buildSnapshot(displayedEvents, displayedAlerts, displayedHosts, DETECTION_RULES.length)
        : metrics,
    [replayEnabled, displayedEvents, displayedAlerts, displayedHosts, metrics]
  );

  return {
    events: displayedEvents,
    alerts: displayedAlerts,
    hosts: displayedHosts,
    metrics: metricsWithReplay,
    generatedAt: dataset.generatedAt,
    seed: dataset.seed,
    packets,
    flows,
    packetMetrics,
    importedPackets,
    importedEvents,
    setSeed,
    regenerate,
    updateAlertStatus,
    importPackets,
    clearImported,
    isLive,
    setLive,
    refresh,
    replayEnabled,
    setReplayEnabled,
    replayWindow,
    playheadMs,
    setPlayheadMs,
    isPlaying,
    setPlaying,
  };
}
