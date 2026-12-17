import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
} from "react";
import { connectSSE } from "../services/sse";
import type { Incident, SecurityEvent, SimulatorStatus } from "../types/api";
import { useAuth } from "./AuthContext";

export interface ToastNotice {
  id: string;
  title: string;
  message: string;
  severity: string;
  incidentId?: number;
}

interface StreamContextValue {
  sseConnected: boolean;
  liveEvents: SecurityEvent[];
  latestIncident: Incident | null;
  simulatorState: SimulatorStatus | null;
  lastUpdateTs: number;
  toasts: ToastNotice[];
  dismissToast: (id: string) => void;
  seedInitialEvents: (events: SecurityEvent[]) => void;
}

const StreamContext = createContext<StreamContextValue | undefined>(undefined);

export const StreamProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { isAuthenticated, logout } = useAuth();
  const [sseConnected, setSseConnected] = useState(false);
  const [liveEvents, setLiveEvents] = useState<SecurityEvent[]>([]);
  const [latestIncident, setLatestIncident] = useState<Incident | null>(null);
  const [simulatorState, setSimulatorState] = useState<SimulatorStatus | null>(null);
  const [lastUpdateTs, setLastUpdateTs] = useState<number>(() => Date.now());
  const [toasts, setToasts] = useState<ToastNotice[]>([]);
  const seenIncidentNotifs = useRef<Set<string>>(new Set());

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const seedInitialEvents = useCallback((events: SecurityEvent[]) => {
    setLiveEvents((prev) => (prev.length === 0 ? events.slice(0, 60) : prev));
  }, []);

  const pushHighCriticalToast = useCallback((inc: Incident, kind: string) => {
    if (inc.severity !== "High" && inc.severity !== "Critical") return;
    const dedupKey = `${kind}:${inc.id}:${inc.severity}`;
    if (seenIncidentNotifs.current.has(dedupKey)) return;
    seenIncidentNotifs.current.add(dedupKey);

    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [
      {
        id,
        title: `${inc.severity.toUpperCase()} INCIDENT #${inc.id}`,
        message: `${inc.attack_type.replace(/_/g, " ")} from ${inc.source_ip} (${inc.event_count} events)`,
        severity: inc.severity,
        incidentId: inc.id,
      },
      ...prev.slice(0, 3),
    ]);

    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 8000);
  }, []);

  useEffect(() => {
    if (!isAuthenticated) {
      setSseConnected(false);
      setLiveEvents([]);
      setLatestIncident(null);
      return;
    }

    const disconnect = connectSSE({
      onStatusChange: setSseConnected,
      onUnauthorized: logout,
      onEvent: (eventName, payload) => {
        setLastUpdateTs(Date.now());
        if (eventName === "events_batch" && payload && typeof payload === "object") {
          const batch = (payload as { events?: SecurityEvent[] }).events ?? [];
          if (batch.length > 0) {
            setLiveEvents((prev) => {
              const incomingIds = new Set(batch.map((e) => e.id));
              const merged = [...batch.reverse(), ...prev.filter((e) => !incomingIds.has(e.id))];
              return merged.slice(0, 80);
            });
          }
        } else if (
          (eventName === "incident_created" || eventName === "incident_updated") &&
          payload &&
          typeof payload === "object"
        ) {
          const inc = payload as Incident;
          setLatestIncident(inc);
          pushHighCriticalToast(inc, eventName);
        } else if (eventName === "simulator_status" && payload && typeof payload === "object") {
          setSimulatorState(payload as SimulatorStatus);
        }
      },
    });

    return () => disconnect();
  }, [isAuthenticated, logout, pushHighCriticalToast]);

  return (
    <StreamContext.Provider
      value={{
        sseConnected,
        liveEvents,
        latestIncident,
        simulatorState,
        lastUpdateTs,
        toasts,
        dismissToast,
        seedInitialEvents,
      }}
    >
      {children}
    </StreamContext.Provider>
  );
};

export function useStream(): StreamContextValue {
  const ctx = useContext(StreamContext);
  if (!ctx) throw new Error("useStream must be used inside StreamProvider");
  return ctx;
}
