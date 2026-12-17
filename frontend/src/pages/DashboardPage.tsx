import React, { useCallback, useEffect, useState } from "react";
import { ArrowRight, RefreshCw, ShieldBan, ShieldCheck } from "lucide-react";
import { Link } from "react-router-dom";
import {
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { GeoAttackMap } from "../components/GeoAttackMap";
import { SeverityBadge } from "../components/SeverityBadge";
import { useAuth } from "../context/AuthContext";
import { useStream } from "../context/StreamContext";
import {
  eventsApi,
  extractErrorMessage,
  incidentsApi,
  statsApi,
} from "../services/api";
import type { BlockedIP, Incident, StatsResponse } from "../types/api";

const DONUT_COLORS = [
  "#E8341A",
  "#330D09",
  "#1A1412",
  "#6E6560",
  "#A33B2B",
  "#8C7A72",
];

export const DashboardPage: React.FC = () => {
  const { isAdmin } = useAuth();
  const { liveEvents, latestIncident, lastUpdateTs, seedInitialEvents } = useStream();

  const [period, setPeriod] = useState<"1h" | "6h" | "24h" | "7d">("24h");
  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [openIncidents, setOpenIncidents] = useState<Incident[]>([]);
  const [blockedList, setBlockedList] = useState<BlockedIP[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [busyIp, setBusyIp] = useState<string | null>(null);

  const loadDashboard = useCallback(async () => {
    try {
      setError(null);
      const [statsData, recentEvents, incs, blocked] = await Promise.all([
        statsApi.getStats(period),
        eventsApi.listEvents({ limit: 40 }),
        incidentsApi.listIncidents({ limit: 20 }),
        incidentsApi.listBlockedIps(),
      ]);
      setStats(statsData);
      seedInitialEvents(recentEvents);
      setOpenIncidents(incs);
      setBlockedList(blocked);
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [period, seedInitialEvents]);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard]);

  // Refresh aggregated stats cleanly whenever SSE delivers new events or incidents
  useEffect(() => {
    if (lastUpdateTs === 0) return;
    const timer = setTimeout(() => {
      void Promise.all([
        statsApi.getStats(period).then(setStats),
        incidentsApi.listIncidents({ limit: 20 }).then(setOpenIncidents),
        incidentsApi.listBlockedIps().then(setBlockedList),
      ]).catch(() => {});
    }, 600);
    return () => clearTimeout(timer);
  }, [lastUpdateTs, period]);

  const highlightIncident =
    latestIncident ||
    openIncidents.find((i) => i.severity === "Critical" || i.severity === "High") ||
    openIncidents[0] ||
    null;

  const handleBlockFromTable = async (sourceIp: string) => {
    if (!isAdmin || sourceIp === "distributed") return;
    setBusyIp(sourceIp);
    setActionMsg(null);
    try {
      const matching = openIncidents.find((i) => i.source_ip === sourceIp);
      if (!matching) {
        setActionMsg(`No incident record found for ${sourceIp} to attach block.`);
        return;
      }
      const res = await incidentsApi.blockIncident(
        matching.id,
        `Blocked from Live SOC Overview (${matching.attack_type})`
      );
      setActionMsg(res.message);
      await loadDashboard();
    } catch (err) {
      setActionMsg(extractErrorMessage(err));
    } finally {
      setBusyIp(null);
    }
  };

  const handleUnblockIp = async (ip: string) => {
    if (!isAdmin) return;
    setBusyIp(ip);
    setActionMsg(null);
    try {
      const res = await incidentsApi.unblockIp(ip);
      setActionMsg(res.message);
      await loadDashboard();
    } catch (err) {
      setActionMsg(extractErrorMessage(err));
    } finally {
      setBusyIp(null);
    }
  };

  if (loading && !stats) {
    return (
      <div className="p-8 editorial-card">
        <p className="editorial-label text-slatewarm">Loading Telemetry</p>
        <h2 className="font-serif text-3xl font-bold mt-1">
          Initializing SecuraAI Live Console...
        </h2>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Editorial Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-charcoal pb-4">
        <div>
          <p className="editorial-label text-slatewarm">Live Security Operations</p>
          <h2 className="font-serif text-4xl sm:text-5xl font-bold text-charcoal leading-none mt-1">
            Command Overview
          </h2>
        </div>

        <div className="flex items-center gap-2">
          {(["1h", "6h", "24h", "7d"] as const).map((p) => (
            <button
              key={p}
              type="button"
              onClick={() => setPeriod(p)}
              className={`px-3 py-1.5 editorial-label border transition-colors ${
                period === p
                  ? "bg-burgundy text-alabaster border-charcoal"
                  : "bg-white text-charcoal border-editorial hover:border-charcoal"
              }`}
            >
              {p}
            </button>
          ))}
          <button
            type="button"
            onClick={() => void loadDashboard()}
            className="px-3 py-1.5 bg-white border border-charcoal editorial-label text-charcoal hover:bg-burgundy hover:text-white inline-flex items-center gap-1.5 transition-colors"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Sync
          </button>
        </div>
      </div>

      {error && (
        <div className="border border-vermilion bg-vermilion/10 text-vermilion px-4 py-3 text-sm">
          {error}
        </div>
      )}

      {actionMsg && (
        <div className="border border-charcoal bg-white px-4 py-2.5 text-xs font-mono flex items-center justify-between">
          <span>{actionMsg}</span>
          <button
            type="button"
            onClick={() => setActionMsg(null)}
            className="underline text-slatewarm"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Bright Vermilion Active Alert Banner + 4 KPI Cards */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-4 bg-vermilion text-white border border-charcoal p-5 flex flex-col justify-between">
          <div>
            <p className="editorial-label text-white/85">
              Live Critical Alert / Active Summary
            </p>
            {highlightIncident ? (
              <>
                <h3 className="font-serif text-2xl font-bold mt-2 leading-snug">
                  #{highlightIncident.id} &middot;{" "}
                  {highlightIncident.attack_type.replace(/_/g, " ").toUpperCase()}
                </h3>
                <p className="mt-2 text-xs text-white/95 leading-relaxed">
                  Source{" "}
                  <span className="font-mono font-semibold">
                    {highlightIncident.source_ip}
                  </span>{" "}
                  ({highlightIncident.country || "Unknown"}) &mdash;{" "}
                  {highlightIncident.event_count} events recorded. Severity:{" "}
                  <strong>{highlightIncident.severity}</strong> (
                  {highlightIncident.status}).
                </p>
              </>
            ) : (
              <>
                <h3 className="font-serif text-2xl font-bold mt-2">
                  Perimeter Nominal
                </h3>
                <p className="mt-2 text-xs text-white/90 leading-relaxed">
                  No active incidents detected. Use the Simulator panel or external
                  log ingestion API to generate synthetic telemetry.
                </p>
              </>
            )}
          </div>

          <div className="mt-4 pt-3 border-t border-white/25 flex items-center justify-between">
            <span className="editorial-label text-white/90">
              {highlightIncident ? "Inspect Forensic Detail" : "Open Simulator"}
            </span>
            <Link
              to={
                highlightIncident
                  ? `/incidents/${highlightIncident.id}`
                  : "/simulator"
              }
              className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-widest hover:underline"
            >
              Open <ArrowRight className="w-4 h-4" />
            </Link>
          </div>
        </div>

        <div className="xl:col-span-8 grid grid-cols-2 md:grid-cols-4 gap-4">
          <div className="editorial-card p-5 flex flex-col justify-between">
            <span className="editorial-label text-slatewarm">Events / Min</span>
            <div className="font-serif text-4xl sm:text-5xl font-bold text-vermilion mt-3">
              {Math.round(stats?.events_per_minute ?? 0)}
            </div>
            <span className="text-xs text-slatewarm mt-2 font-mono">
              {stats?.total_events_24h ?? 0} total ({period})
            </span>
          </div>

          <div className="editorial-card p-5 flex flex-col justify-between">
            <span className="editorial-label text-slatewarm">Open Incidents</span>
            <div className="font-serif text-4xl sm:text-5xl font-bold text-vermilion mt-3">
              {stats?.open_incidents ?? 0}
            </div>
            <span className="text-xs text-slatewarm mt-2 font-mono">
              {stats?.critical_open_incidents ?? 0} Crit &middot;{" "}
              {stats?.high_open_incidents ?? 0} High
            </span>
          </div>

          <div className="editorial-card p-5 flex flex-col justify-between">
            <span className="editorial-label text-slatewarm">Blocked IPs</span>
            <div className="font-serif text-4xl sm:text-5xl font-bold text-charcoal mt-3">
              {stats?.blocked_ips_count ?? 0}
            </div>
            <span className="text-xs text-slatewarm mt-2">
              Simulated app blocklist
            </span>
          </div>

          <div className="editorial-card p-5 flex flex-col justify-between">
            <span className="editorial-label text-slatewarm">Threat Level</span>
            <div
              className={`font-serif text-3xl sm:text-4xl font-bold mt-3 ${
                stats?.threat_level === "Critical" || stats?.threat_level === "High"
                  ? "text-vermilion"
                  : "text-charcoal"
              }`}
            >
              {stats?.threat_level ?? "Normal"}
            </div>
            <span className="text-xs text-slatewarm mt-2 font-mono">
              {stats?.total_attacks_24h ?? 0} attack events
            </span>
          </div>
        </div>
      </div>

      {/* Charts Row: Timeline Line Chart & Attack Type Donut */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-8 editorial-card p-5">
          <div className="flex items-center justify-between border-b border-editorial pb-3 mb-4">
            <div>
              <p className="editorial-label text-slatewarm">60-Minute Window</p>
              <h3 className="font-serif text-xl font-bold text-charcoal">
                Events Over Time
              </h3>
            </div>
            <span className="editorial-label text-slatewarm">5m Intervals</span>
          </div>

          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={stats?.events_timeline ?? []}>
                <CartesianGrid stroke="#DCD6D0" strokeDasharray="3 3" />
                <XAxis
                  dataKey="time"
                  tick={{ fill: "#6E6560", fontSize: 11 }}
                  stroke="#1A1412"
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fill: "#6E6560", fontSize: 11 }}
                  stroke="#1A1412"
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#FFFFFF",
                    border: "1px solid #1A1412",
                    fontSize: "12px",
                  }}
                />
                <Legend wrapperStyle={{ fontSize: "12px" }} />
                <Line
                  type="monotone"
                  dataKey="events"
                  name="Total Events"
                  stroke="#330D09"
                  strokeWidth={2}
                  dot={{ r: 2 }}
                />
                <Line
                  type="monotone"
                  dataKey="attacks"
                  name="Detected Attacks"
                  stroke="#E8341A"
                  strokeWidth={2.5}
                  dot={{ r: 3 }}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="lg:col-span-4 editorial-card p-5 flex flex-col">
          <div className="border-b border-editorial pb-3 mb-4">
            <p className="editorial-label text-slatewarm">Classification Share</p>
            <h3 className="font-serif text-xl font-bold text-charcoal">
              Attack Type Breakdown
            </h3>
          </div>

          {stats && stats.attack_breakdown.length > 0 ? (
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={stats.attack_breakdown}
                    dataKey="count"
                    nameKey="attack_type"
                    cx="50%"
                    cy="50%"
                    innerRadius={48}
                    outerRadius={78}
                    paddingAngle={2}
                  >
                    {stats.attack_breakdown.map((entry, idx) => (
                      <Cell
                        key={entry.attack_type}
                        fill={DONUT_COLORS[idx % DONUT_COLORS.length]}
                        stroke="#1A1412"
                        strokeWidth={1}
                      />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#FFFFFF",
                      border: "1px solid #1A1412",
                      fontSize: "12px",
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: "11px" }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex-1 flex items-center justify-center text-sm text-slatewarm border border-dashed border-editorial p-6 text-center">
              No attack events detected in this period yet.
            </div>
          )}
        </div>
      </div>

      {/* Geo Map & Top Attackers Table */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-6">
          <GeoAttackMap markers={stats?.geo_incidents ?? []} />
        </div>

        <div className="lg:col-span-6 editorial-card p-5 flex flex-col">
          <div className="flex items-center justify-between border-b border-editorial pb-3 mb-3">
            <div>
              <p className="editorial-label text-slatewarm">Offending Sources</p>
              <h3 className="font-serif text-xl font-bold text-charcoal">
                Top Attackers &amp; Simulated Blocks
              </h3>
            </div>
            <span className="editorial-label text-slatewarm">
              {blockedList.length} Blocked
            </span>
          </div>

          {stats && stats.top_attackers.length > 0 ? (
            <div className="overflow-x-auto flex-1">
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="border-b border-charcoal text-slatewarm editorial-label">
                    <th className="py-2 pr-3">Source IP</th>
                    <th className="py-2 pr-3">Country</th>
                    <th className="py-2 pr-3">Primary Attack</th>
                    <th className="py-2 pr-3 text-right">Hits</th>
                    <th className="py-2 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-editorial">
                  {stats.top_attackers.map((att) => (
                    <tr key={att.source_ip} className="hover:bg-alabaster/70">
                      <td className="py-2.5 pr-3 font-mono font-semibold text-charcoal">
                        {att.source_ip}
                      </td>
                      <td className="py-2.5 pr-3 text-slatewarm">{att.country}</td>
                      <td className="py-2.5 pr-3 uppercase tracking-wider font-medium">
                        {att.top_attack_type.replace(/_/g, " ")}
                      </td>
                      <td className="py-2.5 pr-3 text-right font-mono font-semibold text-vermilion">
                        {att.attack_count}
                      </td>
                      <td className="py-2.5 text-right">
                        {att.is_blocked ? (
                          <button
                            type="button"
                            disabled={!isAdmin || busyIp === att.source_ip}
                            onClick={() => void handleUnblockIp(att.source_ip)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 border border-burgundy bg-burgundy text-alabaster text-[10px] uppercase tracking-widest hover:bg-charcoal disabled:opacity-50"
                          >
                            <ShieldCheck className="w-3 h-3" />
                            Unblock
                          </button>
                        ) : (
                          <button
                            type="button"
                            disabled={
                              !isAdmin ||
                              busyIp === att.source_ip ||
                              att.source_ip === "distributed"
                            }
                            onClick={() => void handleBlockFromTable(att.source_ip)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 border border-charcoal bg-vermilion text-white text-[10px] uppercase tracking-widest hover:bg-burgundy disabled:opacity-40"
                          >
                            <ShieldBan className="w-3 h-3" />
                            Block IP
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="flex-1 flex items-center justify-center text-sm text-slatewarm border border-dashed border-editorial p-6 text-center">
              No offending IPs recorded yet.
            </div>
          )}
        </div>
      </div>

      {/* Live Event Feed */}
      <div className="editorial-card p-5">
        <div className="flex items-center justify-between border-b border-editorial pb-3 mb-3">
          <div>
            <p className="editorial-label text-slatewarm">Real-Time SSE Stream</p>
            <h3 className="font-serif text-xl font-bold text-charcoal">
              Live Security Event Feed
            </h3>
          </div>
          <span className="text-xs font-mono text-slatewarm">
            Showing latest {Math.min(liveEvents.length, 25)} events
          </span>
        </div>

        {liveEvents.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-charcoal text-slatewarm editorial-label">
                  <th className="py-2 pr-3">Timestamp</th>
                  <th className="py-2 pr-3">Source IP</th>
                  <th className="py-2 pr-3">Type</th>
                  <th className="py-2 pr-3">Path</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Classification</th>
                  <th className="py-2 text-right">Firewall Sim</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-editorial font-mono">
                {liveEvents.slice(0, 25).map((ev) => (
                  <tr
                    key={ev.id}
                    className={
                      ev.label !== "normal" ? "bg-vermilion/[0.04]" : "hover:bg-alabaster/70"
                    }
                  >
                    <td className="py-2 pr-3 text-slatewarm whitespace-nowrap">
                      {new Date(ev.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="py-2 pr-3 font-semibold text-charcoal">
                      {ev.source_ip}
                    </td>
                    <td className="py-2 pr-3 text-slatewarm">{ev.event_type}</td>
                    <td className="py-2 pr-3 max-w-xs truncate" title={ev.path || ""}>
                      {ev.method ? `${ev.method} ` : ""}
                      {ev.path || "-"}
                    </td>
                    <td className="py-2 pr-3">{ev.status_code ?? "-"}</td>
                    <td className="py-2 pr-3">
                      <span
                        className={`inline-block px-2 py-0.5 text-[10px] uppercase tracking-wider font-sans font-semibold border ${
                          ev.label === "normal"
                            ? "border-editorial bg-alabaster text-slatewarm"
                            : "border-charcoal bg-vermilion text-white"
                        }`}
                      >
                        {ev.label}
                      </span>
                    </td>
                    <td className="py-2 text-right">
                      {ev.blocked ? (
                        <SeverityBadge severity="Critical" />
                      ) : (
                        <span className="text-[11px] font-sans text-slatewarm">
                          Allowed
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="p-6 text-center text-sm text-slatewarm border border-dashed border-editorial">
            No events recorded yet. Start the synthetic simulator or ingest logs.
          </div>
        )}
      </div>
    </div>
  );
};
