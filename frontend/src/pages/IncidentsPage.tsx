import React, { useCallback, useEffect, useState } from "react";
import { ArrowRight, Filter } from "lucide-react";
import { Link } from "react-router-dom";
import { SeverityBadge, StatusBadge } from "../components/SeverityBadge";
import { useStream } from "../context/StreamContext";
import { extractErrorMessage, incidentsApi } from "../services/api";
import type { Incident } from "../types/api";

export const IncidentsPage: React.FC = () => {
  const { latestIncident } = useStream();
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [severity, setSeverity] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [attackType, setAttackType] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadIncidents = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await incidentsApi.listIncidents({
        severity: severity || undefined,
        status: statusFilter || undefined,
        attack_type: attackType || undefined,
        limit: 100,
      });
      setIncidents(data);
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [severity, statusFilter, attackType]);

  useEffect(() => {
    void loadIncidents();
  }, [loadIncidents]);

  useEffect(() => {
    if (latestIncident) {
      void loadIncidents();
    }
  }, [latestIncident, loadIncidents]);

  return (
    <div className="space-y-6">
      <div className="border-b border-charcoal pb-4 flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <p className="editorial-label text-slatewarm">Detection &amp; Response</p>
          <h2 className="font-serif text-4xl font-bold text-charcoal mt-1">
            Security Incidents
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Filter className="w-4 h-4 text-slatewarm" />
          <select
            aria-label="Filter by severity"
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="px-3 py-1.5 bg-white border border-charcoal text-xs uppercase tracking-wider font-semibold"
          >
            <option value="">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>

          <select
            aria-label="Filter by status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="px-3 py-1.5 bg-white border border-charcoal text-xs uppercase tracking-wider font-semibold"
          >
            <option value="">All Statuses</option>
            <option value="open">Open</option>
            <option value="mitigated">Mitigated</option>
            <option value="resolved">Resolved</option>
          </select>

          <select
            aria-label="Filter by attack type"
            value={attackType}
            onChange={(e) => setAttackType(e.target.value)}
            className="px-3 py-1.5 bg-white border border-charcoal text-xs uppercase tracking-wider font-semibold"
          >
            <option value="">All Attack Types</option>
            <option value="brute_force">Brute Force</option>
            <option value="sql_injection">SQL Injection</option>
            <option value="port_scan">Port Scan</option>
            <option value="xss">XSS</option>
            <option value="path_traversal">Path Traversal</option>
            <option value="ddos">DDoS</option>
            <option value="anomaly">ML Anomaly</option>
          </select>
        </div>
      </div>

      {error && (
        <div className="border border-vermilion bg-vermilion/10 text-vermilion px-4 py-3 text-sm">
          {error}
        </div>
      )}

      <div className="editorial-card">
        {loading ? (
          <div className="p-8 text-sm text-slatewarm">Loading incidents...</div>
        ) : incidents.length === 0 ? (
          <div className="p-8 text-center text-sm text-slatewarm">
            No incidents match the current filters.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-charcoal bg-alabaster text-slatewarm editorial-label">
                  <th className="py-3 px-4">ID</th>
                  <th className="py-3 px-4">Severity</th>
                  <th className="py-3 px-4">Attack Type</th>
                  <th className="py-3 px-4">Source IP</th>
                  <th className="py-3 px-4">Country</th>
                  <th className="py-3 px-4">Events</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4">Last Seen</th>
                  <th className="py-3 px-4 text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-editorial">
                {incidents.map((inc) => (
                  <tr key={inc.id} className="hover:bg-alabaster/70">
                    <td className="py-3 px-4 font-mono font-semibold">#{inc.id}</td>
                    <td className="py-3 px-4">
                      <SeverityBadge severity={inc.severity} />
                    </td>
                    <td className="py-3 px-4 font-semibold uppercase tracking-wider">
                      {inc.attack_type.replace(/_/g, " ")}
                    </td>
                    <td className="py-3 px-4 font-mono">
                      {inc.source_ip}
                      {inc.is_ip_blocked && (
                        <span className="ml-2 text-[10px] bg-burgundy text-white px-1.5 py-0.5 uppercase">
                          Blocked
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-slatewarm">
                      {inc.country || "Unknown"}
                    </td>
                    <td className="py-3 px-4 font-mono font-semibold text-vermilion">
                      {inc.event_count}
                    </td>
                    <td className="py-3 px-4">
                      <StatusBadge status={inc.status} />
                    </td>
                    <td className="py-3 px-4 font-mono text-slatewarm whitespace-nowrap">
                      {new Date(inc.last_seen).toLocaleString()}
                    </td>
                    <td className="py-3 px-4 text-right">
                      <Link
                        to={`/incidents/${inc.id}`}
                        className="inline-flex items-center gap-1 px-2.5 py-1 border border-charcoal bg-white hover:bg-burgundy hover:text-white editorial-label transition-colors"
                      >
                        Detail <ArrowRight className="w-3 h-3" />
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
