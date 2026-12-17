import React, { useCallback, useEffect, useMemo, useState } from "react";
import { ArrowLeft, CheckCircle2, RefreshCw, ShieldBan, Sparkles } from "lucide-react";
import { Link, useParams } from "react-router-dom";
import { SeverityBadge, StatusBadge } from "../components/SeverityBadge";
import { useAuth } from "../context/AuthContext";
import { extractErrorMessage, incidentsApi } from "../services/api";
import type { IncidentDetail, IncidentExplanation } from "../types/api";

export const IncidentDetailPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const { isAdmin } = useAuth();

  const [incident, setIncident] = useState<IncidentDetail | null>(null);
  const [freshExplanation, setFreshExplanation] =
    useState<IncidentExplanation | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadDetail = useCallback(async () => {
    if (!id) return;
    try {
      setLoading(true);
      setError(null);
      const detail = await incidentsApi.getIncident(Number(id));
      setIncident(detail);
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    void loadDetail();
  }, [loadDetail]);

  const explanation = useMemo<IncidentExplanation | null>(() => {
    if (freshExplanation) return freshExplanation;
    if (!incident?.explanation_text) return null;
    try {
      return JSON.parse(incident.explanation_text) as IncidentExplanation;
    } catch {
      return null;
    }
  }, [freshExplanation, incident]);

  const handleBlock = async () => {
    if (!incident || !isAdmin) return;
    setBusy(true);
    setNotice(null);
    try {
      const res = await incidentsApi.blockIncident(incident.id);
      setNotice(res.message);
      await loadDetail();
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleResolve = async () => {
    if (!incident || !isAdmin) return;
    setBusy(true);
    setNotice(null);
    try {
      const res = await incidentsApi.resolveIncident(incident.id);
      setNotice(res.message);
      await loadDetail();
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleExplain = async (forceRefresh: boolean) => {
    if (!incident) return;
    setBusy(true);
    setNotice(null);
    try {
      const exp = await incidentsApi.explainIncident(incident.id, forceRefresh);
      setFreshExplanation(exp);
      setNotice(forceRefresh ? "Regenerated AI explanation." : "Loaded explanation.");
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  if (loading) {
    return (
      <div className="editorial-card p-8 text-sm text-slatewarm">
        Loading forensic incident detail...
      </div>
    );
  }

  if (error || !incident) {
    return (
      <div className="space-y-4">
        <Link
          to="/incidents"
          className="inline-flex items-center gap-1.5 editorial-label text-charcoal hover:text-vermilion"
        >
          <ArrowLeft className="w-4 h-4" /> Back to Incidents
        </Link>
        <div className="border border-vermilion bg-vermilion/10 text-vermilion p-4 text-sm">
          {error || "Incident not found."}
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-charcoal pb-4">
        <div>
          <Link
            to="/incidents"
            className="inline-flex items-center gap-1.5 editorial-label text-slatewarm hover:text-charcoal mb-2"
          >
            <ArrowLeft className="w-3.5 h-3.5" /> Back to Incidents
          </Link>
          <div className="flex flex-wrap items-center gap-3">
            <h2 className="font-serif text-4xl font-bold text-charcoal">
              Incident #{incident.id}
            </h2>
            <SeverityBadge severity={incident.severity} />
            <StatusBadge status={incident.status} />
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleExplain(true)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 border border-charcoal bg-white text-charcoal editorial-label hover:bg-alabaster disabled:opacity-50"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh AI Summary
          </button>

          {isAdmin && (
            <>
              <button
                type="button"
                disabled={
                  busy ||
                  incident.is_ip_blocked ||
                  incident.source_ip === "distributed"
                }
                onClick={() => void handleBlock()}
                className="inline-flex items-center gap-1.5 px-4 py-2 border border-charcoal bg-vermilion text-white editorial-label hover:bg-burgundy disabled:opacity-40"
              >
                <ShieldBan className="w-3.5 h-3.5" />
                {incident.is_ip_blocked ? "IP Blocked (Sim)" : "Block IP (Sim)"}
              </button>

              <button
                type="button"
                disabled={busy || incident.status === "resolved"}
                onClick={() => void handleResolve()}
                className="inline-flex items-center gap-1.5 px-4 py-2 border border-charcoal bg-burgundy text-alabaster editorial-label hover:bg-charcoal disabled:opacity-40"
              >
                <CheckCircle2 className="w-3.5 h-3.5" />
                Mark Resolved
              </button>
            </>
          )}
        </div>
      </div>

      {notice && (
        <div className="border border-charcoal bg-white px-4 py-2.5 text-xs font-mono">
          {notice}
        </div>
      )}

      {/* Telemetry Metadata Strip */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
        <div className="editorial-card p-4">
          <p className="editorial-label text-slatewarm">Attack Type</p>
          <p className="font-serif text-xl font-bold text-vermilion mt-1 uppercase">
            {incident.attack_type.replace(/_/g, " ")}
          </p>
        </div>
        <div className="editorial-card p-4">
          <p className="editorial-label text-slatewarm">Source IP</p>
          <p className="font-mono text-base font-bold mt-1">{incident.source_ip}</p>
          <p className="text-xs text-slatewarm">{incident.country || "Unknown"}</p>
        </div>
        <div className="editorial-card p-4">
          <p className="editorial-label text-slatewarm">Events Grouped</p>
          <p className="font-serif text-3xl font-bold text-charcoal mt-1">
            {incident.event_count}
          </p>
        </div>
        <div className="editorial-card p-4">
          <p className="editorial-label text-slatewarm">ML Anomaly Score</p>
          <p className="font-mono text-2xl font-bold text-vermilion mt-1">
            {incident.ml_score !== null ? incident.ml_score.toFixed(3) : "N/A"}
          </p>
        </div>
        <div className="editorial-card p-4">
          <p className="editorial-label text-slatewarm">Timeline</p>
          <p className="font-mono text-[11px] text-charcoal mt-1">
            First: {new Date(incident.first_seen).toLocaleTimeString()}
          </p>
          <p className="font-mono text-[11px] text-slatewarm">
            Last: {new Date(incident.last_seen).toLocaleTimeString()}
          </p>
        </div>
      </div>

      {/* AI Explanation + Roman Urdu Card */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-8 editorial-card p-6 space-y-4">
          <div className="flex items-center justify-between border-b border-editorial pb-3">
            <div className="flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-vermilion" />
              <h3 className="font-serif text-2xl font-bold text-charcoal">
                AI Incident Intelligence
              </h3>
            </div>
            {!explanation && (
              <button
                type="button"
                onClick={() => void handleExplain(false)}
                className="px-3 py-1 border border-charcoal editorial-label bg-alabaster hover:bg-burgundy hover:text-white"
              >
                Generate Explanation
              </button>
            )}
          </div>

          {explanation ? (
            <div className="space-y-4 text-sm">
              <div>
                <p className="editorial-label text-slatewarm">What Happened</p>
                <p className="mt-1 leading-relaxed text-charcoal">
                  {explanation.what_happened}
                </p>
              </div>
              <div>
                <p className="editorial-label text-slatewarm">Severity Reason</p>
                <p className="mt-1 leading-relaxed text-charcoal">
                  {explanation.severity_reason}
                </p>
              </div>
              <div className="bg-vermilion text-white border border-charcoal p-4">
                <p className="editorial-label text-white/85">
                  Roman Urdu Summary (Aasan Wazahat)
                </p>
                <p className="mt-1.5 leading-relaxed font-medium">
                  {explanation.urdu_summary}
                </p>
              </div>
            </div>
          ) : (
            <p className="text-sm text-slatewarm">
              No explanation cached yet for this incident.
            </p>
          )}
        </div>

        <div className="lg:col-span-4 editorial-card p-6 space-y-4">
          <div className="border-b border-editorial pb-3">
            <p className="editorial-label text-slatewarm">Mitigation Guidance</p>
            <h3 className="font-serif text-2xl font-bold text-charcoal">
              Recommended Actions
            </h3>
          </div>

          {explanation?.recommended_actions?.length ? (
            <ul className="space-y-2.5 text-sm list-disc pl-5 text-charcoal">
              {explanation.recommended_actions.map((act, idx) => (
                <li key={idx} className="leading-relaxed">
                  {act}
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-charcoal">
              {incident.recommended_action || "Review related events."}
            </p>
          )}

          {incident.evidence && (
            <div className="pt-3 border-t border-editorial">
              <p className="editorial-label text-slatewarm mb-1">Rule / ML Evidence</p>
              <p className="font-mono text-xs bg-alabaster border border-editorial p-2.5 whitespace-pre-wrap">
                {incident.evidence}
              </p>
            </div>
          )}
        </div>
      </div>

      {/* Related Events Table */}
      <div className="editorial-card p-5">
        <div className="border-b border-editorial pb-3 mb-3 flex items-center justify-between">
          <div>
            <p className="editorial-label text-slatewarm">Forensic Evidence</p>
            <h3 className="font-serif text-xl font-bold text-charcoal">
              Related Events ({incident.events.length})
            </h3>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs border-collapse font-mono">
            <thead>
              <tr className="border-b border-charcoal text-slatewarm editorial-label font-sans">
                <th className="py-2 pr-3">ID</th>
                <th className="py-2 pr-3">Timestamp</th>
                <th className="py-2 pr-3">Event Type</th>
                <th className="py-2 pr-3">Method &amp; Path</th>
                <th className="py-2 pr-3">Port</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2">Blocked</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-editorial">
              {incident.events.map((ev) => (
                <tr key={ev.id} className="hover:bg-alabaster/70">
                  <td className="py-2 pr-3">#{ev.id}</td>
                  <td className="py-2 pr-3 text-slatewarm whitespace-nowrap">
                    {new Date(ev.timestamp).toLocaleString()}
                  </td>
                  <td className="py-2 pr-3">{ev.event_type}</td>
                  <td className="py-2 pr-3 max-w-md truncate" title={ev.path || ""}>
                    {ev.method ? `${ev.method} ` : ""}
                    {ev.path || "-"}
                  </td>
                  <td className="py-2 pr-3">{ev.dest_port ?? "-"}</td>
                  <td className="py-2 pr-3">{ev.status_code ?? "-"}</td>
                  <td className="py-2">{ev.blocked ? "Yes" : "No"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
