import React, { useCallback, useEffect, useState } from "react";
import { FilePlus2 } from "lucide-react";
import { EditorialMarkdown } from "../components/EditorialMarkdown";
import { useAuth } from "../context/AuthContext";
import { extractErrorMessage, reportsApi } from "../services/api";
import type { ReportOut } from "../types/api";

export const ReportsPage: React.FC = () => {
  const { isAdmin } = useAuth();
  const [report, setReport] = useState<ReportOut | null>(null);
  const [loading, setLoading] = useState(true);
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadReport = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await reportsApi.getDaily();
      setReport(data);
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadReport();
  }, [loadReport]);

  const handleGenerate = async () => {
    if (!isAdmin) return;
    setGenerating(true);
    setError(null);
    try {
      const fresh = await reportsApi.generate();
      setReport(fresh);
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setGenerating(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="border-b border-charcoal pb-4 flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <p className="editorial-label text-slatewarm">Executive Security Brief</p>
          <h2 className="font-serif text-4xl font-bold text-charcoal mt-1">
            Daily SOC Report
          </h2>
        </div>

        {isAdmin && (
          <button
            type="button"
            disabled={generating}
            onClick={() => void handleGenerate()}
            className="inline-flex items-center gap-2 px-4 py-2.5 bg-vermilion text-white border border-charcoal editorial-label hover:bg-burgundy disabled:opacity-50 transition-colors"
          >
            <FilePlus2 className="w-4 h-4" />
            {generating ? "Generating..." : "Generate Report"}
          </button>
        )}
      </div>

      {error && (
        <div className="border border-vermilion bg-vermilion/10 text-vermilion px-4 py-3 text-sm">
          {error}
        </div>
      )}

      {loading ? (
        <div className="editorial-card p-8 text-sm text-slatewarm">
          Loading latest daily security report...
        </div>
      ) : report ? (
        <div className="editorial-card p-6 sm:p-8 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-editorial pb-3 text-xs font-mono text-slatewarm">
            <span>Report #{report.id}</span>
            <span>Generated: {new Date(report.created_at).toLocaleString()}</span>
          </div>

          <EditorialMarkdown content={report.content} />
        </div>
      ) : (
        <div className="editorial-card p-8 text-center text-sm text-slatewarm">
          No report available yet.
        </div>
      )}
    </div>
  );
};
