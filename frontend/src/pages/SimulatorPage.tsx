import React, { useCallback, useEffect, useState } from "react";
import { Cpu, Play, Square, Zap } from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { useStream } from "../context/StreamContext";
import { extractErrorMessage, mlApi, simulatorApi } from "../services/api";
import type { AttackType, MLStatus, SimulatorStatus } from "../types/api";

const ATTACK_CARDS: {
  type: AttackType;
  title: string;
  desc: string;
}[] = [
  {
    type: "brute_force",
    title: "Brute Force",
    desc: "15 rapid failed SSH/HTTP login attempts from one synthetic attacker IP.",
  },
  {
    type: "sql_injection",
    title: "SQL Injection",
    desc: "UNION SELECT, OR 1=1, and DROP TABLE query payloads.",
  },
  {
    type: "port_scan",
    title: "Port Scan",
    desc: "20 distinct TCP destination port probes within seconds.",
  },
  {
    type: "xss",
    title: "Cross-Site Scripting (XSS)",
    desc: "Script tags and inline event-handler payloads in query parameters.",
  },
  {
    type: "path_traversal",
    title: "Path Traversal",
    desc: "Encoded and literal directory traversal probes targeting /etc/passwd & win.ini.",
  },
  {
    type: "ddos",
    title: "DDoS-Style Flood",
    desc: "45 high-rate requests from 20 synthetic bot IPs targeting /api/search.",
  },
];

export const SimulatorPage: React.FC = () => {
  const { isAdmin } = useAuth();
  const { simulatorState } = useStream();

  const [status, setStatus] = useState<SimulatorStatus | null>(null);
  const [mlStatus, setMlStatus] = useState<MLStatus | null>(null);
  const [rate, setRate] = useState<number>(5);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadStatus = useCallback(async () => {
    try {
      const [sim, ml] = await Promise.all([simulatorApi.status(), mlApi.status()]);
      setStatus(sim);
      setMlStatus(ml);
      setRate(sim.events_per_sec);
    } catch (err) {
      setError(extractErrorMessage(err));
    }
  }, []);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  useEffect(() => {
    if (simulatorState) {
      setStatus(simulatorState);
    }
  }, [simulatorState]);

  const handleStart = async () => {
    if (!isAdmin) return;
    setBusy(true);
    setError(null);
    setFeedback(null);
    try {
      const updated = await simulatorApi.start(rate);
      setStatus(updated);
      setFeedback(`Normal synthetic traffic started at ${updated.events_per_sec} events/sec.`);
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    if (!isAdmin) return;
    setBusy(true);
    setError(null);
    setFeedback(null);
    try {
      const updated = await simulatorApi.stop();
      setStatus(updated);
      setFeedback("Normal synthetic traffic stopped.");
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleTriggerAttack = async (attackType: AttackType) => {
    if (!isAdmin) return;
    setBusy(true);
    setError(null);
    setFeedback(null);
    try {
      const res = await simulatorApi.triggerAttack(attackType);
      setFeedback(
        `Generated ${res.generated_count} synthetic '${res.attack_type}' events in database.`
      );
      await loadStatus();
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRetrainML = async () => {
    if (!isAdmin) return;
    setBusy(true);
    setError(null);
    setFeedback(null);
    try {
      const res = await mlApi.retrain();
      setFeedback(`Retrained IsolationForest model on ${res.training_events} synthetic events.`);
      await loadStatus();
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="border-b border-charcoal pb-4 flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <p className="editorial-label text-slatewarm">Synthetic Telemetry Generator</p>
          <h2 className="font-serif text-4xl font-bold text-charcoal mt-1">
            Attack &amp; Traffic Simulator
          </h2>
        </div>

        <div className="bg-burgundy text-alabaster border border-charcoal px-4 py-2 text-xs">
          <span className="editorial-label text-vermilion mr-2">Synthetic Only</span>
          {status?.synthetic_notice ||
            "All traffic is synthetic and confined to the SecuraAI database."}
        </div>
      </div>

      {error && (
        <div className="border border-vermilion bg-vermilion/10 text-vermilion px-4 py-3 text-sm">
          {error}
        </div>
      )}

      {feedback && (
        <div className="border border-charcoal bg-white px-4 py-3 text-xs font-mono">
          {feedback}
        </div>
      )}

      {/* Normal Traffic & ML Status Row */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 editorial-card p-6 space-y-4">
          <div className="flex items-center justify-between border-b border-editorial pb-3">
            <div>
              <p className="editorial-label text-slatewarm">Background Stream</p>
              <h3 className="font-serif text-2xl font-bold text-charcoal">
                Normal Synthetic Traffic
              </h3>
            </div>
            <span
              className={`px-3 py-1 editorial-label border ${
                status?.running
                  ? "bg-vermilion text-white border-charcoal"
                  : "bg-alabaster text-slatewarm border-editorial"
              }`}
            >
              {status?.running ? "Running" : "Stopped"}
            </span>
          </div>

          <div className="grid grid-cols-2 gap-4 text-xs">
            <div className="editorial-subcard p-3">
              <p className="editorial-label text-slatewarm">Events / Sec</p>
              <p className="font-serif text-3xl font-bold text-vermilion mt-1">
                {status?.events_per_sec ?? rate}
              </p>
            </div>
            <div className="editorial-subcard p-3">
              <p className="editorial-label text-slatewarm">Generated (Session)</p>
              <p className="font-serif text-3xl font-bold text-charcoal mt-1">
                {status?.total_generated ?? 0}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 pt-2">
            <label className="editorial-label text-slatewarm">
              Rate (eps):
              <input
                type="number"
                min={1}
                max={25}
                step={1}
                value={rate}
                disabled={!isAdmin || Boolean(status?.running)}
                onChange={(e) => setRate(Number(e.target.value))}
                className="ml-2 w-20 px-2 py-1 border border-charcoal bg-alabaster text-charcoal font-mono text-xs"
              />
            </label>

            <button
              type="button"
              disabled={!isAdmin || busy || Boolean(status?.running)}
              onClick={() => void handleStart()}
              className="inline-flex items-center gap-1.5 px-4 py-2 bg-burgundy text-alabaster border border-charcoal editorial-label hover:bg-vermilion disabled:opacity-40 transition-colors"
            >
              <Play className="w-3.5 h-3.5" />
              Start Normal Traffic
            </button>

            <button
              type="button"
              disabled={!isAdmin || busy || !status?.running}
              onClick={() => void handleStop()}
              className="inline-flex items-center gap-1.5 px-4 py-2 bg-white text-charcoal border border-charcoal editorial-label hover:bg-alabaster disabled:opacity-40 transition-colors"
            >
              <Square className="w-3.5 h-3.5" />
              Stop Traffic
            </button>
          </div>
        </div>

        <div className="lg:col-span-5 editorial-card p-6 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between border-b border-editorial pb-3">
              <div>
                <p className="editorial-label text-slatewarm">Unsupervised Engine</p>
                <h3 className="font-serif text-2xl font-bold text-charcoal">
                  IsolationForest ML
                </h3>
              </div>
              <Cpu className="w-5 h-5 text-vermilion" />
            </div>

            <div className="mt-4 space-y-2 text-xs">
              <div className="flex justify-between">
                <span className="text-slatewarm">Model Ready</span>
                <span className="font-mono font-semibold">
                  {mlStatus?.model_ready ? "Yes" : "Unavailable"}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-slatewarm">Training Events</span>
                <span className="font-mono">
                  {String(mlStatus?.metadata?.training_events ?? "-")}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-slatewarm">60s Windows</span>
                <span className="font-mono">
                  {String(mlStatus?.metadata?.training_windows ?? "-")}
                </span>
              </div>
            </div>
          </div>

          <button
            type="button"
            disabled={!isAdmin || busy}
            onClick={() => void handleRetrainML()}
            className="mt-5 w-full py-2.5 border border-charcoal bg-alabaster text-charcoal editorial-label hover:bg-burgundy hover:text-white disabled:opacity-40 transition-colors"
          >
            Retrain ML Baseline (Admin)
          </button>
        </div>
      </div>

      {/* 6 Synthetic Attack Triggers */}
      <div>
        <div className="mb-3">
          <p className="editorial-label text-slatewarm">Controlled Demonstration</p>
          <h3 className="font-serif text-2xl font-bold text-charcoal">
            Synthetic Attack Burst Triggers
          </h3>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {ATTACK_CARDS.map((card) => (
            <div
              key={card.type}
              className="editorial-card p-5 flex flex-col justify-between"
            >
              <div>
                <p className="editorial-label text-vermilion">Synthetic Burst</p>
                <h4 className="font-serif text-xl font-bold text-charcoal mt-1">
                  {card.title}
                </h4>
                <p className="mt-2 text-xs text-slatewarm leading-relaxed">
                  {card.desc}
                </p>
              </div>

              <button
                type="button"
                disabled={!isAdmin || busy}
                onClick={() => void handleTriggerAttack(card.type)}
                className="mt-4 w-full py-2 bg-vermilion text-white border border-charcoal editorial-label inline-flex items-center justify-center gap-1.5 hover:bg-burgundy disabled:opacity-40 transition-colors"
              >
                <Zap className="w-3.5 h-3.5" />
                Launch {card.title}
              </button>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
