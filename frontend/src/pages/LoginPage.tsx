import React, { useState } from "react";
import { Shield } from "lucide-react";
import { Navigate, useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { extractErrorMessage } from "../services/api";

export const LoginPage: React.FC = () => {
  const { isAuthenticated, login } = useAuth();
  const navigate = useNavigate();

  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (isAuthenticated) {
    return <Navigate to="/" replace />;
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username.trim() || !password) {
      setError("Please enter both username and password.");
      return;
    }
    setError(null);
    setSubmitting(true);
    try {
      await login(username.trim(), password);
      navigate("/");
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-burgundy p-4 sm:p-8 flex items-center justify-center">
      <div className="w-full max-w-4xl bg-alabaster border border-charcoal grid grid-cols-1 md:grid-cols-12">
        {/* Left Editorial Masthead */}
        <div className="md:col-span-6 p-8 sm:p-10 flex flex-col justify-between border-b md:border-b-0 md:border-r border-charcoal">
          <div>
            <div className="flex items-center justify-between text-slatewarm">
              <span className="editorial-label">Security Operations Center</span>
              <span className="editorial-label">Edition 01</span>
            </div>

            <div className="mt-10 mb-8">
              <h1 className="font-serif text-5xl sm:text-6xl font-bold leading-[0.95] tracking-tight text-vermilion uppercase">
                Secura
                <br />
                AI SOC
              </h1>
              <p className="mt-4 text-sm text-slatewarm leading-relaxed max-w-sm">
                Continuous synthetic log monitoring, hybrid rule &amp; IsolationForest
                anomaly detection, simulated IP mitigation, and OpenAI-assisted
                triage.
              </p>
            </div>
          </div>

          <div className="bg-vermilion text-white border border-charcoal p-4">
            <div className="flex items-center gap-2 editorial-label text-white/90">
              <Shield className="w-4 h-4" />
              Educational Demonstration Environment
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-white/95">
              Traffic generation uses reserved synthetic ranges and IP blocking is
              an application-level simulation.
            </p>
          </div>
        </div>

        {/* Right Login Form */}
        <div className="md:col-span-6 bg-white p-8 sm:p-10 flex flex-col justify-center">
          <p className="editorial-label text-slatewarm">Authorized Access</p>
          <h2 className="font-serif text-3xl font-bold text-charcoal mt-1">
            Operator Sign In
          </h2>

          <form onSubmit={handleSubmit} className="mt-6 space-y-4">
            <div>
              <label
                htmlFor="username"
                className="block editorial-label text-charcoal mb-1.5"
              >
                Username
              </label>
              <input
                id="username"
                type="text"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="admin"
                className="w-full px-3.5 py-2.5 bg-alabaster border border-charcoal text-sm focus:outline-none focus:ring-1 focus:ring-vermilion"
              />
            </div>

            <div>
              <label
                htmlFor="password"
                className="block editorial-label text-charcoal mb-1.5"
              >
                Password
              </label>
              <input
                id="password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full px-3.5 py-2.5 bg-alabaster border border-charcoal text-sm focus:outline-none focus:ring-1 focus:ring-vermilion"
              />
            </div>

            {error && (
              <div
                role="alert"
                className="border border-vermilion bg-vermilion/10 text-vermilion px-3 py-2 text-xs font-medium"
              >
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="w-full bg-burgundy text-alabaster py-3 editorial-label border border-charcoal hover:bg-vermilion disabled:opacity-50 transition-colors"
            >
              {submitting ? "Authenticating..." : "Enter SOC Console"}
            </button>
          </form>

          <p className="mt-6 text-[11px] text-slatewarm leading-relaxed border-t border-editorial pt-4">
            Demo session note: JWT tokens are stored in browser{" "}
            <code className="font-mono">localStorage</code> for cross-origin
            educational deployment and are never placed in URLs.
          </p>
        </div>
      </div>
    </div>
  );
};
