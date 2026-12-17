import React from "react";
import { AlertTriangle, X } from "lucide-react";
import { useNavigate } from "react-router-dom";
import { useStream } from "../context/StreamContext";

export const ToastContainer: React.FC = () => {
  const { toasts, dismissToast } = useStream();
  const navigate = useNavigate();

  if (toasts.length === 0) return null;

  return (
    <div
      className="fixed top-5 right-5 z-50 flex flex-col gap-2 max-w-sm w-full pointer-events-none"
      aria-live="polite"
    >
      {toasts.map((toast) => (
        <div
          key={toast.id}
          className="pointer-events-auto bg-vermilion text-white border border-charcoal p-4 flex items-start gap-3"
        >
          <AlertTriangle className="w-5 h-5 shrink-0 mt-0.5" />
          <div className="flex-1 min-w-0">
            <p className="editorial-label text-white/90">{toast.title}</p>
            <p className="text-sm font-medium mt-0.5">{toast.message}</p>
            {toast.incidentId && (
              <button
                type="button"
                onClick={() => {
                  navigate(`/incidents/${toast.incidentId}`);
                  dismissToast(toast.id);
                }}
                className="mt-2 text-[11px] uppercase tracking-widest underline font-semibold hover:text-alabaster"
              >
                Inspect Incident &rarr;
              </button>
            )}
          </div>
          <button
            type="button"
            aria-label="Dismiss notification"
            onClick={() => dismissToast(toast.id)}
            className="text-white/80 hover:text-white"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      ))}
    </div>
  );
};
