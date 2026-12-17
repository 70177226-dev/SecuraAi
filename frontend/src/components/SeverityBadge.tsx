import React from "react";

export const SeverityBadge: React.FC<{ severity: string }> = ({ severity }) => {
  const norm = severity.toLowerCase();
  if (norm === "critical") {
    return (
      <span className="inline-block bg-vermilion text-white px-2 py-0.5 text-[11px] font-semibold uppercase tracking-widest border border-charcoal">
        Critical
      </span>
    );
  }
  if (norm === "high") {
    return (
      <span className="inline-block bg-burgundy text-alabaster px-2 py-0.5 text-[11px] font-semibold uppercase tracking-widest border border-charcoal">
        High
      </span>
    );
  }
  if (norm === "medium") {
    return (
      <span className="inline-block bg-alabaster text-charcoal px-2 py-0.5 text-[11px] font-semibold uppercase tracking-widest border border-charcoal">
        Medium
      </span>
    );
  }
  return (
    <span className="inline-block bg-white text-slatewarm px-2 py-0.5 text-[11px] font-semibold uppercase tracking-widest border border-editorial">
      {severity}
    </span>
  );
};

export const StatusBadge: React.FC<{ status: string }> = ({ status }) => {
  const norm = status.toLowerCase();
  if (norm === "open") {
    return (
      <span className="inline-block bg-vermilion/10 text-vermilion border border-vermilion px-2 py-0.5 text-[11px] font-semibold uppercase tracking-widest">
        Open
      </span>
    );
  }
  if (norm === "mitigated") {
    return (
      <span className="inline-block bg-burgundy text-alabaster border border-burgundy px-2 py-0.5 text-[11px] font-semibold uppercase tracking-widest">
        Mitigated
      </span>
    );
  }
  return (
    <span className="inline-block bg-alabaster text-slatewarm border border-editorial px-2 py-0.5 text-[11px] font-semibold uppercase tracking-widest">
      {status}
    </span>
  );
};
