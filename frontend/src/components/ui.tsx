import type { ReactNode } from "react";
import type { Summary } from "../api";

// Every value below is rendered as React text, which escapes it. Never add raw HTML sinks:
// file names, snippets and LLM text come from untrusted uploads.

const TONES: Record<string, string> = {
  pass: "text-pass",
  applied: "text-pass",
  completed: "text-pass",
  low: "text-info",
  fail: "text-fail",
  failed: "text-fail",
  rejected: "text-fail",
  critical: "text-fail",
  high: "text-fail",
  manual_review: "text-warn",
  proposed: "text-warn",
  approved: "text-warn",
  medium: "text-warn",
};

export function Badge({ tone, children }: { tone?: string; children: ReactNode }) {
  return (
    <span
      className={`inline-block rounded-full border border-line px-2 py-0.5 text-[11px] font-medium ${TONES[tone ?? ""] ?? "text-muted"}`}
    >
      {children}
    </span>
  );
}

export const formatScore = (s: Summary | null | undefined) =>
  s?.compliance_score == null ? "N/A" : `${s.compliance_score.toFixed(1)}%`;

export function ScoreRing({ summary }: { summary: Summary }) {
  const score = Math.max(0, Math.min(100, summary.compliance_score ?? 0));
  const circumference = 2 * Math.PI * 42;
  return (
    <svg viewBox="0 0 100 100" className="mx-auto h-32 w-32" role="img"
      aria-label={`Compliance score ${formatScore(summary)}`}>
      <circle cx="50" cy="50" r="42" fill="none" strokeWidth="8" className="stroke-subtle" />
      <circle cx="50" cy="50" r="42" fill="none" strokeWidth="8" strokeLinecap="round"
        className="stroke-accent transition-all duration-700" transform="rotate(-90 50 50)"
        strokeDasharray={circumference} strokeDashoffset={circumference * (1 - score / 100)} />
      <text x="50" y="55" textAnchor="middle" className="fill-ink text-[15px] font-semibold">
        {formatScore(summary)}
      </text>
    </svg>
  );
}

export function DiffView({ diff }: { diff: string }) {
  return (
    <div className="code max-h-80 overflow-auto">
      {diff.split("\n").map((line, i) => {
        let tone = "";
        if (line.startsWith("+") && !line.startsWith("+++")) tone = "bg-pass/15 text-pass";
        else if (line.startsWith("-") && !line.startsWith("---")) tone = "bg-fail/15 text-fail";
        else if (line.startsWith("@@")) tone = "text-info";
        return (
          <div key={i} className={tone}>
            {line || " "}
          </div>
        );
      })}
    </div>
  );
}
