import { useState } from "react";
import type { Finding, Report, RunDetail, TreeNode } from "../api";
import { Badge, ScoreRing, formatScore } from "./ui";

export type Tab = "compliance" | "findings" | "tree" | "delta";

const TABS: [Tab, string][] = [
  ["compliance", "Compliance"],
  ["findings", "Findings"],
  ["tree", "Files"],
  ["delta", "Before / After"],
];

interface Props {
  run: RunDetail | null;
  report: Report | null;
  // Findings seen earlier in this session, so resolved ones still have details.
  known: Map<string, Finding>;
  tab: Tab;
  statusFilter: string;
  onTab: (tab: Tab) => void;
  onStatusFilter: (value: string) => void;
  onExport: (format: "markdown" | "json") => void;
}

function Select({ label, value, options, onChange }: {
  label: string;
  value: string;
  options: string[];
  onChange: (v: string) => void;
}) {
  return (
    <select className="field" aria-label={label} value={value} onChange={(e) => onChange(e.target.value)}>
      <option value="all">{label}: all</option>
      {options.map((o) => <option key={o} value={o}>{o}</option>)}
    </select>
  );
}

function Compliance({ report, statusFilter, onStatusFilter, onExport }: Props & { report: Report }) {
  const s = report.summary;
  return (
    <>
      <ScoreRing summary={s} />
      <div className="grid grid-cols-3 gap-2 text-center">
        {([["PASS", s.passed, "text-pass"], ["FAIL", s.failed, "text-fail"], ["MANUAL_REVIEW", s.manual_review, "text-warn"]] as const).map(
          ([label, value, tone]) => (
            <div key={label} className="card">
              <div className={`text-xl font-semibold ${tone}`}>{value}</div>
              <div className="text-[10px] text-muted">{label}</div>
            </div>
          ),
        )}
      </div>
      <div className="flex gap-2">
        <button type="button" className="btn flex-1" onClick={() => onExport("markdown")}>Export Markdown</button>
        <button type="button" className="btn flex-1" onClick={() => onExport("json")}>Export JSON</button>
      </div>
      <Select label="Status" value={statusFilter} options={["fail", "manual_review", "pass"]} onChange={onStatusFilter} />
      {report.control_results
        .filter((c) => statusFilter === "all" || c.status === statusFilter)
        .map((c) => (
          <div key={c.control_id} className="card space-y-1">
            <div className="flex items-start justify-between gap-2">
              <strong>{c.control_id}: {c.title}</strong>
              <Badge tone={c.status}>{c.status}</Badge>
            </div>
            <div className="text-xs text-muted">{c.domain} · {c.official_clause_reference}</div>
            <p>{c.reason}</p>
            {c.evidence.map((e, i) => (
              <div key={`${e.finding_id}-${i}`}>
                <div className="text-xs text-muted">
                  [{e.severity}] {e.scanner}:{e.rule_id} at {e.file_path}{e.line_number ? `:${e.line_number}` : ""}
                </div>
                {e.redacted_snippet && <pre className="code">{e.redacted_snippet}</pre>}
              </div>
            ))}
          </div>
        ))}
      {report.unmapped_findings.length > 0 && (
        <details className="card">
          <summary className="cursor-pointer">Unmapped findings ({report.unmapped_findings_count})</summary>
          {report.unmapped_findings.map((e, i) => (
            <div key={`${e.finding_id}-${i}`} className="mt-2 text-xs">
              {e.scanner}:{e.rule_id} · {e.file_path}
              {e.redacted_snippet && <pre className="code">{e.redacted_snippet}</pre>}
            </div>
          ))}
        </details>
      )}
      <details className="card">
        <summary className="cursor-pointer">Excluded controls ({report.excluded_controls.length})</summary>
        {report.excluded_controls.map((x) => (
          <div key={x.id} className="mt-2">
            <strong>{x.id}: {x.title}</strong>
            <p className="text-xs text-muted">{x.official_clause_reference} — {x.reason}</p>
          </div>
        ))}
      </details>
    </>
  );
}

function Findings({ run }: { run: RunDetail }) {
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("all");
  const [scanner, setScanner] = useState("all");
  const q = query.trim().toLowerCase();
  const shown = run.findings.filter(
    (f) =>
      (severity === "all" || f.severity === severity) &&
      (scanner === "all" || f.scanner === scanner) &&
      (!q || `${f.rule_id} ${f.title} ${f.file_path}`.toLowerCase().includes(q)),
  );
  return (
    <>
      <input className="field" type="search" placeholder="Search findings..." aria-label="Search findings"
        value={query} onChange={(e) => setQuery(e.target.value)} />
      <div className="flex gap-2">
        <Select label="Severity" value={severity} options={["critical", "high", "medium", "low", "info"]} onChange={setSeverity} />
        <Select label="Scanner" value={scanner} options={["bandit", "semgrep", "pip-audit", "custom"]} onChange={setScanner} />
      </div>
      {shown.length === 0 && <p className="text-muted">No findings match.</p>}
      <table className="w-full text-left text-xs">
        <tbody>
          {shown.map((f) => (
            <tr key={f.id} className="border-b border-line align-top">
              <td className="py-2 pr-2"><Badge tone={f.severity}>{f.severity}</Badge></td>
              <td className="py-2 break-all">
                <div className="font-medium">{f.title}</div>
                <div className="text-muted">{f.scanner}:{f.rule_id} · {f.file_path}{f.line_number ? `:${f.line_number}` : ""}</div>
                {f.evidence && <pre className="code mt-1">{f.evidence}</pre>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

function Tree({ node, counts }: { node: TreeNode; counts: Record<string, number> }) {
  const badge = counts[node.path] ? <Badge tone="fail">{counts[node.path]}</Badge> : null;
  if (node.type !== "directory") {
    return <div className={`py-0.5 ${badge ? "text-fail" : ""}`}>📄 {node.name} {badge}</div>;
  }
  return (
    <details open>
      <summary className="cursor-pointer py-0.5">📁 {node.name}/</summary>
      <div className="ml-4 border-l border-line pl-2">
        {node.children?.map((c) => <Tree key={c.path} node={c} counts={counts} />)}
      </div>
    </details>
  );
}

function Delta({ run, known }: { run: RunDetail; known: Map<string, Finding> }) {
  const c = run.comparison;
  if (!c || run.status !== "rescanned") return <p className="text-muted">Rescan after applying patches to compare before and after.</p>;
  const before = run.baseline_compliance_summary;
  return (
    <>
      <div className="grid grid-cols-2 gap-2 text-center">
        {([["Before", before], ["After", run.compliance_summary]] as const).map(([label, s]) => (
          <div key={label} className="card">
            <div className="text-xs text-muted">{label}</div>
            <div className="text-2xl font-semibold">{formatScore(s)}</div>
          </div>
        ))}
      </div>
      {([["Resolved", c.resolved, "pass"], ["Unchanged", c.unchanged, "manual_review"], ["Introduced", c.introduced, "fail"]] as const).map(
        ([title, ids, tone]) => (
          <div key={title} className="card">
            <strong>{title}</strong> <Badge tone={tone}>{ids.length}</Badge>
            <ul className="mt-1 text-xs break-all">
              {ids.map((id) => {
                const f = known.get(id);
                return <li key={id}>{f ? `${f.title} — ${f.file_path}` : id}</li>;
              })}
            </ul>
          </div>
        ),
      )}
    </>
  );
}

export default function Inspector(props: Props) {
  const { run, report, tab } = props;
  const counts: Record<string, number> = {};
  run?.findings.forEach((f) => {
    counts[f.file_path] = (counts[f.file_path] ?? 0) + 1;
  });
  return (
    <aside className="flex w-96 shrink-0 flex-col border-l border-line bg-panel" aria-label="Inspector">
      <div className="flex border-b border-line" role="tablist">
        {TABS.map(([id, label]) => (
          <button key={id} type="button" role="tab" aria-selected={tab === id}
            className={`flex-1 px-2 py-3 text-xs ${tab === id ? "border-b-2 border-accent font-semibold" : "text-muted"}`}
            onClick={() => props.onTab(id)}>
            {label}
          </button>
        ))}
      </div>
      <div className="flex-1 space-y-3 overflow-y-auto p-3">
        {!run && <p className="text-muted">Upload or select a project to inspect it.</p>}
        {run && tab === "compliance" && (report
          ? <Compliance {...props} report={report} />
          : <p className="text-muted">No compliance report.</p>)}
        {run && tab === "findings" && <Findings key={run.run_id} run={run} />}
        {run && tab === "tree" && (run.project_tree
          ? <Tree node={run.project_tree} counts={counts} />
          : <p className="text-muted">No file tree.</p>)}
        {run && tab === "delta" && <Delta run={run} known={props.known} />}
      </div>
    </aside>
  );
}
