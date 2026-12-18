import { useState } from "react";
import type { RunSummary } from "../api";
import { Badge, formatScore } from "./ui";

interface Props {
  runs: RunSummary[];
  activeId: string | null;
  apiOnline: boolean | null;
  onNew: () => void;
  onSelect: (id: string) => void;
  onDelete: (run: RunSummary) => void;
  onToggleTheme: () => void;
}

export default function Sidebar(props: Props) {
  const [query, setQuery] = useState("");
  const q = query.trim().toLowerCase();
  const runs = props.runs.filter(
    (r) => !q || r.project_name.toLowerCase().includes(q) || r.run_id.includes(q),
  );
  return (
    <aside className="flex w-64 shrink-0 flex-col gap-3 border-r border-line bg-panel p-3"
      aria-label="Analysis runs">
      <div className="font-serif text-lg">
        Compl-AI <span className="text-xs text-muted">PISF 2026</span>
      </div>
      <button type="button" className="btn btn-primary" onClick={props.onNew}>
        + New Analysis
      </button>
      <input className="field" type="search" placeholder="Search runs..." aria-label="Search runs"
        value={query} onChange={(e) => setQuery(e.target.value)} />
      <ul className="flex-1 space-y-1 overflow-y-auto">
        {runs.length === 0 && <li className="text-muted">{q ? "No matching runs." : "No runs yet."}</li>}
        {runs.map((r) => (
          <li key={r.run_id}
            className={`group flex items-start gap-1 rounded-lg p-2 hover:bg-subtle ${r.run_id === props.activeId ? "bg-subtle" : ""}`}>
            <button type="button" className="min-w-0 flex-1 text-left" onClick={() => props.onSelect(r.run_id)}>
              <div className="truncate font-medium">{r.project_name}</div>
              <div className="text-xs text-muted">{new Date(r.created_at).toLocaleString()}</div>
              <Badge>{formatScore(r.compliance_summary)}</Badge>
            </button>
            <button type="button" className="px-1 text-muted hover:text-fail"
              aria-label={`Delete ${r.project_name}`} onClick={() => props.onDelete(r)}>
              ×
            </button>
          </li>
        ))}
      </ul>
      <div className="flex items-center justify-between text-xs">
        <span className={props.apiOnline === false ? "text-fail" : "text-muted"}>
          {props.apiOnline === null ? "Checking API..." : props.apiOnline ? "● API connected" : "● API offline"}
        </span>
        <button type="button" className="btn" onClick={props.onToggleTheme}>
          Theme
        </button>
      </div>
    </aside>
  );
}
