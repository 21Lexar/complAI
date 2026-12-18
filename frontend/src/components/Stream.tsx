import { useState } from "react";
import type { Patch, RunDetail } from "../api";
import { Badge, DiffView, formatScore } from "./ui";

export interface Message {
  role: "user" | "assistant";
  text: string;
}

interface Props {
  run: RunDetail | null;
  diffs: Record<string, string>;
  severityOf: (patch: Patch) => string | undefined;
  controlsOf: (patch: Patch) => string[];
  messages: Message[];
  busy: string | null;
  onUpload: (file: File) => void;
  onPropose: () => void;
  onRescan: () => void;
  onDecide: (patchId: string, action: "approve" | "reject") => void;
  onShowFailing: () => void;
}

function StepCard({ title, done, detail }: { title: string; done: boolean; detail: string }) {
  return (
    <details className="card py-2">
      <summary className="cursor-pointer">
        <span className={done ? "text-pass" : "text-muted"}>{done ? "✓" : "○"}</span> {title}
      </summary>
      <p className="mt-1 text-xs text-muted">{detail}</p>
    </details>
  );
}

function Dropzone({ busy, onUpload }: Pick<Props, "busy" | "onUpload">) {
  const [over, setOver] = useState(false);
  return (
    <div className="mx-auto max-w-xl pt-16 text-center">
      <h2 className="font-serif text-2xl">Analyze a Python project against PISF 2026</h2>
      <p className="mt-2 text-muted">
        The archive is sandboxed, scanned by 5 scanners and mapped to PISF 2026 controls. Patches are
        only applied to a separate working copy, after you approve them.
      </p>
      <label
        className={`mt-6 block cursor-pointer rounded-2xl border-2 border-dashed p-10 transition ${over ? "border-accent bg-subtle" : "border-line"}`}
        onDragOver={(e) => {
          e.preventDefault();
          setOver(true);
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault();
          setOver(false);
          const file = e.dataTransfer.files[0];
          if (file && !busy) onUpload(file);
        }}>
        <span className="block font-medium">Drop a .zip archive here or click to browse</span>
        <span className="btn btn-primary mt-4 inline-block">Analyze against PISF 2026</span>
        <input type="file" accept=".zip,application/zip" className="sr-only" disabled={!!busy}
          onChange={(e) => {
            const file = e.target.files?.[0];
            e.target.value = "";
            if (file) onUpload(file);
          }} />
      </label>
    </div>
  );
}

export default function Stream(props: Props) {
  const { run, busy } = props;
  const chat = props.messages.map((m, i) => (
    <div key={i} className={m.role === "user" ? "ml-auto max-w-[80%] rounded-2xl bg-subtle px-4 py-2" : "card whitespace-pre-wrap"}>
      {m.text}
    </div>
  ));
  if (!run) {
    return (
      <div className="space-y-3">
        <Dropzone busy={busy} onUpload={props.onUpload} />
        {chat}
      </div>
    );
  }

  const applied = run.patches.filter((p) => p.status === "applied").length;
  const scanners = run.scanner_statuses.map((s) => `${s.scanner_id}: ${s.status} (${s.finding_count})`);
  const s = run.compliance_summary;
  return (
    <div className="mx-auto max-w-3xl space-y-3">
      <div className="space-y-1">
        <StepCard title="Archive Validated" done detail="Size, type, traversal and zip-bomb checks passed." />
        <StepCard title="Sandboxed & Filtered" done detail="Extracted into an isolated per-run directory." />
        <StepCard title="5 Scanners Executed"
          done={scanners.length > 0 && run.scanner_statuses.every((x) => x.status === "completed")} detail={scanners.join(" · ") || "Not run yet."} />
        <StepCard title="PISF 2026 Assessed" done={!!s}
          detail={s ? `${s.passed} passed, ${s.failed} failed, ${s.manual_review} manual review.` : "No assessment."} />
        <StepCard title="Patches Proposed" done={run.patches.length > 0}
          detail={`${run.patches.length} proposed, ${applied} applied.`} />
        <StepCard title="Rescan Verified" done={run.status === "rescanned"}
          detail={run.status === "rescanned" && run.comparison ? `${run.comparison.resolved.length} resolved, ${run.comparison.introduced.length} introduced.` : "Rescan after applying patches."} />
      </div>

      <div className="card space-y-2">
        <p>
          Compliance score <strong>{formatScore(s)}</strong> with {run.finding_count} findings.
        </p>
        <div className="flex flex-wrap gap-2">
          <button type="button" className="btn btn-primary" disabled={!!busy || run.finding_count === 0}
            onClick={props.onPropose}>
            Propose fixes
          </button>
          <button type="button" className="btn" disabled={!!busy} onClick={props.onRescan}>
            Rescan after patches
          </button>
          <button type="button" className="btn" onClick={props.onShowFailing}>
            View failing controls
          </button>
        </div>
      </div>

      {run.patches.map((p) => {
        const severity = props.severityOf(p);
        return (
          <div key={p.patch_id} className="card space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <strong className="mr-auto font-mono text-xs">{p.file_path}</strong>
              {props.controlsOf(p).map((c) => <Badge key={c}>{c}</Badge>)}
              {severity && <Badge tone={severity}>{severity}</Badge>}
              <Badge tone={p.status}>{p.status}</Badge>
            </div>
            <p className="text-muted">{p.summary}</p>
            {props.diffs[p.patch_id]
              ? <DiffView diff={props.diffs[p.patch_id]} />
              : <p className="text-xs text-muted">No diff preview available.</p>}
            {(p.status === "proposed" || p.status === "approved") && (
              <div className="flex gap-2">
                <button type="button" className="btn btn-primary" disabled={!!busy || !props.diffs[p.patch_id]}
                  onClick={() => props.onDecide(p.patch_id, "approve")}>
                  Approve &amp; Apply
                </button>
                <button type="button" className="btn" disabled={!!busy}
                  onClick={() => props.onDecide(p.patch_id, "reject")}>
                  Reject
                </button>
              </div>
            )}
          </div>
        );
      })}
      {chat}
    </div>
  );
}
