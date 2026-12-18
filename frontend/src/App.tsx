import { useCallback, useEffect, useRef, useState } from "react";
import { api, type Finding, type Patch, type Report, type RunDetail, type RunSummary } from "./api";
import Inspector, { type Tab } from "./components/Inspector";
import Sidebar from "./components/Sidebar";
import Stream, { type Message } from "./components/Stream";

const HELP =
  "Try: 'Propose fixes', 'Explain PISF-IV-01', 'Show failing controls', 'Rescan after patches', 'Export markdown'.";
const SEVERITIES = ["critical", "high", "medium", "low", "info"];

export default function App() {
  const [runs, setRuns] = useState<RunSummary[]>([]);
  const [run, setRun] = useState<RunDetail | null>(null);
  const [report, setReport] = useState<Report | null>(null);
  const [diffs, setDiffs] = useState<Record<string, string>>({});
  const [messages, setMessages] = useState<Message[]>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [apiOnline, setApiOnline] = useState<boolean | null>(null);
  const [tab, setTab] = useState<Tab>("compliance");
  const [statusFilter, setStatusFilter] = useState("all");
  const [showSidebar, setShowSidebar] = useState(true);
  const [showInspector, setShowInspector] = useState(true);
  const [theme, setTheme] = useState(() => localStorage.getItem("complai-theme") ?? "dark");
  const known = useRef(new Map<string, Finding>());
  // Finding id -> control ids, kept so resolved findings keep their control badge.
  const controlsSeen = useRef(new Map<string, Set<string>>());
  const latest = useRef(0); // drops responses for a run the user has navigated away from

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("complai-theme", theme);
  }, [theme]);

  const refreshRuns = useCallback(async () => setRuns(await api.listRuns()), []);

  useEffect(() => {
    api.health().then(() => setApiOnline(true), () => setApiOnline(false));
    refreshRuns().catch((e: Error) => setError(`Could not load runs: ${e.message}`));
  }, [refreshRuns]);

  async function loadRun(id: string) {
    const ticket = ++latest.current;
    const [detail, nextReport, patches] = await Promise.all([
      api.getRun(id),
      api.getReport(id).catch(() => null),
      api.getPatches(id),
    ]);
    if (ticket !== latest.current) return;
    detail.findings.forEach((f) => known.current.set(f.id, f));
    nextReport?.control_results.forEach((c) =>
      c.evidence.forEach((e) => {
        const ids = controlsSeen.current.get(e.finding_id) ?? new Set<string>();
        controlsSeen.current.set(e.finding_id, ids.add(c.control_id));
      }),
    );
    setRun(detail);
    setReport(nextReport);
    setDiffs(Object.fromEntries(patches.proposals.map((p) => [p.patch_id, p.diff_preview])));
  }

  // One action at a time; every failure ends up in the status banner.
  async function act(label: string, work: () => Promise<void>) {
    setBusy(label);
    setError("");
    try {
      await work();
    } catch (e) {
      setError(`${label} failed: ${(e as Error).message}`);
    } finally {
      setBusy(null);
    }
  }

  function reset() {
    latest.current++;
    setRun(null);
    setReport(null);
    setMessages([]);
    setError("");
  }

  const select = (id: string) => {
    setMessages([]);
    void act("Loading run", () => loadRun(id));
  };

  const upload = (file: File) => {
    if (!file.name.toLowerCase().endsWith(".zip")) {
      setError("Only .zip archives are supported.");
      return;
    }
    void act("Scan", async () => {
      // A rejected upload still leaves a "failed" run in the history.
      const detail = await api.createRun(file).finally(refreshRuns);
      setMessages([]);
      await loadRun(detail.run_id);
      await refreshRuns();
    });
  };

  const onRun = (label: string, work: (id: string) => Promise<unknown>) => {
    if (!run || busy) return;
    void act(label, async () => {
      await work(run.run_id);
      await loadRun(run.run_id);
      await refreshRuns();
    });
  };

  const propose = () =>
    onRun("Remediation", async (id) => {
      const { proposals } = await api.remediate(id);
      setMessages((m) => [...m, { role: "assistant", text: proposals.length
        ? `Proposed ${proposals.length} patch(es). Review each diff before approving.`
        : "No new patch proposals." }]);
    });
  const rescan = () =>
    onRun("Rescan", async (id) => {
      await api.rescan(id);
      setTab("delta");
    });
  const exportReport = (format: "markdown" | "json") => {
    if (run) void act("Export", () => api.download(run.run_id, format));
  };

  const failing = report?.control_results.filter((c) => c.status === "fail") ?? [];
  const showFailing = () => {
    setTab("compliance");
    setStatusFilter("fail");
    setShowInspector(true);
  };

  function ask(text: string) {
    const lower = text.toLowerCase();
    let reply = HELP;
    const control = report?.control_results.find(
      (c) => c.control_id === text.match(/PISF-[A-Z]{2}-\d{2}/i)?.[0].toUpperCase(),
    );
    if (!run) reply = "Upload or select a scanned project first.";
    else if (control) {
      reply = [
        `${control.control_id}: ${control.title} [${control.status}]`,
        `${control.domain} · ${control.official_clause_reference}`,
        control.reason,
        ...control.evidence.map((e) => `• ${e.rule_id} at ${e.file_path}:${e.line_number ?? "-"}`),
      ].join("\n");
    } else if (lower.includes("propose") || lower.startsWith("fix")) {
      reply = "Proposing fixes, most severe findings first.";
      propose();
    } else if (lower.includes("rescan")) {
      reply = "Rescanning the working copy.";
      rescan();
    } else if (lower.includes("export")) {
      reply = "Exporting report.";
      exportReport(lower.includes("json") ? "json" : "markdown");
    } else if (lower.includes("fail")) {
      reply = failing.length
        ? failing.map((c) => `• ${c.control_id} (${c.title}): ${c.reason}`).join("\n")
        : "No controls failed.";
      showFailing();
    }
    setMessages((m) => [...m, { role: "user", text }, { role: "assistant", text: reply }]);
  }

  const patchFindings = (p: Patch) =>
    [...known.current.values()].filter((f) => f.file_path === p.file_path && p.rule_ids.includes(f.rule_id));

  return (
    <div className="flex h-screen overflow-hidden">
      {showSidebar && (
        <Sidebar runs={runs} activeId={run?.run_id ?? null} apiOnline={apiOnline}
          onNew={reset} onSelect={select}
          onToggleTheme={() => setTheme(theme === "dark" ? "light" : "dark")}
          onDelete={(r) => {
            if (!window.confirm(`Delete the run for ${r.project_name}? This cannot be undone.`)) return;
            void act("Delete", async () => {
              await api.deleteRun(r.run_id);
              if (run?.run_id === r.run_id) reset();
              await refreshRuns();
            });
          }} />
      )}
      <main className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center gap-3 border-b border-line px-4 py-2">
          <button type="button" className="btn" aria-label="Toggle sidebar" onClick={() => setShowSidebar(!showSidebar)}>☰</button>
          <h1 className="mr-auto truncate font-serif text-base">{run?.project_name ?? "New PISF 2026 Assessment"}</h1>
          <button type="button" className="btn" onClick={() => setShowInspector(!showInspector)}>Inspector</button>
        </header>
        <section className="flex-1 overflow-y-auto p-4" aria-live="polite">
          <Stream run={run} diffs={diffs} messages={messages} busy={busy}
            onUpload={upload} onPropose={propose} onRescan={rescan} onShowFailing={showFailing}
            onDecide={(patchId, action) => onRun(`Patch ${action}`, (id) => api.decide(id, patchId, action))}
            severityOf={(p) => {
              const found = patchFindings(p).map((f) => f.severity);
              return SEVERITIES.find((s) => found.includes(s));
            }}
            controlsOf={(p) => [
              ...new Set(patchFindings(p).flatMap((f) => [...(controlsSeen.current.get(f.id) ?? [])])),
            ]} />
        </section>
        <footer className="border-t border-line p-3">
          {(busy || error) && (
            <p role="status" className={`mb-2 text-xs ${error ? "text-fail" : "text-muted"}`}>
              {error || `${busy}...`}
            </p>
          )}
          <form className="mx-auto flex max-w-3xl gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              const input = e.currentTarget.elements.namedItem("prompt") as HTMLInputElement;
              const text = input.value.trim();
              input.value = "";
              if (text) ask(text);
            }}>
            <input name="prompt" className="field" autoComplete="off" aria-label="Prompt"
              placeholder="Propose fixes, explain PISF-IV-01, rescan..." />
            <button type="submit" className="btn btn-primary">Send</button>
          </form>
        </footer>
      </main>
      {showInspector && (
        <Inspector run={run} report={report} known={known.current} tab={tab} statusFilter={statusFilter}
          onTab={setTab} onStatusFilter={setStatusFilter} onExport={exportReport} />
      )}
    </div>
  );
}
