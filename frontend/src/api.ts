// Typed client for the FastAPI backend (see backend/api/schemas.py).

export interface Summary {
  total_controls: number;
  passed: number;
  failed: number;
  manual_review: number;
  compliance_score: number | null;
}

export interface Finding {
  id: string;
  scanner: string;
  rule_id: string;
  title: string;
  severity: string;
  file_path: string;
  line_number: number | null;
  evidence: string;
}

export interface TreeNode {
  name: string;
  path: string;
  type: string;
  children?: TreeNode[];
}

export interface Patch {
  patch_id: string;
  file_path: string;
  rule_ids: string[];
  summary: string;
  status: string;
}

export interface Proposal extends Patch {
  diff_preview: string;
}

export interface RunSummary {
  run_id: string;
  project_name: string;
  status: string;
  created_at: string;
  finding_count: number;
  compliance_summary: Summary | null;
}

export interface RunDetail extends RunSummary {
  findings: Finding[];
  scanner_statuses: { scanner_id: string; status: string; finding_count: number }[];
  project_tree: TreeNode | null;
  patches: Patch[];
  comparison: { resolved: string[]; introduced: string[]; unchanged: string[] } | null;
  baseline_compliance_summary: Summary | null;
}

export interface Evidence {
  finding_id: string;
  scanner: string;
  rule_id: string;
  file_path: string;
  line_number: number | null;
  redacted_snippet: string;
  severity: string;
}

export interface Control {
  control_id: string;
  title: string;
  domain: string;
  official_clause_reference: string;
  status: "pass" | "fail" | "manual_review";
  reason: string;
  evidence: Evidence[];
}

export interface Report {
  summary: Summary;
  control_results: Control[];
  excluded_controls: { id: string; title: string; reason: string; official_clause_reference: string }[];
  unmapped_findings: Evidence[];
  unmapped_findings_count: number;
}

const DEFAULT_API = "http://127.0.0.1:8000";

// Served by the API itself (port 8000): same origin. Otherwise call the API host.
const API_BASE: string =
  import.meta.env.VITE_API_BASE_URL ?? (window.location.port === "8000" ? "" : DEFAULT_API);

// Only needed when the server sets API_AUTH_TOKEN. Kept for this tab only.
const TOKEN_KEY = "complai-api-token";

async function send(path: string, init?: RequestInit): Promise<Response> {
  const token = sessionStorage.getItem(TOKEN_KEY);
  const headers = new Headers(init?.headers);
  if (token) headers.set("Authorization", `Bearer ${token}`);
  return fetch(`${API_BASE}${path}`, { ...init, headers });
}

async function request(path: string, init?: RequestInit): Promise<Response> {
  let res = await send(path, init);
  if (res.status === 401) {
    const token = window.prompt("This server requires an API token:")?.trim();
    if (token) {
      sessionStorage.setItem(TOKEN_KEY, token);
      res = await send(path, init);
    }
  }
  if (!res.ok) {
    const body = await res.json().catch(() => null);
    throw new Error(typeof body?.detail === "string" ? body.detail : `HTTP ${res.status}`);
  }
  return res;
}

const json = async <T>(path: string, init?: RequestInit): Promise<T> =>
  (await request(path, init)).json() as Promise<T>;

const run = (id: string) => `/api/v1/runs/${encodeURIComponent(id)}`;

export const api = {
  health: () => request("/health"),
  listRuns: () => json<RunSummary[]>("/api/v1/runs?limit=100"),
  getRun: (id: string) => json<RunDetail>(run(id)),
  getReport: (id: string) => json<Report>(`${run(id)}/report?format=json`),
  getPatches: (id: string) => json<{ proposals: Proposal[] }>(`${run(id)}/patches`),
  createRun: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return json<RunDetail>("/api/v1/runs", { method: "POST", body: form });
  },
  remediate: (id: string) =>
    json<{ proposals: Proposal[] }>(`${run(id)}/remediate`, { method: "POST" }),
  decide: (id: string, patchId: string, action: "approve" | "reject") =>
    json<{ patch: Patch }>(`${run(id)}/patches/${encodeURIComponent(patchId)}/${action}`, {
      method: "POST",
    }),
  rescan: (id: string) => json<unknown>(`${run(id)}/rescan`, { method: "POST" }),
  deleteRun: (id: string) => request(run(id), { method: "DELETE" }),
  async download(id: string, format: "markdown" | "json") {
    const blob = await (await request(`${run(id)}/report?format=${format}`)).blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `complai-report-${id}.${format === "markdown" ? "md" : "json"}`.replace(
      /[^A-Za-z0-9._-]/g,
      "_",
    );
    link.click();
    URL.revokeObjectURL(url);
  },
};
