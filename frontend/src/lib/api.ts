// Typed client for the PhishGuard-India FastAPI backend. All verdicts come from the backend; nothing is mocked here.

// Empty = same origin: requests go to /api on the frontend, which proxies to the backend (see next.config.ts).
// Set NEXT_PUBLIC_API_URL only if the browser should call the backend directly.
export const API_BASE = (process.env.NEXT_PUBLIC_API_URL || "").replace(/\/$/, "");

export type Verdict = "phishing" | "suspicious" | "safe" | "cannot_determine";
export type Reliability = "high" | "medium" | "low";
export type Channel = "url" | "sms" | "email" | "qr";

export interface Signal {
  id: string;
  category: string;
  severity: "high" | "medium" | "low" | "info" | "benign";
  weight: number;
  message: string;
  evidence?: string | null;
}

export interface AnalysisResult {
  submission_id: string | null;
  channel: Channel;
  verdict: Verdict;
  confidence: number;
  risk_score: number;
  reliability: Reliability;
  reasons: string[];
  signals: Signal[];
  indicators: {
    urls: string[];
    domains: string[];
    brand_mismatch: boolean;
    claimed_brands: string[];
    phone_numbers: string[];
    upi_ids: string[];
    email_addresses: string[];
  };
  campaign: {
    matched: boolean;
    campaign_id: string | null;
    label: string | null;
    related_submissions: number;
    first_seen: string | null;
    shared_indicators: string[];
  };
  recommended_actions: string[];
  model: { used: boolean; name: string | null; probability: number | null; decision: string | null; note: string | null };
  limitations: string[];
  extracted: Record<string, unknown>;
  analyzed_at: string;
}

export interface Health {
  status: string;
  version: string;
  model: { loaded: boolean; name: string | null };
  network_checks: boolean;
  analyst_login_configured: boolean;
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, init: RequestInit = {}, token?: string | null): Promise<T> {
  const headers = new Headers(init.headers);
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (init.body && !(init.body instanceof FormData)) headers.set("Content-Type", "application/json");
  let res: Response;
  try {
    res = await fetch(`${API_BASE}${path}`, { ...init, headers });
  } catch {
    throw new ApiError(0, `Cannot reach the PhishGuard API${API_BASE ? ` at ${API_BASE}` : ""}. Is the backend running?`);
  }
  if (res.status >= 500 && res.status !== 503 && !API_BASE && res.headers.get("content-type")?.includes("text/")) {
    throw new ApiError(res.status, "The backend is not responding. Start it with: cd backend && uvicorn app.main:app --port 8000");
  }
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = await res.json();
      detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail ?? body);
    } catch {
      /* non-JSON error */
    }
    throw new ApiError(res.status, detail || `Request failed (${res.status})`);
  }
  return res.json() as Promise<T>;
}

const upload = (path: string, file: File) => {
  const fd = new FormData();
  fd.append("file", file);
  return request<AnalysisResult>(path, { method: "POST", body: fd });
};

export const api = {
  health: () => request<Health>("/api/health"),
  analyzeUrl: (url: string) => request<AnalysisResult>("/api/analyze/url", { method: "POST", body: JSON.stringify({ url }) }),
  analyzeSms: (text: string, sender?: string) =>
    request<AnalysisResult>("/api/analyze/sms", { method: "POST", body: JSON.stringify({ text, sender: sender || null }) }),
  analyzeEmail: (file: File) => upload("/api/analyze/email", file),
  analyzeQr: (file: File) => upload("/api/analyze/qr", file),
  feedback: (submission_id: string, verdict_correct: boolean, comment?: string) =>
    request<{ id: string }>("/api/feedback", { method: "POST", body: JSON.stringify({ submission_id, verdict_correct, comment: comment || null }) }),
  report: (channel: Channel, content: string, comment?: string, submission_id?: string | null) =>
    request<{ id: string; auto_verdict: Verdict | null }>("/api/reports", {
      method: "POST",
      body: JSON.stringify({ channel, content, comment: comment || null, submission_id: submission_id || null }),
    }),
  login: (username: string, password: string) =>
    request<{ access_token: string; expires_at: number; username: string }>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  analyst: {
    stats: (t: string) => request<AnalystStats>("/api/analyst/stats", {}, t),
    campaigns: (t: string) => request<CampaignSummary[]>("/api/analyst/campaigns", {}, t),
    campaign: (t: string, id: string) => request<CampaignDetail>(`/api/analyst/campaigns/${encodeURIComponent(id)}`, {}, t),
    reports: (t: string) => request<ReportRow[]>("/api/analyst/reports", {}, t),
    updateReport: (t: string, id: string, status: ReportStatus, analyst_note?: string) =>
      request<ReportRow>(`/api/analyst/reports/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify({ status, analyst_note: analyst_note || null }) }, t),
    submissions: (t: string) => request<SubmissionRow[]>("/api/analyst/submissions?limit=50", {}, t),
    feedback: (t: string) => request<FeedbackRow[]>("/api/analyst/feedback", {}, t),
  },
};

export interface AnalystStats {
  submissions_by_verdict: Record<string, number>;
  submissions_by_channel: Record<string, number>;
  reports_by_status: Record<string, number>;
  feedback_total: number;
  feedback_marked_correct: number;
  campaigns: number;
}
export interface IndicatorCount { indicator: string; count: number }
export interface CampaignSummary {
  id: string; label: string; first_seen: string; last_seen: string; submission_count: number; phishing_count: number;
  channels: string[]; top_indicators: IndicatorCount[];
}
export interface CampaignDetail {
  id: string; label: string; first_seen: string; last_seen: string; submission_count: number;
  timeline: { id: string; created_at: string; channel: Channel; verdict: Verdict; risk_score: number; reliability: Reliability; content_preview: string; indicators: string[] }[];
  shared_indicators: IndicatorCount[]; all_indicators: IndicatorCount[]; domains: string[];
}
export type ReportStatus = "new" | "reviewing" | "confirmed_phishing" | "false_positive" | "closed";
export interface ReportRow {
  id: string; created_at: string; updated_at: string; channel: Channel; content: string; comment: string | null;
  submission_id: string | null; status: ReportStatus; analyst_note: string | null; reviewed_by: string | null; auto_verdict: Verdict | null;
}
export interface SubmissionRow {
  id: string; created_at: string; channel: Channel; verdict: Verdict; risk_score: number; reliability: Reliability;
  content_preview: string; campaign_id: string | null;
}
export interface FeedbackRow {
  id: string; created_at: string; submission_id: string; verdict_correct: number; user_label: string | null; comment: string | null;
  system_verdict: Verdict; channel: Channel;
}
