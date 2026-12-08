"use client";

import { FormEvent, useCallback, useEffect, useState, useSyncExternalStore } from "react";
import {
  AnalystStats, api, ApiError, CampaignDetail, CampaignSummary, FeedbackRow, ReportRow, ReportStatus, SubmissionRow,
} from "@/lib/api";
import { VerdictBadge } from "@/components/ResultCard";

const TOKEN_KEY = "phishguard.analyst.token";
const fmt = (s: string) => new Date(s).toLocaleString();

// Tiny session-storage-backed store so the token survives reloads within the tab.
const listeners = new Set<() => void>();
const tokenStore = {
  subscribe(l: () => void) { listeners.add(l); return () => listeners.delete(l); },
  get(): string | null {
    try {
      const raw = sessionStorage.getItem(TOKEN_KEY);
      if (!raw) return null;
      const { token, exp } = JSON.parse(raw);
      return exp * 1000 > Date.now() ? token : null;
    } catch {
      return null;
    }
  },
  set(token: string | null, exp?: number) {
    try {
      if (token) sessionStorage.setItem(TOKEN_KEY, JSON.stringify({ token, exp }));
      else sessionStorage.removeItem(TOKEN_KEY);
    } catch { /* storage unavailable */ }
    listeners.forEach((l) => l());
  },
};

function Login() {
  const [u, setU] = useState("");
  const [p, setP] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      const r = await api.login(u, p);
      tokenStore.set(r.access_token, r.expires_at);
    } catch (e2) {
      setErr(e2 instanceof ApiError ? e2.message : "Login failed");
    } finally {
      setBusy(false);
    }
  };
  return (
    <form onSubmit={submit} className="card mx-auto max-w-sm space-y-4 p-6">
      <h1 className="text-xl font-semibold">Analyst sign-in</h1>
      <input className="input" placeholder="Username" autoComplete="username" value={u} onChange={(e) => setU(e.target.value)} />
      <input className="input" type="password" placeholder="Password" autoComplete="current-password" value={p} onChange={(e) => setP(e.target.value)} />
      <button className="btn w-full" disabled={busy || !u || !p}>{busy ? "Signing in…" : "Sign in"}</button>
      {err && <p className="text-sm text-danger">{err}</p>}
    </form>
  );
}

function Stat({ label, value }: { label: string; value: number | string }) {
  return (
    <div className="card p-4">
      <div className="text-xs uppercase tracking-wide text-muted">{label}</div>
      <div className="mt-1 text-2xl font-bold">{value}</div>
    </div>
  );
}

const STATUSES: ReportStatus[] = ["new", "reviewing", "confirmed_phishing", "false_positive", "closed"];

export default function AnalystPage() {
  const token = useSyncExternalStore(tokenStore.subscribe, tokenStore.get, () => null);
  const [tab, setTab] = useState<"campaigns" | "reports" | "submissions" | "feedback">("campaigns");
  const [stats, setStats] = useState<AnalystStats | null>(null);
  const [campaigns, setCampaigns] = useState<CampaignSummary[]>([]);
  const [selected, setSelected] = useState<CampaignDetail | null>(null);
  const [reports, setReports] = useState<ReportRow[]>([]);
  const [subs, setSubs] = useState<SubmissionRow[]>([]);
  const [feedback, setFeedback] = useState<FeedbackRow[]>([]);
  const [err, setErr] = useState<string | null>(null);

  const logout = useCallback(() => tokenStore.set(null), []);

  const handle = useCallback((e: unknown) => {
    if (e instanceof ApiError && e.status === 401) logout();
    else setErr(e instanceof ApiError ? e.message : "Request failed");
  }, [logout]);

  const refresh = useCallback(async (t: string) => {
    try {
      const [s, c, r, sb, fb] = await Promise.all([
        api.analyst.stats(t), api.analyst.campaigns(t), api.analyst.reports(t), api.analyst.submissions(t), api.analyst.feedback(t),
      ]);
      setErr(null);
      setStats(s); setCampaigns(c); setReports(r); setSubs(sb); setFeedback(fb);
    } catch (e) {
      handle(e);
    }
  }, [handle]);

  useEffect(() => {
    if (!token) return;
    const t = setTimeout(() => refresh(token), 0); // load after mount, outside the effect body
    return () => clearTimeout(t);
  }, [token, refresh]);

  const openCampaign = async (id: string) => {
    if (!token) return;
    try { setSelected(await api.analyst.campaign(token, id)); } catch (e) { handle(e); }
  };

  const setStatus = async (r: ReportRow, status: ReportStatus) => {
    if (!token) return;
    const note = status === r.status ? undefined : window.prompt("Analyst note (optional)") ?? undefined;
    try {
      const updated = await api.analyst.updateReport(token, r.id, status, note);
      setReports((rs) => rs.map((x) => (x.id === r.id ? updated : x)));
      setStats(await api.analyst.stats(token));
    } catch (e) {
      handle(e);
    }
  };

  if (!token) return <Login />;

  const total = stats ? Object.values(stats.submissions_by_channel).reduce((a, b) => a + b, 0) : 0;
  const newReports = stats?.reports_by_status?.new ?? 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-bold">Analyst dashboard</h1>
        <div className="flex gap-2">
          <button className="btn btn-ghost" onClick={() => token && refresh(token)}>Refresh</button>
          <button className="btn btn-ghost" onClick={logout}>Sign out</button>
        </div>
      </div>
      {err && <p className="rounded-lg bg-danger-soft px-3 py-2 text-sm text-danger">{err}</p>}

      {stats && (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
          <Stat label="Submissions" value={total} />
          <Stat label="Phishing" value={stats.submissions_by_verdict.phishing ?? 0} />
          <Stat label="Campaigns" value={stats.campaigns} />
          <Stat label="New reports" value={newReports} />
          <Stat label="Feedback correct" value={stats.feedback_total ? `${stats.feedback_marked_correct}/${stats.feedback_total}` : "—"} />
        </div>
      )}

      <div className="flex flex-wrap gap-1 border-b border-line">
        {(["campaigns", "reports", "submissions", "feedback"] as const).map((t) => (
          <button key={t} onClick={() => setTab(t)}
            className={`-mb-px border-b-2 px-4 py-2 text-sm font-medium capitalize ${tab === t ? "border-accent text-foreground" : "border-transparent text-muted"}`}>
            {t}{t === "reports" && newReports ? ` (${newReports})` : ""}
          </button>
        ))}
      </div>

      {tab === "campaigns" && (
        <div className="grid gap-4 lg:grid-cols-5">
          <div className="space-y-2 lg:col-span-2">
            {campaigns.length === 0 && <p className="text-sm text-muted">No campaigns yet. Campaigns form when related phishing/suspicious submissions share indicators.</p>}
            {campaigns.map((c) => (
              <button key={c.id} onClick={() => openCampaign(c.id)}
                className={`card block w-full p-4 text-left hover:border-accent ${selected?.id === c.id ? "border-accent" : ""}`}>
                <div className="font-semibold">{c.label}</div>
                <div className="mt-1 text-xs text-muted">
                  {c.submission_count} submissions · {c.phishing_count} phishing · {c.channels.join(", ")}
                </div>
                <div className="mt-1 text-xs text-muted">Last seen {fmt(c.last_seen)}</div>
              </button>
            ))}
          </div>
          <div className="lg:col-span-3">
            {selected ? (
              <div className="card space-y-4 p-5">
                <div>
                  <div className="font-mono text-xs text-muted">{selected.id}</div>
                  <h2 className="text-lg font-semibold">{selected.label}</h2>
                  <p className="text-sm text-muted">{fmt(selected.first_seen)} → {fmt(selected.last_seen)} · {selected.submission_count} submissions</p>
                </div>
                <div>
                  <h3 className="mb-1 text-sm font-semibold">Shared indicators</h3>
                  <div className="flex flex-wrap gap-1.5">
                    {(selected.shared_indicators.length ? selected.shared_indicators : selected.all_indicators).map((i) => (
                      <span key={i.indicator} className="rounded-md border border-line px-2 py-0.5 font-mono text-xs">{i.indicator} ×{i.count}</span>
                    ))}
                  </div>
                </div>
                <div>
                  <h3 className="mb-2 text-sm font-semibold">Timeline</h3>
                  <ol className="relative space-y-3 border-l border-line pl-4">
                    {selected.timeline.map((t) => (
                      <li key={t.id} className="text-sm">
                        <span className="absolute -left-1.5 mt-1.5 h-3 w-3 rounded-full border-2 border-surface bg-accent" />
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-xs text-muted">{fmt(t.created_at)}</span>
                          <span className="rounded bg-background px-1.5 text-xs uppercase">{t.channel}</span>
                          <VerdictBadge verdict={t.verdict} small />
                          <span className="font-mono text-xs text-muted">risk {Math.round(t.risk_score * 100)}%</span>
                        </div>
                        <p className="mt-1 break-words text-muted">{t.content_preview}</p>
                      </li>
                    ))}
                  </ol>
                </div>
              </div>
            ) : (
              <p className="text-sm text-muted">Select a campaign to see its timeline.</p>
            )}
          </div>
        </div>
      )}

      {tab === "reports" && (
        <div className="space-y-3">
          {reports.length === 0 && <p className="text-sm text-muted">No reports yet.</p>}
          {reports.map((r) => (
            <div key={r.id} className="card space-y-2 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
                  <span className="font-mono">{r.id}</span>
                  <span>{fmt(r.created_at)}</span>
                  <span className="rounded bg-background px-1.5 uppercase">{r.channel}</span>
                  {r.auto_verdict && <>auto: <VerdictBadge verdict={r.auto_verdict} small /></>}
                </div>
                <select className="input !w-auto !py-1 text-sm" value={r.status} onChange={(e) => setStatus(r, e.target.value as ReportStatus)}>
                  {STATUSES.map((s) => <option key={s} value={s}>{s.replace("_", " ")}</option>)}
                </select>
              </div>
              <p className="whitespace-pre-wrap break-words text-sm">{r.content}</p>
              {r.comment && <p className="text-sm text-muted">Reporter: {r.comment}</p>}
              {r.analyst_note && <p className="text-sm">Note ({r.reviewed_by}): {r.analyst_note}</p>}
            </div>
          ))}
        </div>
      )}

      {tab === "submissions" && (
        <div className="card overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="text-left text-xs uppercase text-muted">
              <tr><th className="p-3">Time</th><th className="p-3">Channel</th><th className="p-3">Verdict</th><th className="p-3">Risk</th><th className="p-3">Preview</th><th className="p-3">Campaign</th></tr>
            </thead>
            <tbody className="divide-y divide-line">
              {subs.map((s) => (
                <tr key={s.id}>
                  <td className="whitespace-nowrap p-3 text-xs text-muted">{fmt(s.created_at)}</td>
                  <td className="p-3 uppercase">{s.channel}</td>
                  <td className="p-3"><VerdictBadge verdict={s.verdict} small /></td>
                  <td className="p-3 font-mono">{Math.round(s.risk_score * 100)}%</td>
                  <td className="max-w-sm truncate p-3 text-muted" title={s.content_preview}>{s.content_preview}</td>
                  <td className="p-3">
                    {s.campaign_id ? <button className="font-mono text-xs text-accent underline" onClick={() => { setTab("campaigns"); openCampaign(s.campaign_id!); }}>{s.campaign_id}</button> : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === "feedback" && (
        <div className="card overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="text-left text-xs uppercase text-muted">
              <tr><th className="p-3">Time</th><th className="p-3">Submission</th><th className="p-3">System verdict</th><th className="p-3">User says</th><th className="p-3">Comment</th></tr>
            </thead>
            <tbody className="divide-y divide-line">
              {feedback.length === 0 && <tr><td className="p-3 text-muted" colSpan={5}>No feedback yet.</td></tr>}
              {feedback.map((f) => (
                <tr key={f.id}>
                  <td className="whitespace-nowrap p-3 text-xs text-muted">{fmt(f.created_at)}</td>
                  <td className="p-3 font-mono text-xs">{f.submission_id}</td>
                  <td className="p-3"><VerdictBadge verdict={f.system_verdict} small /></td>
                  <td className={`p-3 font-medium ${f.verdict_correct ? "text-ok" : "text-danger"}`}>{f.verdict_correct ? "Correct" : "Wrong"}</td>
                  <td className="p-3 text-muted">{f.comment ?? ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
