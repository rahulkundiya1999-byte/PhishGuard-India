"use client";

import { useState } from "react";
import { AnalysisResult, api, ApiError, Reliability, Signal, Verdict } from "@/lib/api";

export const VERDICT_STYLE: Record<Verdict, { label: string; tone: string; bg: string; summary: string }> = {
  phishing: { label: "Phishing", tone: "text-danger", bg: "bg-danger-soft", summary: "Strong evidence this is a scam." },
  suspicious: { label: "Suspicious", tone: "text-warn", bg: "bg-warn-soft", summary: "Warning signs found. Do not act on it without verifying." },
  safe: { label: "Safe", tone: "text-ok", bg: "bg-ok-soft", summary: "Positive evidence of legitimacy and no red flags." },
  cannot_determine: { label: "Cannot determine", tone: "text-unknown", bg: "bg-unknown-soft", summary: "Not enough evidence for a confident answer." },
};

const RELIABILITY_TEXT: Record<Reliability, string> = {
  high: "Several independent pieces of evidence agree.",
  medium: "Some evidence, with gaps in what could be checked.",
  low: "Little or conflicting evidence; treat with caution.",
};

const SEV_DOT: Record<Signal["severity"], string> = {
  high: "bg-danger", medium: "bg-warn", low: "bg-warn/50", info: "bg-unknown/60", benign: "bg-ok",
};

export function VerdictBadge({ verdict, small }: { verdict: Verdict; small?: boolean }) {
  const s = VERDICT_STYLE[verdict];
  return (
    <span className={`inline-flex items-center rounded-full font-semibold ${s.bg} ${s.tone} ${small ? "px-2 py-0.5 text-xs" : "px-3 py-1 text-sm"}`}>
      {s.label}
    </span>
  );
}

function Meter({ value, verdict }: { value: number; verdict: Verdict }) {
  const color = verdict === "phishing" ? "bg-danger" : verdict === "suspicious" ? "bg-warn" : verdict === "safe" ? "bg-ok" : "bg-unknown";
  return (
    <div className="h-2 w-full overflow-hidden rounded-full bg-line" role="meter" aria-valuenow={Math.round(value * 100)} aria-valuemin={0} aria-valuemax={100}>
      <div className={`h-full ${color}`} style={{ width: `${Math.max(2, value * 100)}%` }} />
    </div>
  );
}

function Chips({ title, items, mono }: { title: string; items: string[]; mono?: boolean }) {
  if (!items.length) return null;
  return (
    <div>
      <div className="mb-1 text-xs font-medium uppercase tracking-wide text-muted">{title}</div>
      <div className="flex flex-wrap gap-1.5">
        {items.map((i) => (
          <span key={i} className={`max-w-full truncate rounded-md border border-line px-2 py-0.5 text-xs ${mono ? "font-mono" : ""}`} title={i}>
            {i}
          </span>
        ))}
      </div>
    </div>
  );
}

function Feedback({ id }: { id: string }) {
  const [state, setState] = useState<"idle" | "sent" | "error">("idle");
  const [msg, setMsg] = useState("");
  const send = async (ok: boolean) => {
    try {
      await api.feedback(id, ok);
      setState("sent");
    } catch (e) {
      setState("error");
      setMsg(e instanceof ApiError ? e.message : "Could not send feedback");
    }
  };
  if (state === "sent") return <p className="text-sm text-muted">Thanks, your feedback was recorded.</p>;
  return (
    <div className="flex flex-wrap items-center gap-2 text-sm">
      <span className="text-muted">Was this verdict right?</span>
      <button className="btn btn-ghost !py-1 !px-3" onClick={() => send(true)}>Yes</button>
      <button className="btn btn-ghost !py-1 !px-3" onClick={() => send(false)}>No</button>
      {state === "error" && <span className="text-danger">{msg}</span>}
    </div>
  );
}

export default function ResultCard({ result }: { result: AnalysisResult }) {
  const [showAll, setShowAll] = useState(false);
  const v = VERDICT_STYLE[result.verdict];
  const ind = result.indicators;
  const evidenceSignals = result.signals.filter((s) => s.weight !== 0 || s.severity === "info");
  const shown = showAll ? evidenceSignals : evidenceSignals.slice(0, 5);
  const decoded = result.extracted?.decoded as string[] | undefined;

  return (
    <section className="card overflow-hidden" aria-live="polite">
      <div className={`${v.bg} px-6 py-5`}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className={`text-2xl font-bold ${v.tone}`}>{v.label}</div>
            <p className="text-sm text-foreground/80">{v.summary}</p>
          </div>
          <div className="min-w-56 text-sm">
            <div className="mb-1 flex justify-between">
              <span>Phishing risk</span>
              <span className="font-mono">{Math.round(result.risk_score * 100)}%</span>
            </div>
            <Meter value={result.risk_score} verdict={result.verdict} />
            <div className="mt-2 flex justify-between text-xs">
              <span>
                Reliability: <strong className="capitalize">{result.reliability}</strong>
              </span>
              {result.verdict !== "cannot_determine" && <span>Confidence {Math.round(result.confidence * 100)}%</span>}
            </div>
          </div>
        </div>
        <p className="mt-2 text-xs text-foreground/70">{RELIABILITY_TEXT[result.reliability]}</p>
      </div>

      <div className="grid gap-6 px-6 py-5 md:grid-cols-5">
        <div className="space-y-5 md:col-span-3">
          <div>
            <h3 className="mb-2 font-semibold">Why</h3>
            <ul className="space-y-1.5 text-sm">
              {result.reasons.map((r, i) => (
                <li key={i} className="flex gap-2">
                  <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-foreground/50" />
                  <span>{r}</span>
                </li>
              ))}
            </ul>
          </div>

          <div>
            <h3 className="mb-2 font-semibold">What to do</h3>
            <ol className="list-decimal space-y-1 pl-5 text-sm">
              {result.recommended_actions.map((a, i) => <li key={i}>{a}</li>)}
            </ol>
          </div>

          {result.campaign.matched && (
            <div className="rounded-lg border border-warn/40 bg-warn-soft p-3 text-sm">
              <div className="font-semibold text-warn">Part of a known campaign</div>
              <p>
                This matches {result.campaign.related_submissions} earlier submission{result.campaign.related_submissions === 1 ? "" : "s"}
                {result.campaign.label ? <> in <strong>{result.campaign.label}</strong></> : null}
                {result.campaign.first_seen ? <>, first seen {new Date(result.campaign.first_seen).toLocaleString()}</> : null}.
              </p>
              {result.campaign.shared_indicators.length > 0 && (
                <p className="mt-1 font-mono text-xs text-muted">Shared: {result.campaign.shared_indicators.join(" · ")}</p>
              )}
            </div>
          )}

          {evidenceSignals.length > 0 && (
            <div>
              <h3 className="mb-2 font-semibold">Evidence</h3>
              <ul className="divide-y divide-line rounded-lg border border-line text-sm">
                {shown.map((s) => (
                  <li key={s.id} className="flex gap-3 p-3">
                    <span className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${SEV_DOT[s.severity]}`} title={s.severity} />
                    <div className="min-w-0">
                      <div>{s.message}</div>
                      {s.evidence && <div className="mt-0.5 break-all font-mono text-xs text-muted">{s.evidence}</div>}
                      <div className="mt-0.5 text-[11px] text-muted">
                        {s.id} · weight {s.weight > 0 ? "+" : ""}{s.weight.toFixed(2)}
                      </div>
                    </div>
                  </li>
                ))}
              </ul>
              {evidenceSignals.length > 5 && (
                <button className="mt-2 text-sm text-accent underline" onClick={() => setShowAll(!showAll)}>
                  {showAll ? "Show less" : `Show all ${evidenceSignals.length} signals`}
                </button>
              )}
            </div>
          )}
        </div>

        <aside className="space-y-4 md:col-span-2">
          {decoded && decoded.length > 0 && <Chips title="Decoded QR content" items={decoded} mono />}
          <Chips title="Claimed brand" items={ind.claimed_brands} />
          <Chips title="Domains" items={ind.domains} mono />
          <Chips title="Links" items={ind.urls} mono />
          <Chips title="Phone numbers" items={ind.phone_numbers} mono />
          <Chips title="UPI IDs" items={ind.upi_ids} mono />
          <Chips title="E-mail addresses" items={ind.email_addresses} mono />
          {result.channel === "email" && <EmailMeta extracted={result.extracted} />}
          <div className="rounded-lg border border-line p-3 text-xs text-muted">
            <div className="mb-1 font-medium text-foreground">Model</div>
            {result.model.used ? (
              <p>
                {result.model.name}: score {result.model.probability?.toFixed(2)} ({result.model.decision}). {result.model.note}
              </p>
            ) : (
              <p>{result.model.note ?? "No model used."}</p>
            )}
          </div>
          <details className="rounded-lg border border-line p-3 text-xs text-muted">
            <summary className="cursor-pointer font-medium text-foreground">Limitations of this check</summary>
            <ul className="mt-2 list-disc space-y-1 pl-4">
              {result.limitations.map((l, i) => <li key={i}>{l}</li>)}
            </ul>
          </details>
        </aside>
      </div>

      {result.submission_id && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-6 py-3">
          <Feedback id={result.submission_id} />
          <span className="font-mono text-[11px] text-muted">ref {result.submission_id}</span>
        </div>
      )}
    </section>
  );
}

function EmailMeta({ extracted }: { extracted: Record<string, unknown> }) {
  const auth = (extracted.authentication as Record<string, string>) || {};
  const rows: [string, string | undefined][] = [
    ["From", extracted.from as string],
    ["Reply-To", extracted.reply_to as string],
    ["Subject", extracted.subject as string],
    ["SPF / DKIM / DMARC", ["spf", "dkim", "dmarc"].map((k) => auth[k] ?? "n/a").join(" / ")],
    ["Attachments", ((extracted.attachments as string[]) || []).join(", ") || "none"],
  ];
  return (
    <div className="rounded-lg border border-line p-3 text-xs">
      <div className="mb-1 font-medium">E-mail headers</div>
      <dl className="space-y-1">
        {rows.filter(([, v]) => v).map(([k, v]) => (
          <div key={k}>
            <dt className="text-muted">{k}</dt>
            <dd className="break-all font-mono">{v}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}
