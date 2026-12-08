"use client";

import { FormEvent, Suspense, useState } from "react";
import { useSearchParams } from "next/navigation";
import { api, ApiError, Channel } from "@/lib/api";
import { VerdictBadge } from "@/components/ResultCard";

function ReportForm() {
  const params = useSearchParams();
  const initialChannel = (params.get("channel") as Channel) || "sms";
  const ref = params.get("ref") || null;
  const [channel, setChannel] = useState<Channel>(["sms", "url", "email", "qr"].includes(initialChannel) ? initialChannel : "sms");
  const [content, setContent] = useState("");
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState<{ id: string; auto_verdict: string | null } | null>(null);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      setDone(await api.report(channel, content, comment, ref));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not submit report");
    } finally {
      setBusy(false);
    }
  };

  if (done) {
    return (
      <div className="card space-y-3 p-6">
        <h2 className="text-xl font-semibold">Thank you — report received</h2>
        <p className="text-sm text-muted">
          Reference <span className="font-mono">{done.id}</span>. Analysts review new reports and confirmed scams feed campaign tracking.
        </p>
        {done.auto_verdict && (
          <p className="text-sm">Automatic first look: <VerdictBadge verdict={done.auto_verdict as never} small /></p>
        )}
        <p className="text-sm">If you lost money, call <strong>1930</strong> immediately and file a complaint at cybercrime.gov.in.</p>
        <button className="btn btn-ghost" onClick={() => { setDone(null); setContent(""); setComment(""); }}>Report another</button>
      </div>
    );
  }

  return (
    <form onSubmit={submit} className="card space-y-4 p-6">
      {ref && <p className="text-xs text-muted">Linked to analysis <span className="font-mono">{ref}</span></p>}
      <label className="block space-y-1 text-sm">
        <span className="font-medium">Type</span>
        <select className="input" value={channel} onChange={(e) => setChannel(e.target.value as Channel)}>
          <option value="sms">SMS / chat message</option>
          <option value="url">Link</option>
          <option value="email">E-mail (paste text or headers)</option>
          <option value="qr">QR code (paste decoded content or describe where you saw it)</option>
        </select>
      </label>
      <label className="block space-y-1 text-sm">
        <span className="font-medium">Scam content</span>
        <textarea className="input min-h-36" required maxLength={20000} value={content} onChange={(e) => setContent(e.target.value)}
          placeholder="Paste the message, link or e-mail text. Remove your own personal details (account numbers, OTPs)." />
      </label>
      <label className="block space-y-1 text-sm">
        <span className="font-medium">Anything else? (optional)</span>
        <textarea className="input min-h-20" maxLength={2000} value={comment} onChange={(e) => setComment(e.target.value)}
          placeholder="Where did you receive it, sender number, what it asked you to do…" />
      </label>
      <div className="flex items-center gap-3">
        <button className="btn" disabled={busy || !content.trim()}>{busy ? "Sending…" : "Submit report"}</button>
        {error && <span className="text-sm text-danger">{error}</span>}
      </div>
    </form>
  );
}

export default function ReportPage() {
  return (
    <div className="mx-auto max-w-2xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Report a scam</h1>
        <p className="text-muted">Help others by reporting phishing messages, links, e-mails or QR codes you received.</p>
      </div>
      <Suspense fallback={<div className="card p-6 text-sm text-muted">Loading…</div>}>
        <ReportForm />
      </Suspense>
    </div>
  );
}
