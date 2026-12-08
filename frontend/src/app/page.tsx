"use client";

import Link from "next/link";
import { FormEvent, useEffect, useRef, useState } from "react";
import ResultCard from "@/components/ResultCard";
import { AnalysisResult, api, ApiError, Channel, Health } from "@/lib/api";

const TABS: { id: Channel; label: string; hint: string }[] = [
  { id: "sms", label: "SMS / message", hint: "Paste an SMS, WhatsApp or chat message" },
  { id: "url", label: "Link", hint: "Check a web address before opening it" },
  { id: "email", label: "E-mail (.eml)", hint: "Upload the raw e-mail file" },
  { id: "qr", label: "QR code", hint: "Upload a photo or screenshot of a QR code" },
];

const EXAMPLES: Partial<Record<Channel, { label: string; value: string; sender?: string }[]>> = {
  sms: [
    { label: "KYC scam", value: "Dear customer your SBI YONO account will be blocked today. Update your PAN immediately: http://sbi-yono-pan.top/update", sender: "9123456789" },
    { label: "Electricity scam", value: "Dear consumer your electricity power will be disconnected tonight at 9.30 pm because previous month bill was not updated. Please contact our electricity officer 9876543210 immediately" },
    { label: "Genuine-style alert", value: "Your order has shipped. Track it at https://www.amazon.in/gp/your-account/order-history", sender: "AX-AMAZON" },
  ],
  url: [
    { label: "Look-alike", value: "http://hdfc-netbanking-verify.xyz/login" },
    { label: "Official", value: "https://www.irctc.co.in/nget/train-search" },
  ],
};

export default function Home() {
  const [tab, setTab] = useState<Channel>("sms");
  const [text, setText] = useState("");
  const [sender, setSender] = useState("");
  const [url, setUrl] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [preview, setPreview] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [health, setHealth] = useState<Health | null>(null);
  const [healthErr, setHealthErr] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const resultRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    api.health().then(setHealth).catch((e: ApiError) => setHealthErr(e.message));
  }, []);

  const chooseFile = (f: File | null) => {
    setFile(f);
    setPreview((old) => {
      if (old) URL.revokeObjectURL(old);
      return f && tab === "qr" ? URL.createObjectURL(f) : null;
    });
  };

  const switchTab = (t: Channel) => {
    setTab(t);
    setError(null);
    setResult(null);
    chooseFile(null);
    if (fileRef.current) fileRef.current.value = "";
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setResult(null);
    setLoading(true);
    try {
      let r: AnalysisResult;
      if (tab === "sms") r = await api.analyzeSms(text, sender);
      else if (tab === "url") r = await api.analyzeUrl(url);
      else if (!file) throw new ApiError(400, "Choose a file first.");
      else r = tab === "email" ? await api.analyzeEmail(file) : await api.analyzeQr(file);
      setResult(r);
      setTimeout(() => resultRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }), 50);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Something went wrong.");
    } finally {
      setLoading(false);
    }
  };

  const canSubmit = tab === "sms" ? text.trim().length > 0 : tab === "url" ? url.trim().length > 0 : !!file;
  const current = TABS.find((t) => t.id === tab)!;

  return (
    <div className="space-y-8">
      <section className="space-y-2">
        <h1 className="text-3xl font-bold tracking-tight">Is this message a scam?</h1>
        <p className="max-w-2xl text-muted">
          Check an SMS, link, e-mail or QR code. PhishGuard looks for evidence such as look-alike bank domains, KYC and
          electricity-bill scripts, failed e-mail authentication and UPI payment traps, then explains what it found.
        </p>
        {healthErr && (
          <p className="rounded-lg bg-danger-soft px-3 py-2 text-sm text-danger">{healthErr}</p>
        )}
        {health && (
          <p className="text-xs text-muted">
            Backend v{health.version} · {health.model.loaded ? `URL model: ${health.model.name}` : "rule-based analysis (no ML model installed)"} ·
            redirect checks {health.network_checks ? "on" : "off"}
          </p>
        )}
      </section>

      <section className="card p-5">
        <div role="tablist" className="mb-5 flex flex-wrap gap-1 rounded-xl bg-background p-1">
          {TABS.map((t) => (
            <button
              key={t.id}
              role="tab"
              aria-selected={tab === t.id}
              onClick={() => switchTab(t.id)}
              className={`flex-1 rounded-lg px-3 py-2 text-sm font-medium transition ${tab === t.id ? "bg-surface shadow-sm" : "text-muted hover:text-foreground"}`}
            >
              {t.label}
            </button>
          ))}
        </div>

        <form onSubmit={submit} className="space-y-4">
          <p className="text-sm text-muted">{current.hint}</p>

          {tab === "sms" && (
            <>
              <textarea className="input min-h-36 font-[inherit]" value={text} onChange={(e) => setText(e.target.value)}
                placeholder="Paste the full message text here…" maxLength={20000} />
              <input className="input" value={sender} onChange={(e) => setSender(e.target.value)}
                placeholder="Sender as shown on your phone (optional), e.g. VM-SBIINB or +91 98xxxxxxxx" maxLength={64} />
            </>
          )}
          {tab === "url" && (
            <input className="input font-mono" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://…" maxLength={4096} />
          )}
          {(tab === "email" || tab === "qr") && (
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
              <input ref={fileRef} type="file" accept={tab === "email" ? ".eml,message/rfc822" : "image/png,image/jpeg,image/webp,image/bmp"}
                onChange={(e) => chooseFile(e.target.files?.[0] ?? null)}
                className="block w-full text-sm file:mr-3 file:rounded-lg file:border-0 file:bg-accent-soft file:px-3 file:py-2 file:font-medium file:text-accent" />
              {preview && (
                // eslint-disable-next-line @next/next/no-img-element
                <img src={preview} alt="QR preview" className="h-24 w-24 rounded-lg border border-line object-contain" />
              )}
            </div>
          )}
          {tab === "email" && (
            <p className="text-xs text-muted">
              Gmail: open the mail → ⋮ → “Download message”. Outlook: File → Save As → .eml. The file is analysed and only a short redacted preview is stored.
            </p>
          )}

          {EXAMPLES[tab] && (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="text-muted">Try an example:</span>
              {EXAMPLES[tab]!.map((ex) => (
                <button key={ex.label} type="button" className="rounded-full border border-line px-2.5 py-1 hover:bg-accent-soft"
                  onClick={() => (tab === "sms" ? (setText(ex.value), setSender(ex.sender ?? "")) : setUrl(ex.value))}>
                  {ex.label}
                </button>
              ))}
            </div>
          )}

          <div className="flex items-center gap-3">
            <button className="btn" disabled={!canSubmit || loading}>
              {loading ? "Analysing…" : "Check now"}
            </button>
            {error && <span className="text-sm text-danger">{error}</span>}
          </div>
        </form>
      </section>

      <div ref={resultRef}>
        {result && (
          <div className="space-y-3">
            <ResultCard result={result} />
            {(result.verdict === "phishing" || result.verdict === "suspicious" || result.verdict === "cannot_determine") && (
              <p className="text-sm text-muted">
                Think this is a new scam? <Link className="text-accent underline" href={`/report?ref=${result.submission_id ?? ""}&channel=${result.channel}`}>Report it for analyst review</Link>.
              </p>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
