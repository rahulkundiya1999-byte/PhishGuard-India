export const metadata = { title: "How PhishGuard India works" };

const VERDICTS = [
  ["Phishing", "Combined risk ≥ 70%: several strong warning signs, such as a look-alike bank domain plus a KYC script."],
  ["Suspicious", "Risk 35–70%: real warning signs, but not conclusive. Verify independently before acting."],
  ["Safe", "Risk below 20% and positive evidence of legitimacy, e.g. every link is an official domain, or SPF/DKIM/DMARC all pass."],
  ["Cannot determine", "The system abstains: no strong red flags, but also no positive evidence. Absence of warning signs is not proof of safety."],
];

export default function About() {
  return (
    <article className="mx-auto max-w-3xl space-y-8 text-[15px] leading-relaxed">
      <header>
        <h1 className="text-3xl font-bold">How it works</h1>
        <p className="text-muted">PhishGuard-India is a campaign-aware, explainable and reliability-aware research prototype.</p>
      </header>

      <section className="space-y-2">
        <h2 className="text-xl font-semibold">1. Evidence extraction</h2>
        <ul className="list-disc space-y-1 pl-5">
          <li><strong>SMS / messages:</strong> links (including bare domains), phone numbers, UPI IDs, claimed brands, and India-specific scam scripts (KYC/PAN, electricity disconnection, parcel fees, task jobs, “digital arrest”, remote-access apps). Registered DLT sender headers are distinguished from personal numbers.</li>
          <li><strong>Links:</strong> domain structure, look-alike and typo-squatted brand domains, IP hosts, punycode, shorteners, free hosting, APK downloads, and claimed-brand vs destination-domain mismatch.</li>
          <li><strong>E-mail (.eml):</strong> SPF/DKIM/DMARC results, Reply-To and display-name tricks, links whose text shows a different site, embedded forms and risky attachments, plus the body text and links.</li>
          <li><strong>QR codes:</strong> decoded with OpenCV; URLs go through the link analysis, UPI payment codes are checked for payee/brand mismatches, text through the message analysis.</li>
        </ul>
      </section>

      <section className="space-y-2">
        <h2 className="text-xl font-semibold">2. Verdict and reliability</h2>
        <p>Each finding is a weighted signal. Warning signals combine as a noisy-OR; evidence of legitimacy discounts the risk. Four outcomes:</p>
        <dl className="divide-y divide-line rounded-xl border border-line bg-surface">
          {VERDICTS.map(([k, v]) => (
            <div key={k} className="grid gap-1 p-3 sm:grid-cols-4">
              <dt className="font-semibold">{k}</dt>
              <dd className="sm:col-span-3 text-muted">{v}</dd>
            </div>
          ))}
        </dl>
        <p>Reliability (high / medium / low) reflects how many independent kinds of evidence agree and what could not be checked (e.g. an unexpanded short link). Unless a calibrated model is installed, scores are heuristics, not probabilities.</p>
      </section>

      <section className="space-y-2">
        <h2 className="text-xl font-semibold">3. Campaigns</h2>
        <p>Phishing and suspicious submissions are stored and linked when they share a destination domain, phone number, UPI ID or sender, or have near-identical text within 30 days. Analysts see campaign timelines and shared indicators.</p>
      </section>

      <section className="space-y-2">
        <h2 className="text-xl font-semibold">Limitations</h2>
        <ul className="list-disc space-y-1 pl-5 text-muted">
          <li>The destination page is never opened or rendered; domain age and threat-intelligence feeds are not consulted.</li>
          <li>Rule weights were set by hand and have not been evaluated on a labelled Indian SMS/e-mail/QR dataset.</li>
          <li>The optional URL model, if installed, only sees the URL string. A model trained on PhishVN (Vietnamese URLs) does not validate performance on Indian messages.</li>
          <li>The brand list is maintained by hand; brands not listed produce no brand signal.</li>
        </ul>
      </section>
    </article>
  );
}
