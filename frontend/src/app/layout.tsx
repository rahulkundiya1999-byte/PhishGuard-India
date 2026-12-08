import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";

export const metadata: Metadata = {
  title: "PhishGuard India — check SMS, e-mail, QR codes and links",
  description:
    "Campaign-aware, explainable phishing analysis for SMS, e-mail, QR codes and URLs, focused on scams seen in India.",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className="h-full antialiased">
      <body className="min-h-full flex flex-col">
        <header className="border-b border-line bg-surface">
          <nav className="mx-auto flex max-w-5xl items-center justify-between px-5 py-3">
            <Link href="/" className="flex items-center gap-2 font-semibold tracking-tight">
              <span aria-hidden className="grid h-8 w-8 place-items-center rounded-lg bg-accent text-surface">
                <svg viewBox="0 0 24 24" className="h-5 w-5" fill="none" stroke="currentColor" strokeWidth="2">
                  <path d="M12 3l7 3v5c0 4.5-3 8.5-7 10-4-1.5-7-5.5-7-10V6l7-3z" />
                  <path d="M9 12l2 2 4-4" />
                </svg>
              </span>
              PhishGuard <span className="text-muted font-normal">India</span>
            </Link>
            <div className="flex items-center gap-1 text-sm">
              <Link href="/" className="rounded-md px-3 py-1.5 hover:bg-accent-soft">Check</Link>
              <Link href="/report" className="rounded-md px-3 py-1.5 hover:bg-accent-soft">Report a scam</Link>
              <Link href="/about" className="rounded-md px-3 py-1.5 hover:bg-accent-soft">How it works</Link>
              <Link href="/analyst" className="rounded-md px-3 py-1.5 hover:bg-accent-soft">Analyst</Link>
            </div>
          </nav>
        </header>
        <main className="mx-auto w-full max-w-5xl flex-1 px-5 py-8">{children}</main>
        <footer className="border-t border-line py-6 text-center text-xs text-muted">
          PhishGuard-India research prototype · Lost money to fraud? Call <strong>1930</strong> or report at cybercrime.gov.in
        </footer>
      </body>
    </html>
  );
}
