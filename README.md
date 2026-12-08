# PhishGuard-India

**A Campaign-Aware, Explainable and Reliability-Aware Framework for Detecting Phishing Across SMS, Email, QR Codes and URLs.**

A user submits an SMS/message, a link, a raw e-mail (`.eml`) or a QR-code image. The backend extracts the evidence, runs
rule-based (and optionally ML) analysis, and returns one of four verdicts — **Phishing, Suspicious, Safe, Cannot Determine** —
with a reliability level, plain-language reasons tied to specific signals, recommended next steps, and whether the submission
belongs to a known campaign. Users can give feedback and report scams; an authenticated analyst dashboard shows campaigns,
timelines, the report queue and feedback.

| Area | Status | Where |
|---|---|---|
| URL analysis (structure, look-alike/typo-squat brands, shorteners, free hosting, APK downloads, optional redirect following) | Implemented, tested | `backend/app/services/url_analysis.py` |
| SMS / message analysis (India-specific scam scripts, DLT sender vs personal number, phones, UPI IDs) | Implemented, tested | `backend/app/services/text_analysis.py` |
| E-mail `.eml` (SPF/DKIM/DMARC, Reply-To, display-name tricks, link-text mismatch, forms, risky attachments) | Implemented, tested | `backend/app/services/email_analysis.py` |
| QR code (OpenCV decoding; URL / UPI / Wi-Fi / text payloads routed through the shared pipeline) | Implemented, tested | `backend/app/services/qr.py` |
| Claimed-brand vs destination-domain checks | Implemented; brand list maintained by hand | `backend/app/data/brands.json` |
| Four-state verdict, abstention, reliability | Implemented, tested | `backend/app/services/verdict.py` |
| Campaign grouping + timeline | Implemented, tested (SQLite) | `backend/app/campaigns.py` |
| Feedback & scam-report queue with review status | Implemented, tested | `backend/app/main.py` |
| Analyst login + dashboard | Implemented (single analyst account, signed tokens) | `backend/app/auth.py`, `frontend/src/app/analyst` |
| URL ML model | **Pipeline ready, no model shipped** — train one with your dataset | `backend/ml/train_url_model.py` |

No demo data or hard-coded verdicts: every result in the UI comes from the backend analysis of what was submitted.

## Run it

### Option A — in your browser with GitHub Codespaces (nothing to install)

1. On the repository page click **Code → Codespaces → Create codespace** (on `main`, or on this branch before it is merged).
2. Wait for setup to finish (about 2–3 minutes the first time). The app starts automatically and opens in a new tab.
3. The terminal prints the app address and the analyst password (it is also in `backend/.env`).
   If the app doesn't open, run `bash scripts/start.sh` in the terminal and open the **Ports** tab → port 3000.

### Option B — on your own computer

Requirements: Python 3.11+ and Node.js 20+.

```bash
git clone https://github.com/rahulkundiya1999-byte/PhishGuard-India.git
cd PhishGuard-India
bash scripts/setup.sh     # once: installs everything, creates backend/.env with an analyst password
bash scripts/start.sh     # starts API (:8000) and app (:3000), prints the URLs and login
```

On Windows, use Git Bash or WSL for the scripts, or run the steps by hand:

```bash
cd backend && python -m venv .venv && .venv\Scripts\activate && pip install -r requirements.txt
copy .env.example .env    # then set the analyst password
uvicorn app.main:app --port 8000
# second terminal
cd frontend && npm ci && npm run dev
```

The web app forwards `/api/*` to the backend, so only http://localhost:3000 needs to be opened. API docs: http://localhost:8000/docs.

### Automatic checks on GitHub

Every push and pull request runs **GitHub Actions** (`.github/workflows/ci.yml`): backend tests, frontend lint and build,
and an end-to-end job that starts both servers and analyses a sample scam SMS and QR code through the web app.
Results are on the repository's **Actions** tab.

Run the tests yourself: `cd backend && pytest` (37 tests).

## API

All analysis endpoints return the same `AnalysisResult` shape (see `backend/app/schemas.py`):

```jsonc
{
  "submission_id": "sub_…", "channel": "sms",
  "verdict": "phishing | suspicious | safe | cannot_determine",
  "confidence": 0.93,            // strength of evidence for the label (0 for cannot_determine)
  "risk_score": 0.93,            // combined phishing risk
  "reliability": "high | medium | low",
  "reasons": ["…"], "signals": [{"id": "brand.lookalike_token", "weight": 0.5, "message": "…", "evidence": "…"}],
  "indicators": {"urls": [], "domains": [], "brand_mismatch": true, "claimed_brands": [], "phone_numbers": [], "upi_ids": [], "email_addresses": []},
  "campaign": {"matched": true, "campaign_id": "camp_…", "related_submissions": 1, "shared_indicators": ["domain:…"]},
  "recommended_actions": ["…"], "model": {"used": false, "note": "…"}, "limitations": ["…"], "extracted": {}
}
```

| Method | Path | Body |
|---|---|---|
| GET | `/api/health` | — |
| POST | `/api/analyze/url` | `{"url": "…"}` |
| POST | `/api/analyze/sms` | `{"text": "…", "sender": "VM-SBIINB"}` (sender optional) |
| POST | `/api/analyze/email` | multipart `file` (.eml) |
| POST | `/api/analyze/qr` | multipart `file` (png/jpg/webp/bmp) |
| GET | `/api/submissions/{id}` | — |
| POST | `/api/feedback` | `{"submission_id", "verdict_correct", "comment?"}` |
| POST | `/api/reports` | `{"channel", "content", "comment?", "submission_id?"}` |
| POST | `/api/auth/login` | `{"username", "password"}` → bearer token |
| GET | `/api/analyst/stats`, `/campaigns`, `/campaigns/{id}`, `/reports`, `/submissions`, `/feedback` | bearer token |
| PATCH | `/api/analyst/reports/{id}` | `{"status": "new|reviewing|confirmed_phishing|false_positive|closed", "analyst_note?"}` |

Errors: `415` wrong file type, `413` > 5 MB, `422` unreadable e-mail/image, `401` analyst auth.

## How verdicts are made

Each finding is a weighted signal (positive → phishing, negative → legitimacy). Warning signals combine by noisy-OR,
`risk = 1 − Π(1 − wᵢ)`, then benign evidence discounts it, `risk ×= Π(1 − |bⱼ|)`.

* `risk ≥ 0.70` → **phishing**; `0.35–0.70` → **suspicious**
* `risk < 0.20` **and** benign evidence ≥ 0.25 (e.g. every link is an official brand domain, SPF/DKIM/DMARC all pass, or a confident model) → **safe**
* otherwise → **cannot_determine**: absence of red flags is not treated as proof of safety.

Reliability counts how many independent evidence categories agree and is lowered when something could not be checked
(unexpanded short link, missing e-mail auth results) or the model disagrees with the rules. The weights are hand-set
heuristics, not calibrated probabilities. Thresholds live in `verdict.py`.

**Campaigns:** phishing/suspicious submissions within 30 days are linked when they share a destination domain (or full host on
shared hosting/shorteners), phone number, UPI ID or e-mail sender, or have near-identical text (3-word-shingle Jaccard ≥ 0.6).
Stored previews are truncated and digit runs (OTPs, account numbers) are masked.

## Machine-learning model (optional)

The handover's PhishVN scripts and model files were not in this repository, so no model is bundled. To add one:

```bash
cd backend
python -m ml.train_url_model --train train.csv --val val.csv --test test.csv \
    --url-col url --label-col label --dataset-name "PhishVN v3.1.1 Gold+Silver" --out models/url_model.joblib
```

It fits logistic regression on train only, calibrates (sigmoid or isotonic) on validation, uses thresholds 0.80/0.20 (or
picks them on validation with `--pick-thresholds`), scores the test split once, and writes a report with precision, recall,
PR-AUC, Brier, log loss, coverage and abstention. Training and inference share `app/services/url_features.py`, so
preprocessing always matches. Restart the API and `/api/health` shows the loaded model. Models from the earlier PhishVN
experiments used a different 20-feature preparation and will be rejected; retrain them with this script.

A PhishVN-trained model is a Vietnamese URL classifier; it does not validate performance on Indian SMS, e-mail or QR inputs.

## Configuration (`backend/.env`)

| Variable | Default | Purpose |
|---|---|---|
| `PHISHGUARD_ANALYST_USERNAME` / `_PASSWORD` | unset (login disabled) | Analyst account |
| `PHISHGUARD_SECRET_KEY` | random per start | Token signing key |
| `PHISHGUARD_ENABLE_NETWORK_CHECKS` | `false` | Follow redirects of submitted links (outbound requests; private IPs blocked) |
| `PHISHGUARD_DB` | `backend/data/phishguard.sqlite3` | SQLite database |
| `PHISHGUARD_MODEL` | `backend/models/url_model.joblib` | URL model bundle |
| `PHISHGUARD_CORS_ORIGINS` | `http://localhost:3000` | Allowed origins if the browser calls the API directly |

## Known limitations

* Destination pages are never fetched or rendered; no domain-age/WHOIS or threat-intelligence lookups.
* Rule weights have not been evaluated on a labelled Indian SMS/e-mail/QR dataset — building one is the main open research task.
* Brand list (`brands.json`) is hand-maintained; verify domains, especially new `.bank.in` addresses, before release.
* Single analyst account; for multi-user deployments replace `auth.py` with a proper identity provider.
* Outlook `.msg` files are not supported (save as `.eml`).

## Security

Never commit credentials, `.env` files, private datasets or model binaries (see `.gitignore`).
