# Authorized Website Security Posture & Recon Dashboard

A modular, defensive-only passive reconnaissance, configuration auditing, and security posture scoring platform built with Python, SQLite, Flask, and pure HTML/CSS/Vanilla JavaScript.

## Authorized-Use & Safety Notice

- **Strict Authorization Requirement:** Only scan domains, hosts, or web applications that you own or have explicit written authorization to assess.
- Both the CLI (`--authorized`) and the Web UI (explicit confirmation checkbox) refuse to execute scans without affirmative confirmation.
- **Strictly Passive & Bounded:** No fuzzing, brute-forcing, credential testing, active exploitation, or intrusive payloads are included. All socket/HTTP operations enforce a **3-second timeout** and a **maximum of 10 concurrent worker threads**.


## Setup

```bash
python -m pip install -r requirements.txt
```

For the optional Gemini AI advisor and assistant, create a `.env` file at the project root with `GEMINI_API_KEY=...` (no quotes or trailing spaces). Never commit `.env` (it is gitignored) or hardcode API keys in source files.

## Usage

### 1. Standalone CLI

```bash
# View help
python cli.py --help

# Run an authorized passive scan (terminal summary)
python cli.py example.com --authorized

# Output JSON or Markdown and save to file
python cli.py https://example.com --authorized --format markdown -o report.md
python cli.py example.com --authorized --format json -o report.json
```

### 2. Web Dashboard & API

```bash
python app.py
```

Then open `http://127.0.0.1:5000` in your browser, enter an authorized target, check the authorization box, and click **Run Scan**.

### 3. Run Unit Tests

```bash
pytest -v
```

## Optional Gemini AI Advisor & Privacy Notice

- **Opt-in only:** If `GEMINI_API_KEY` is unset (or `--skip-advisor` / `skip_advisor: true` is passed), the advisor is a no-op (`advisor_status: "skipped_no_key"` / `"skipped"`) and the rest of the scanner works identically.
- **Configuration:** Place `GEMINI_API_KEY=...` in a gitignored `.env` file at the project root (never commit `.env` or hardcode keys in source files).
- **Privacy Notice:** Enabling the advisor sends completed scan telemetry (HTTP headers, server banners, detected technology stack, and findings) to Google's Gemini API. For sensitive or client-authorized engagements, pass `--advisor-minimal` (or `advisor_minimal: true` via `/api/scan`) to redact raw headers, server banners, WHOIS strings, and evidence text—sending only structured fields (CVE IDs, finding titles/rule IDs, severities, scores, and module statuses).
- **Human-in-the-loop only:** The advisor returns structured recommendations and never automatically runs scans or changes scan parameters.

## Deterministic Scoring Rubric (0–100)

- **Baseline:** `100` (clamped between `0` and `100`)
- **Exposure Risk Score:** `100 - posture_score`
- **Grades:** `A` (90–100), `B` (80–89), `C` (70–79), `D` (60–69), `F` (<60)

| Category | Rule | Severity | Deduction |
|---|---|---|---:|
| TLS & Transport | No HTTPS / unreachable HTTPS | Critical | -25 |
| TLS & Transport | Expired or invalid TLS certificate | Critical | -25 |
| TLS & Transport | Negotiated TLS < 1.2 | High | -15 |
| TLS & Transport | Missing `Strict-Transport-Security` (HSTS) | Medium | -8 |
| Domain & WHOIS | Domain expiring within 30 days | High | -10 |
| Domain & WHOIS | DNSSEC unsigned or disabled | Low | -3 |
| Headers & Tech | Missing `Content-Security-Policy` | Medium | -8 |
| Headers & Tech | Missing `X-Frame-Options` & CSP `frame-ancestors` | Low | -5 |
| Headers & Tech | Missing `X-Content-Type-Options: nosniff` | Low | -4 |
| Headers & Tech | Missing `Referrer-Policy` | Low | -3 |
| Headers & Tech | Verbose `Server` / `X-Powered-By` / CMS version disclosure | Low | -4 |
| Cookies | Session/auth cookie missing `Secure` | Medium | -6 |
| Cookies | Session/auth cookie missing `HttpOnly` | Medium | -6 |
| Exposed Paths & Ports | Public `/.env` or `/.git/HEAD` with valid signature | Critical | -25 |
| Exposed Paths & Ports | Sensitive admin/DB port open (`21, 22, 445, 3306, 3389, 5432`) | High | -10 each |

## Observatory-style Header Grade

In addition to the 0–100 security posture score, the scanner computes a separate **Observatory-style header grade** (`A+` to `F`, or `not_graded`) purely from already-collected HTTP headers, cookies, HTML (`<script src>` SRI), and HSTS preload telemetry. It makes zero extra network requests and never modifies the 0–100 posture score.

- **Attribution:** The scoring rubric and per-header modifier model are reimplemented in original Python based on Mozilla's [mdn/mdn-http-observatory](https://github.com/mdn/mdn-http-observatory) project (MPL-2.0).
- **Disclaimer:** Not an official Mozilla score. Subset of Observatory tests; may differ from the live Observatory result (for example, CORS requires an active cross-origin probe and is always marked `not_assessed`).
