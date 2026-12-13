# Authorized Website Security Posture & Recon Dashboard

A modular, defensive-only passive reconnaissance, configuration auditing, and security posture scoring platform built with Python, SQLite, Flask, and pure HTML/CSS/Vanilla JavaScript.

## Authorized-Use & Safety Notice

- **Strict Authorization Requirement:** Only scan domains, hosts, or web applications that you own or have explicit written authorization to assess.
- Both the CLI (`--authorized`) and the Web UI (explicit confirmation checkbox) refuse to execute scans without affirmative confirmation.
- **Strictly Passive & Bounded:** No fuzzing, brute-forcing, credential testing, active exploitation, or intrusive payloads are included. All socket/HTTP operations enforce a **3-second timeout** and a **maximum of 10 concurrent worker threads**.

## Project Structure

```text
posture-scanner/
├── scanner/
│   ├── __init__.py          # Shared guardrails, timeouts, target validation
│   ├── dns_recon.py         # DNS records (A, AAAA, MX, NS, TXT, CNAME) + crt.sh subdomains
│   ├── whois_recon.py       # Registrar, creation/expiry dates, domain age, nameservers, DNSSEC
│   ├── tech_fingerprint.py  # Passive web server, CDN/WAF, CMS, frontend, backend detection
│   ├── http_tls.py          # TLS version/cipher/cert expiry, HTTP->HTTPS redirect, headers
│   ├── port_check.py        # Bounded TCP check on 14 common ports + passive banner read
│   ├── passive_checks.py    # robots.txt, security.txt, /.env & /.git/HEAD status checks, cookies, mixed content
│   ├── scorer.py            # Deterministic 0-100 posture scoring engine & deductions
│   ├── db.py                # Normalized SQLite persistence
│   └── runner.py            # Scan orchestrator & Markdown report generator
├── web/
│   ├── index.html           # Single-page dark-mode dashboard
│   ├── style.css            # Pitch-black / dark-slate theme (#0d1117 / #161b22)
│   └── app.js               # Vanilla JS client, score ring, filterable tables, history & export
├── tests/
│   └── test_scorer.py       # Unit tests for scoring math, parsers, guardrails, and SQLite
├── app.py                   # Flask API & static frontend server
├── cli.py                   # Standalone CLI runner
└── requirements.txt         # Minimal Python dependencies
```

## Setup

```bash
pip install -r requirements.txt
```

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
