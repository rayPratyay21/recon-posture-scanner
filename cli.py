"""Standalone CLI runner for the Authorized Website Security Posture & Recon Scanner."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from dotenv import load_dotenv

load_dotenv()

from scanner import AuthorizationRequiredError, InvalidTargetError, TIMEOUT_SECONDS
from scanner.breach_leak import HIBP_ATTRIBUTION
from scanner.header_grade import HEADER_GRADE_DISCLAIMER, format_header_grade_label
from scanner.hsts_preload import format_preload_status_label
from scanner.runner import render_markdown_report, run_scan
from scanner.security_txt import summarize_security_txt_display


def _format_breach_source_status(raw_status: Any) -> str:
    norm = str(raw_status or "unknown").strip().lower()
    if norm == "skipped_no_key":
        return "skipped (no key)"
    if norm == "skipped_no_token":
        return "skipped (no token)"
    if norm == "not_verified":
        return "not verified (HTTP 403)"
    if norm == "rate_limited":
        return "rate limited"
    if norm == "skipped_ip":
        return "skipped (IP literal)"
    return norm or "unknown"


def _print_terminal_summary(result: dict[str, Any]) -> None:
    score = result["score"]
    whois_info = result.get("whois") or {}
    http_tls = result.get("http_tls") or {}
    dns = result.get("dns") or {}
    open_ports = result.get("open_ports") or []
    tech_stack = result.get("tech_stack") or []
    findings = score.get("findings") or []

    print("=" * 72)
    print(f" AUTHORIZED SECURITY POSTURE REPORT: {result['hostname']}")
    print("=" * 72)
    print(f" Target URL          : {result['target']}")
    print(f" Scan ID (SQLite)    : {result.get('scan_id') or 'not saved'}")
    print(f" Scanned At (UTC)    : {result['scanned_at']}")
    print(
        f" Security Score      : {score['posture_score']}/100 "
        f"(Grade {score['grade']} | Risk: {score['risk_level']} | Exposure: {score['exposure_risk_score']}/100)"
    )
    takeover = result.get("takeover_results") or {}
    takeover_status = result.get("takeover_check_status") or takeover.get("takeover_check_status") or "unknown"
    takeover_candidates = takeover.get("candidates") or []
    print(
        f" Summary Counts      : {score['findings_count']} findings | "
        f"{len(dns.get('subdomains') or [])} subdomains | "
        f"{len(open_ports)} open ports | {len(tech_stack)} technologies"
    )
    print(
        f" Takeover Check      : status={takeover_status} | "
        f"checked={takeover.get('checked_count', 0)} | "
        f"candidates={len(takeover_candidates)}"
    )
    email_auth = result.get("email_auth") or {}
    if email_auth:
        email_status = result.get("email_auth_status") or email_auth.get("email_auth_status") or "unknown"
        spf_info = email_auth.get("spf") or {}
        dmarc_info = email_auth.get("dmarc") or {}
        dkim_info = email_auth.get("dkim") or {}
        dkim_found = [item.get("selector") for item in (dkim_info.get("selectors_found") or []) if item.get("selector")]
        mail_flag = "does-not-send-mail" if email_auth.get("does_not_send_mail") else "active"
        print(
            f" Email Auth          : status={email_status} ({mail_flag}) | "
            f"spf={spf_info.get('policy') or spf_info.get('status') or 'unknown'} | "
            f"dmarc={dmarc_info.get('policy') or dmarc_info.get('status') or 'unknown'} | "
            f"dkim={','.join(dkim_found) if dkim_found else 'none'}"
        )
    caa = result.get("caa_results") or {}
    if caa:
        caa_status = result.get("caa_status") or caa.get("caa_status") or "unknown"
        caa_source = caa.get("resolved_domain") or "none"
        caa_issue = [item.get("value") for item in (caa.get("issue") or []) if item.get("value")]
        print(
            f" CAA Check           : status={caa_status} | "
            f"source={caa_source} | "
            f"issue={','.join(caa_issue) if caa_issue else 'none'}"
        )
    print("-" * 72)
    print(
        f" TLS / HTTPS         : https={http_tls.get('https_supported')} | "
        f"version={http_tls.get('tls_version') or 'N/A'} | "
        f"cert={http_tls.get('cert_status')} | "
        f"http->https={http_tls.get('http_redirects_to_https')}"
    )
    hsts_preload = result.get("hsts_preload") or {}
    hsts_preload_label = format_preload_status_label(hsts_preload.get("list_status"))
    print(f"   HSTS preload: {hsts_preload_label}")
    header_grade = result.get("header_grade") or {}
    if header_grade:
        grade_label = format_header_grade_label(header_grade)
        print(f"   Header Grade (Observatory-style header grade): {grade_label}")
        print(f"   Disclaimer  : {header_grade.get('disclaimer') or HEADER_GRADE_DISCLAIMER}")
        tests = [t for t in (header_grade.get("tests") or []) if isinstance(t, dict)]
        assessed = [t for t in tests if t.get("status") == "assessed"]
        not_assessed = [t for t in tests if t.get("status") == "not_assessed"]
        if assessed:
            print("   Assessed Tests:")
            for t in assessed:
                mod = int(t.get("modifier") or 0)
                mod_str = f"+{mod}" if mod > 0 else str(mod)
                print(f"     - {t.get('name')}: {t.get('result')} ({mod_str})")
        if not_assessed:
            print("   Not-Assessed Tests:")
            for t in not_assessed:
                reason = t.get("reason") or "not assessed"
                print(f"     - {t.get('name')}: {reason}")
    print(
        f" Domain WHOIS        : registrar={whois_info.get('registrar') or 'N/A'} | "
        f"expires={whois_info.get('expiration_date') or 'N/A'} "
        f"(days={whois_info.get('days_until_expiration')}) | "
        f"dnssec={whois_info.get('dnssec_status') or 'unknown'}"
    )
    if tech_stack:
        tech_labels = [
            f"{t['name']}" + (f" {t['version']}" if t.get("version") else "")
            for t in tech_stack
        ]
        print(f" Technologies        : {', '.join(tech_labels)}")
    if open_ports:
        port_labels = [
            f"{p['port']}/{p['service']}" + (" [SENSITIVE]" if p.get("is_sensitive") else "")
            for p in open_ports
        ]
        print(f" Open Ports          : {', '.join(port_labels)}")

    breach_leak = result.get("breach_leak") or {}
    if breach_leak:
        hibp_cat = breach_leak.get("hibp_catalogue") or {}
        hibp_dom = breach_leak.get("hibp_domain") or {}
        gh_code = breach_leak.get("github_code") or {}
        cat_breaches = hibp_cat.get("breaches") or []
        dom_breaches = hibp_dom.get("breach_names") or []
        gh_candidates = gh_code.get("candidates") or []
        print("-" * 72)
        print(" Breach & Leak Exposure:")
        print(f"   HIBP Breach Catalogue : {_format_breach_source_status(hibp_cat.get('status'))}")
        print(f"   HIBP Domain Search    : {_format_breach_source_status(hibp_dom.get('status'))}")
        print(f"   GitHub Code Search    : {_format_breach_source_status(gh_code.get('status'))}")
        if cat_breaches:
            breach_summary = ", ".join(
                f"{b.get('Name')} ({b.get('BreachDate')})" for b in cat_breaches
            )
        else:
            breach_summary = "None"
        print(f"   Breaches (A)          : {breach_summary}")
        alias_count = int(hibp_dom.get("alias_count") or 0)
        dom_suffix = f" (breaches: {', '.join(dom_breaches)})" if dom_breaches else ""
        print(f"   Affected Aliases (B)  : {alias_count}{dom_suffix}")
        if gh_candidates:
            repo_paths = ", ".join(
                f"{c.get('repository')}/{c.get('path')}".strip("/") for c in gh_candidates[:5]
            )
        else:
            repo_paths = "None"
        print(f"   GitHub Candidates (C) : {repo_paths}")
        print(f"   Attribution           : {breach_leak.get('attribution') or HIBP_ATTRIBUTION}")

    origin_disc = result.get("origin_discovery") or {}
    origin_status = result.get("origin_discovery_status") or origin_disc.get("origin_discovery_status") or "not_run"
    print("-" * 72)
    print(" Origin Exposure:")
    if origin_status == "not_run":
        print("   Status                : not run (opt-in)")
    else:
        sources = origin_disc.get("sources") or {}
        print(f"   Status                : {origin_status}")
        print(f"   Unproxied DNS (A)     : {(sources.get('unproxied_dns') or {}).get('status') or 'unknown'}")
        print(f"   Mail Infra (B)        : {(sources.get('mail_infra') or {}).get('status') or 'unknown'}")
        print(f"   CDN Range Filter (C)  : {(sources.get('cdn_ranges') or {}).get('status') or 'unknown'}")
        print(f"   Historical DNS (D)    : {(sources.get('historical_dns') or {}).get('status') or 'unknown'}")
        dropped_priv = int(origin_disc.get("dropped_private_count") or 0)
        if dropped_priv > 0:
            print(f"   Private IPs Dropped   : {dropped_priv}")
        origin_cands = origin_disc.get("candidates") or []
        if not origin_cands:
            print("   Candidates            : None")
        else:
            print("   Caveat                : unverified candidate. Shared hosting and reused IPs can produce false matches.")
            for cand in origin_cands:
                srcs = ", ".join(cand.get("sources") or []) or "unknown"
                hosts = ", ".join(cand.get("hostnames") or []) or "none"
                ptr = cand.get("ptr") or "none"
                print(
                    f"   - {cand.get('ip')} | confidence={cand.get('confidence')} | "
                    f"sources={srcs} | hostnames={hosts} | ptr={ptr}"
                )

    print("-" * 72)
    sec_txt = (result.get("passive_checks") or {}).get("security_txt") or {}
    if sec_txt:
        summary = summarize_security_txt_display(sec_txt)
        print(" security.txt:")
        print(f"   Location              : {summary['location_label']}")
        print(f"   Validity              : {summary['validity_label']}")
        print(f"   Expires               : {summary['expires_label']}")
        print(f"   Contacts              : {', '.join(summary['contacts']) if summary['contacts'] else 'None'}")
        print(f"   Policy URL            : {', '.join(summary['policies']) if summary['policies'] else 'None'}")
        print(f"   Signature             : {summary['signature_label']}")
        if summary["too_large_reason"]:
            print(f"   Size Limit            : {summary['too_large_reason']}")
        for heading, items in (("Errors", summary["errors"]), ("Warnings", summary["warnings"])):
            if items:
                print(f"   {heading}:")
                for msg in items:
                    print(f"     - {msg}")
            else:
                print(f"   {heading:21} : None")
        print("-" * 72)

    print(" FINDINGS & DEDUCTIONS:")
    if not findings:
        print("  [OK] No security posture deductions recorded.")
    else:
        for idx, item in enumerate(findings, start=1):
            print(
                f"  {idx}. [{item['severity'].upper()}] {item['title']} "
                f"(-{item['points_deducted']} pts) [{item['rule_id']}]"
            )
            print(f"     Evidence    : {item['evidence']}")
            print(f"     Remediation : {item['remediation']}")

    if result.get("errors"):
        print("-" * 72)
        print(" COLLECTOR NOTES / NON-FATAL WARNINGS:")
        for err in result["errors"]:
            print(f"  - {err}")

    advisor = result.get("advisor_results") or {}
    advisor_suggestions = advisor.get("suggestions") or []
    if advisor_suggestions:
        print("-" * 72)
        print(" SUGGESTED NEXT STEPS (AI ADVISOR - ADVISORY ONLY):")
        for idx, item in enumerate(advisor_suggestions, start=1):
            mod = item.get("maps_to_module") or "manual"
            tier = item.get("risk_tier") or "passive"
            print(f"  {idx}. [{tier.upper()} | {mod}] {item.get('suggestion')}")
            print(f"     Rationale: {item.get('rationale')}")
    print("=" * 72)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Authorized Website Security Posture & Recon Scanner "
            "(strictly passive recon & defensive configuration audit)."
        )
    )
    parser.add_argument(
        "target",
        help="Authorized target domain or URL (e.g., example.com or https://example.com)",
    )
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Required confirmation that you have explicit authorization to audit this target.",
    )
    parser.add_argument(
        "--format",
        choices=("summary", "json", "markdown"),
        default="summary",
        help="Output format written to stdout (default: summary).",
    )
    parser.add_argument(
        "-o",
        "--out",
        help="Optional output file path. Uses JSON if ending in .json, Markdown if .md, else matches --format.",
    )
    parser.add_argument(
        "--db",
        default=None,
        help="Optional SQLite database file path (default: posture_scans.db).",
    )
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="Run scan without persisting results to SQLite.",
    )
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow scanning private, loopback, link-local, or reserved IP targets.",
    )
    parser.add_argument(
        "--skip-cve",
        action="store_true",
        help="Skip NVD CVE cross-referencing for detected technologies.",
    )
    parser.add_argument(
        "--skip-takeover-check",
        action="store_true",
        help="Skip passive subdomain takeover detection on discovered crt.sh subdomains.",
    )
    parser.add_argument(
        "--skip-email-auth",
        action="store_true",
        help="Skip passive SPF, DKIM, and DMARC DNS authentication checks.",
    )
    parser.add_argument(
        "--skip-caa",
        action="store_true",
        help="Skip passive CAA (Certification Authority Authorization) DNS checks.",
    )
    parser.add_argument(
        "--skip-hsts-preload",
        action="store_true",
        help="Skip querying the public HSTS preload list (hstspreload.org).",
    )
    parser.add_argument(
        "--skip-breach-check",
        action="store_true",
        help="Skip passive third-party breach and leak exposure checks (HIBP & GitHub).",
    )
    parser.add_argument(
        "--origin-discovery",
        action="store_true",
        help="Opt-in passive origin-exposure discovery for CDN-fronted targets (DNS & third-party indexes only).",
    )
    parser.add_argument(
        "--skip-advisor",
        action="store_true",
        help="Skip the optional Gemini AI 'what to do next' advisor.",
    )
    parser.add_argument(
        "--advisor-minimal",
        action="store_true",
        help="Redact raw headers, banners, and evidence strings before sending scan data to Gemini.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=TIMEOUT_SECONDS,
        help=f"Per-operation network timeout in seconds (default: {TIMEOUT_SECONDS}).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.authorized:
        print(
            "Error: Refusing to scan without explicit authorization.\n"
            "Pass --authorized to confirm you own or have written permission to audit this target.",
            file=sys.stderr,
        )
        return 2

    if args.timeout <= 0:
        print("Error: --timeout must be greater than 0.", file=sys.stderr)
        return 2

    try:
        result = run_scan(
            raw_target=args.target,
            authorized=True,
            save_to_db=not args.no_save,
            db_path=args.db,
            timeout=args.timeout,
            allow_private=args.allow_private,
            skip_cve=args.skip_cve,
            skip_takeover_check=args.skip_takeover_check,
            skip_email_auth=args.skip_email_auth,
            skip_caa=args.skip_caa,
            skip_hsts_preload=args.skip_hsts_preload,
            skip_breach_check=args.skip_breach_check,
            origin_discovery=args.origin_discovery,
            skip_advisor=args.skip_advisor,
            advisor_minimal=args.advisor_minimal,
        )
    except (AuthorizationRequiredError, InvalidTargetError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001
        print(f"Scan failed unexpectedly: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        print(json.dumps(result, indent=2))
    elif args.format == "markdown":
        print(render_markdown_report(result))
    else:
        _print_terminal_summary(result)

    if args.out:
        out_path = Path(args.out)
        suffix = out_path.suffix.lower()
        if suffix == ".json" or (suffix != ".md" and args.format == "json"):
            content = json.dumps(result, indent=2) + "\n"
        else:
            content = render_markdown_report(result)
        out_path.write_text(content, encoding="utf-8")
        print(f"Saved report to {out_path}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
