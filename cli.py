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
from scanner.hsts_preload import format_preload_status_label
from scanner.runner import render_markdown_report, run_scan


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
