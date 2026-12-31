"""Scan orchestrator enforcing authorization, concurrency limits, scoring, and persistence."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import os
import socket
from typing import Any

from scanner import (
    DNS_QUERY_LIFETIME,
    DNS_QUERY_TIMEOUT,
    HTTP_TIMEOUT_SECONDS,
    MAX_WORKERS,
    NVD_TIMEOUT_SECONDS,
    PORT_TIMEOUT_SECONDS,
    TIMEOUT_SECONDS,
    AuthorizationRequiredError,
    InvalidTargetError,
    is_private_or_reserved_ip,
    normalize_target,
)
from scanner.ai_advisor import DEFAULT_GEMINI_MODEL, generate_advisor_suggestions
from scanner.breach_leak import HIBP_ATTRIBUTION, collect_breach_leak
from scanner.caa_check import apply_crtsh_wildcard_context, collect_caa
from scanner.cve_lookup import lookup_cves_for_tech_stack
from scanner.db import save_scan
from scanner.dns_recon import collect_dns_recon
from scanner.email_auth import collect_email_auth
from scanner.header_grade import HEADER_GRADE_DISCLAIMER, format_header_grade_label, grade_headers
from scanner.hsts_preload import collect_hsts_preload, format_preload_status_label
from scanner.http_tls import inspect_http_and_tls
from scanner.origin_discovery import UNVERIFIED_CANDIDATE_CAVEAT, collect_origin_discovery
from scanner.passive_checks import run_passive_checks
from scanner.port_check import check_common_ports
from scanner.scorer import _looks_like_waf_block, score_posture
from scanner.security_txt import summarize_security_txt_display
from scanner.takeover_check import check_subdomain_takeovers
from scanner.tech_fingerprint import fingerprint_target
from scanner.whois_recon import collect_whois


def _block_private_targets(hostname: str, is_ip: bool, allow_private: bool) -> None:
    """Reject targets resolving to private, loopback, link-local, or reserved IPs unless allowed."""
    if allow_private:
        return

    if is_ip:
        candidate_ips = [hostname]
    else:
        try:
            addr_infos = socket.getaddrinfo(hostname, None)
        except OSError:
            return
        candidate_ips = [info[4][0] for info in addr_infos if info and len(info) > 4 and info[4]]

    for ip in candidate_ips:
        if is_private_or_reserved_ip(ip):
            raise InvalidTargetError(
                f"Refusing to scan private, loopback, link-local, or reserved target '{hostname}' "
                f"(resolved to {ip}). Pass --allow-private if scanning an authorized internal host."
            )


def run_scan(
    raw_target: str,
    authorized: bool = False,
    save_to_db: bool = True,
    db_path: str | None = None,
    timeout: float | None = None,
    allow_private: bool = False,
    skip_cve: bool = False,
    skip_takeover_check: bool = False,
    skip_email_auth: bool = False,
    skip_caa: bool = False,
    skip_hsts_preload: bool = False,
    skip_breach_check: bool = False,
    origin_discovery: bool = False,
    skip_advisor: bool = False,
    advisor_minimal: bool = False,
) -> dict[str, Any]:
    """Execute a complete passive posture & recon scan on an explicitly authorized target."""
    if not authorized:
        raise AuthorizationRequiredError(
            "Explicit authorization confirmation is required before running any scan "
            "(pass --authorized on CLI or check the authorization box in the dashboard)."
        )

    http_timeout = HTTP_TIMEOUT_SECONDS if timeout is None else timeout
    crt_timeout = HTTP_TIMEOUT_SECONDS if timeout is None else timeout
    dns_lifetime = DNS_QUERY_LIFETIME if timeout is None else min(timeout, DNS_QUERY_LIFETIME)
    whois_timeout = TIMEOUT_SECONDS if timeout is None else timeout
    port_timeout = PORT_TIMEOUT_SECONDS if timeout is None else min(timeout, PORT_TIMEOUT_SECONDS)
    cve_timeout = NVD_TIMEOUT_SECONDS if timeout is None else timeout
    advisor_timeout = TIMEOUT_SECONDS if timeout is None else timeout

    target_info = normalize_target(raw_target)
    hostname = target_info["hostname"]
    domain = target_info["domain"]
    is_ip = target_info["is_ip"]
    _block_private_targets(hostname, is_ip, allow_private)

    with ThreadPoolExecutor(max_workers=min(7, MAX_WORKERS)) as pool:
        dns_future = pool.submit(collect_dns_recon, hostname, domain, is_ip, dns_lifetime, crt_timeout)
        whois_future = pool.submit(collect_whois, domain, is_ip, whois_timeout)
        http_future = pool.submit(inspect_http_and_tls, target_info, http_timeout)
        port_future = pool.submit(check_common_ports, hostname, port_timeout)
        email_auth_future = pool.submit(
            collect_email_auth,
            domain,
            is_ip,
            dns_lifetime,
            skip_email_auth,
        )
        caa_future = pool.submit(
            collect_caa,
            hostname,
            is_ip,
            dns_lifetime,
            skip_caa,
        )
        breach_future = pool.submit(
            collect_breach_leak,
            hostname,
            is_ip,
            http_timeout,
            skip_breach_check,
            db_path,
            save_to_db or (db_path is not None),
        )

        dns_result = dns_future.result()
        whois_result = whois_future.result()
        http_tls_result = http_future.result()
        port_result = port_future.result()
        email_auth_result = email_auth_future.result()
        caa_result = caa_future.result()
        breach_leak_result = breach_future.result()

    caa_result = apply_crtsh_wildcard_context(caa_result, dns_result)

    tech_stack = fingerprint_target(
        headers=http_tls_result.get("headers"),
        html=http_tls_result.get("html_snippet") or "",
        cookies=http_tls_result.get("set_cookies") or [],
    )

    cve_results = lookup_cves_for_tech_stack(
        tech_stack=tech_stack,
        timeout=cve_timeout,
        db_path=db_path,
        use_cache=save_to_db or (db_path is not None),
        skip_cve=skip_cve,
    )

    passive_checks = run_passive_checks(
        base_url=target_info["base_url"],
        http_tls_result=http_tls_result,
        timeout=http_timeout,
    )

    takeover_results = check_subdomain_takeovers(
        subdomains=dns_result.get("subdomains") or [],
        dns_errors=dns_result.get("errors") or [],
        is_ip=is_ip,
        skip_takeover_check=skip_takeover_check,
        dns_timeout=min(DNS_QUERY_TIMEOUT, dns_lifetime),
        dns_lifetime=dns_lifetime,
        http_timeout=http_timeout,
        allow_private=allow_private,
    )

    hsts_preload_result = collect_hsts_preload(
        domain=domain,
        http_tls_result=http_tls_result,
        is_ip=is_ip,
        timeout=http_timeout,
        skip_hsts_preload=skip_hsts_preload,
    )

    if origin_discovery:
        origin_discovery_result = collect_origin_discovery(
            hostname=hostname,
            apex_domain=domain,
            is_ip=is_ip,
            tech_stack=tech_stack,
            dns_result=dns_result,
            email_auth_result=email_auth_result,
            origin_discovery=True,
            timeout=http_timeout,
            dns_timeout=min(DNS_QUERY_TIMEOUT, dns_lifetime),
            dns_lifetime=dns_lifetime,
            db_path=db_path,
            use_cache=save_to_db or (db_path is not None),
        )
    else:
        origin_discovery_result = {
            "origin_discovery_status": "not_run",
            "domain": hostname,
            "apex_domain": domain,
            "cdn_provider": None,
            "dropped_private_count": 0,
            "sources": {
                "unproxied_dns": {"status": "not_run"},
                "mail_infra": {"status": "not_run"},
                "cdn_ranges": {"status": "not_run", "provider": None},
                "historical_dns": {"status": "not_run"},
            },
            "candidates": [],
            "caveat": UNVERIFIED_CANDIDATE_CAVEAT,
            "notes": [],
            "errors": [],
        }

    cdn_waf_detected = any(t.get("category") == "CDN/WAF" for t in tech_stack)
    cdn_context = {
        "cdn_waf_detected": cdn_waf_detected,
        "waf_interference_suspected": cdn_waf_detected and _looks_like_waf_block(http_tls_result),
        "waf_detected": bool(http_tls_result.get("waf_detected") or passive_checks.get("waf_detected")),
    }
    header_grade = grade_headers(
        http_tls_result,
        passive_checks,
        hsts_preload_result,
        cdn_context,
    )

    # Discard large HTML snippet before scoring/storage while keeping all parsed signals
    http_tls_clean = {k: v for k, v in http_tls_result.items() if k != "html_snippet"}

    score_payload = score_posture(
        {
            "dns": dns_result,
            "http_tls": http_tls_clean,
            "whois": whois_result,
            "tech_stack": tech_stack,
            "passive_checks": passive_checks,
            "open_ports": port_result.get("open_ports") or [],
            "cve_results": cve_results,
            "takeover_results": takeover_results,
            "email_auth": email_auth_result,
            "caa_results": caa_result,
            "hsts_preload": hsts_preload_result,
            "breach_leak": breach_leak_result,
            "origin_discovery": origin_discovery_result,
        }
    )

    errors: list[str] = []
    errors.extend(dns_result.get("errors") or [])
    if whois_result.get("error"):
        errors.append(str(whois_result["error"]))
    if http_tls_clean.get("http_error"):
        errors.append(f"HTTP: {http_tls_clean['http_error']}")
    errors.extend(http_tls_clean.get("notes") or [])
    errors.extend(passive_checks.get("notes") or [])
    errors.extend(cve_results.get("notes") or [])
    errors.extend(cve_results.get("errors") or [])
    errors.extend(takeover_results.get("notes") or [])
    errors.extend(takeover_results.get("errors") or [])
    errors.extend(email_auth_result.get("notes") or [])
    errors.extend(email_auth_result.get("errors") or [])
    errors.extend(caa_result.get("notes") or [])
    errors.extend(caa_result.get("errors") or [])
    errors.extend(hsts_preload_result.get("notes") or [])
    errors.extend(hsts_preload_result.get("errors") or [])
    errors.extend(breach_leak_result.get("notes") or [])
    errors.extend(breach_leak_result.get("errors") or [])
    errors.extend(origin_discovery_result.get("notes") or [])
    errors.extend(origin_discovery_result.get("errors") or [])
    errors.extend(port_result.get("errors") or [])
    errors = list(dict.fromkeys(errors))

    scan_result: dict[str, Any] = {
        "scan_id": None,
        "target": target_info["base_url"],
        "hostname": hostname,
        "domain": domain,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "dns": {
            "records": dns_result.get("records") or {},
            "subdomains": dns_result.get("subdomains") or [],
        },
        "whois": whois_result,
        "tech_stack": tech_stack,
        "cve_lookup_status": cve_results.get("cve_lookup_status", "ok"),
        "cve_results": cve_results,
        "takeover_check_status": takeover_results.get("takeover_check_status", "ok"),
        "takeover_results": takeover_results,
        "email_auth_status": email_auth_result.get("email_auth_status", "ok"),
        "email_auth": email_auth_result,
        "caa_status": caa_result.get("caa_status", "ok"),
        "caa_results": caa_result,
        "hsts_preload_status": hsts_preload_result.get("hsts_preload_status", "ok"),
        "hsts_preload": hsts_preload_result,
        "breach_leak_status": breach_leak_result.get("breach_leak_status", "ok"),
        "breach_leak": breach_leak_result,
        "origin_discovery_status": origin_discovery_result.get("origin_discovery_status", "not_run"),
        "origin_discovery": origin_discovery_result,
        "http_tls": http_tls_clean,
        "header_grade": header_grade,
        "open_ports": port_result.get("open_ports") or [],
        "passive_checks": passive_checks,
        "score": score_payload,
        "errors": errors,
    }

    if skip_advisor:
        advisor_results = {
            "advisor_status": "skipped",
            "suggestions": [],
            "minimal_mode": bool(advisor_minimal),
            "model": DEFAULT_GEMINI_MODEL,
            "notes": [],
            "errors": [],
        }
    elif not (os.environ.get("GEMINI_API_KEY") or "").strip():
        advisor_results = {
            "advisor_status": "skipped_no_key",
            "suggestions": [],
            "minimal_mode": bool(advisor_minimal),
            "model": DEFAULT_GEMINI_MODEL,
            "notes": [],
            "errors": [],
        }
    else:
        advisor_results = generate_advisor_suggestions(
            scan_result,
            timeout=advisor_timeout,
            skip_advisor=False,
            advisor_minimal=advisor_minimal,
        )

    advisor_notes = (advisor_results.get("notes") or []) + (advisor_results.get("errors") or [])
    if advisor_notes:
        scan_result["errors"] = list(dict.fromkeys([*scan_result["errors"], *advisor_notes]))

    scan_result["advisor_status"] = advisor_results.get("advisor_status", "skipped_no_key")
    scan_result["advisor_results"] = advisor_results

    if save_to_db:
        scan_result["scan_id"] = save_scan(scan_result, db_path=db_path)

    return scan_result


def render_markdown_report(scan_result: dict[str, Any]) -> str:
    """Format a scan result dictionary into a clean Markdown security posture report."""
    score = scan_result.get("score") or {}
    whois_info = scan_result.get("whois") or {}
    http_tls = scan_result.get("http_tls") or {}
    dns = scan_result.get("dns") or {}
    subdomains = dns.get("subdomains") or []
    open_ports = scan_result.get("open_ports") or []
    tech_stack = scan_result.get("tech_stack") or []
    findings = score.get("findings") or []

    lines: list[str] = [
        f"# Security Posture Report: {scan_result.get('hostname', scan_result.get('target'))}",
        "",
        f"- **Target:** {scan_result.get('target')}",
        f"- **Scanned At (UTC):** {scan_result.get('scanned_at')}",
        f"- **Security Posture Score:** {score.get('posture_score')}/100 (Grade **{score.get('grade')}**, Risk: **{score.get('risk_level')}**)",
        f"- **Exposure Risk Score:** {score.get('exposure_risk_score')}/100",
        "",
        "## Summary Metrics",
        f"- Findings: {score.get('findings_count', len(findings))}",
        f"- Subdomains Discovered (crt.sh): {len(subdomains)}",
        f"- Open Common Ports: {len(open_ports)}",
        f"- Detected Technologies: {len(tech_stack)}",
        f"- CVE Lookup Status: {scan_result.get('cve_lookup_status') or 'unknown'}",
        f"- Subdomain Takeover Check Status: {scan_result.get('takeover_check_status') or 'unknown'}",
        f"- Email Auth Status: {scan_result.get('email_auth_status') or 'unknown'}",
        f"- CAA Check Status: {scan_result.get('caa_status') or 'unknown'}",
        f"- HSTS Preload Status: {scan_result.get('hsts_preload_status') or 'unknown'}",
        f"- Breach & Leak Check Status: {scan_result.get('breach_leak_status') or 'unknown'}",
        f"- Origin Exposure Status: {scan_result.get('origin_discovery_status') or 'not_run'}",
        f"- AI Advisor Status: {scan_result.get('advisor_status') or 'skipped_no_key'}",
        "",
        "## Findings & Remediation",
    ]

    if not findings:
        lines.append("No posture deductions recorded.")
    else:
        for f in findings:
            lines.extend(
                [
                    f"### [{f['severity']}] {f['title']} (-{f['points_deducted']} pts)",
                    f"- **Rule:** `{f['rule_id']}` ({f['category']})",
                    f"- **Evidence:** {f['evidence']}",
                    f"- **Remediation:** {f['remediation']}",
                    "",
                ]
            )

    hsts_preload = scan_result.get("hsts_preload") or {}
    hsts_preload_label = format_preload_status_label(hsts_preload.get("list_status"))
    lines.extend(
        [
            "## TLS & Transport",
            f"- HTTPS Supported: {http_tls.get('https_supported')}",
            f"- TLS Version: {http_tls.get('tls_version') or 'N/A'}",
            f"- Cipher Suite: {http_tls.get('cipher_suite') or 'N/A'}",
            f"- Certificate Status: {http_tls.get('cert_status')} (Valid until: {http_tls.get('cert_valid_until') or 'N/A'})",
            f"- HTTP -> HTTPS Redirect: {http_tls.get('http_redirects_to_https')}",
            f"- HSTS Preload: {hsts_preload_label}",
            "",
        ]
    )

    header_grade = scan_result.get("header_grade") or {}
    if header_grade:
        grade_label = format_header_grade_label(header_grade)
        lines.extend(
            [
                "## Header Grade (Observatory-style header grade)",
                f"- Grade: {grade_label}",
                f"- Disclaimer: {header_grade.get('disclaimer') or HEADER_GRADE_DISCLAIMER}",
            ]
        )
        tests = [t for t in (header_grade.get("tests") or []) if isinstance(t, dict)]
        assessed = [t for t in tests if t.get("status") == "assessed"]
        not_assessed = [t for t in tests if t.get("status") == "not_assessed"]
        if assessed:
            lines.append("- Assessed Tests:")
            for t in assessed:
                mod = int(t.get("modifier") or 0)
                mod_str = f"+{mod}" if mod > 0 else str(mod)
                lines.append(f"  - **{t.get('name')}**: `{t.get('result')}` ({mod_str})")
        if not_assessed:
            lines.append("- Not-Assessed Tests:")
            for t in not_assessed:
                reason = str(t.get("reason") or "not assessed").replace("`", "'")
                lines.append(f"  - **{t.get('name')}**: {reason}")
        lines.append("")

    lines.extend(
        [
            "## Domain WHOIS",
            f"- Registrar: {whois_info.get('registrar') or 'N/A'}",
            f"- Creation Date: {whois_info.get('creation_date') or 'N/A'}",
            f"- Expiration Date: {whois_info.get('expiration_date') or 'N/A'} (Days remaining: {whois_info.get('days_until_expiration')})",
            f"- DNSSEC Status: {whois_info.get('dnssec_status') or 'unknown'}",
            "",
            "## Detected Technologies",
        ]
    )

    if not tech_stack:
        lines.append("- None detected passively.")
    else:
        for t in tech_stack:
            ver = f" {t['version']}" if t.get("version") else ""
            lines.append(f"- **{t['category']}**: {t['name']}{ver} ({t.get('evidence', '')})")

    lines.extend(["", "## Open Ports"])
    if not open_ports:
        lines.append("- No common checked ports observed open.")
    else:
        for p in open_ports:
            sens = " [SENSITIVE]" if p.get("is_sensitive") else ""
            banner = f" — `{p['banner']}`" if p.get("banner") else ""
            lines.append(f"- Port {p['port']}/{p['service']}{sens}{banner}")

    lines.extend(["", "## Subdomains (crt.sh)"])
    if not subdomains:
        lines.append("- None found.")
    else:
        for sub in subdomains[:100]:
            lines.append(f"- {sub}")
        if len(subdomains) > 100:
            lines.append(f"- ... and {len(subdomains) - 100} more")

    takeover_results = scan_result.get("takeover_results") or {}
    takeover_candidates = takeover_results.get("candidates") or []
    lines.extend(
        [
            "",
            "## Subdomain Takeover Check",
            f"- Status: {scan_result.get('takeover_check_status') or 'unknown'}",
            f"- Subdomains Checked: {takeover_results.get('checked_count', 0)}",
        ]
    )
    if not takeover_candidates:
        lines.append("- No takeover candidates flagged.")
    else:
        for cand in takeover_candidates:
            lines.append(
                f"- **{cand.get('subdomain')}** -> `{cand.get('cname')}` "
                f"({cand.get('service')}, signal: {cand.get('signal')})"
            )

    email_auth = scan_result.get("email_auth") or {}
    if email_auth:
        spf_info = email_auth.get("spf") or {}
        dmarc_info = email_auth.get("dmarc") or {}
        dkim_info = email_auth.get("dkim") or {}
        selectors_found = dkim_info.get("selectors_found") or []
        dkim_summary = (
            ", ".join(
                f"{item.get('selector')}" + (f" ({item.get('key_type')})" if item.get("key_type") else "")
                for item in selectors_found
            )
            if selectors_found
            else (dkim_info.get("note") or "None found")
        )
        lines.extend(
            [
                "",
                "## Email Authentication (SPF, DKIM, DMARC)",
                f"- Status: {scan_result.get('email_auth_status') or email_auth.get('email_auth_status') or 'unknown'}",
                f"- Mail Policy: {'Does not send mail' if email_auth.get('does_not_send_mail') else 'Sends mail / active domain'}",
                f"- SPF: {spf_info.get('status') or 'unknown'}"
                + (f" (`{spf_info.get('record')}`, lookups={spf_info.get('dns_lookup_count', 0)})" if spf_info.get("record") else ""),
                f"- DMARC: {dmarc_info.get('status') or 'unknown'}"
                + (f" (p={dmarc_info.get('policy')}, pct={dmarc_info.get('pct') if dmarc_info.get('pct') is not None else 100})" if dmarc_info.get("record") else ""),
                f"- DKIM Selectors: {dkim_summary}",
            ]
        )
        email_findings = [
            f for f in findings if f.get("category") == "Email Authentication"
        ]
        if not email_findings and (scan_result.get("email_auth_status") or email_auth.get("email_auth_status")) == "ok":
            lines.append("- Passing check: no email authentication deductions.")

    caa_results = scan_result.get("caa_results") or {}
    if caa_results:
        caa_status = scan_result.get("caa_status") or caa_results.get("caa_status") or "unknown"
        resolved_dom = caa_results.get("resolved_domain") or "None"
        inherited_note = " (inherited from parent)" if caa_results.get("inherited") else ""
        issue_vals = ", ".join(item.get("value", "") for item in (caa_results.get("issue") or []) if item.get("value"))
        issuewild_vals = ", ".join(item.get("value", "") for item in (caa_results.get("issuewild") or []) if item.get("value"))
        iodef_vals = ", ".join(item.get("value", "") for item in (caa_results.get("iodef") or []) if item.get("value"))
        lines.extend(
            [
                "",
                "## CAA (Certification Authority Authorization)",
                f"- Status: {caa_status}",
                f"- Resolved Domain: {resolved_dom}{inherited_note}",
                f"- issue: {issue_vals or 'None'}",
                f"- issuewild: {issuewild_vals or 'None'}",
                f"- iodef: {iodef_vals or 'None'}",
            ]
        )
        caa_findings = [
            f for f in findings if f.get("category") == "Certificate Authority Authorization"
        ]
        if not caa_findings and caa_status == "ok":
            lines.append("- Passing check: no CAA findings.")

    advisor_results = scan_result.get("advisor_results") or {}
    breach_leak = scan_result.get("breach_leak") or {}
    if breach_leak:
        hibp_cat = breach_leak.get("hibp_catalogue") or {}
        hibp_dom = breach_leak.get("hibp_domain") or {}
        gh_code = breach_leak.get("github_code") or {}
        cat_breaches = hibp_cat.get("breaches") or []
        dom_breach_names = hibp_dom.get("breach_names") or []
        gh_candidates = gh_code.get("candidates") or []
        lines.extend(
            [
                "",
                "## Breach & Leak Exposure",
                f"- HIBP Breach Catalogue: {hibp_cat.get('status') or 'unknown'}",
                f"- HIBP Domain Search: {hibp_dom.get('status') or 'unknown'}",
                f"- GitHub Code Search: {gh_code.get('status') or 'unknown'}",
            ]
        )
        if cat_breaches:
            lines.append("- Domain Breaches (HIBP Catalogue):")
            for entry in cat_breaches:
                dclasses = ", ".join(entry.get("DataClasses") or []) or "unspecified"
                lines.append(
                    f"  - {entry.get('Name')} ({entry.get('BreachDate')}; "
                    f"PwnCount={entry.get('PwnCount', 0)}; DataClasses={dclasses})"
                )
        else:
            lines.append("- Domain Breaches (HIBP Catalogue): None recorded")
        lines.append(
            f"- Domain Search Affected Aliases: {int(hibp_dom.get('alias_count') or 0)}"
            + (f" (breaches: {', '.join(dom_breach_names)})" if dom_breach_names else "")
        )
        if gh_candidates:
            lines.append(f"- GitHub Code Search Hits ({int(gh_code.get('total_hits') or len(gh_candidates))}):")
            for cand in gh_candidates[:10]:
                lines.append(f"  - {cand.get('repository')}/{cand.get('path')} ({cand.get('html_url')})")
        else:
            lines.append("- GitHub Code Search Hits: None recorded")
        lines.append(f"- Attribution: {breach_leak.get('attribution') or HIBP_ATTRIBUTION}")

    origin_disc = scan_result.get("origin_discovery") or {}
    origin_status = scan_result.get("origin_discovery_status") or origin_disc.get("origin_discovery_status") or "not_run"
    lines.extend(["", "## Origin Exposure"])
    if origin_status == "not_run":
        lines.append("- Status: not run (opt-in)")
    else:
        sources = origin_disc.get("sources") or {}
        lines.extend(
            [
                f"- Status: {origin_status}",
                f"- Unproxied DNS: {(sources.get('unproxied_dns') or {}).get('status') or 'unknown'}",
                f"- Mail Infrastructure: {(sources.get('mail_infra') or {}).get('status') or 'unknown'}",
                f"- CDN Range Filter: {(sources.get('cdn_ranges') or {}).get('status') or 'unknown'}",
                f"- Historical DNS: {(sources.get('historical_dns') or {}).get('status') or 'unknown'}",
                f"- Caveat: {origin_disc.get('caveat') or UNVERIFIED_CANDIDATE_CAVEAT}",
            ]
        )
        origin_cands = origin_disc.get("candidates") or []
        if origin_cands:
            lines.append("- Unverified Candidate IPs:")
            for cand in origin_cands:
                srcs = ", ".join(cand.get("sources") or []) or "unknown"
                hosts = ", ".join(cand.get("hostnames") or []) or "—"
                ptr = cand.get("ptr") or "none"
                seen = f"first_seen={cand.get('first_seen') or 'N/A'}, last_seen={cand.get('last_seen') or 'N/A'}"
                lines.append(
                    f"  - `{cand.get('ip')}` ({cand.get('confidence')}; sources={srcs}; "
                    f"hostnames={hosts}; {seen}; PTR={ptr})"
                )
        else:
            lines.append("- Unverified Candidate IPs: None identified")

    passive_checks = scan_result.get("passive_checks") or {}
    sec_txt = passive_checks.get("security_txt") or {}
    if sec_txt:
        summary = summarize_security_txt_display(sec_txt)

        def _safe_md_val(val: str) -> str:
            return val.replace("`", "'")

        lines.extend(
            [
                "",
                "## security.txt",
                f"- Validity: {summary['validity_label']}",
                f"- Location: {summary['location_label']}",
                f"- Final URL: `{_safe_md_val(str(sec_txt.get('final_url')))}`" if sec_txt.get("final_url") else "- Final URL: N/A",
                f"- HTTPS: {sec_txt.get('https') if 'https' in sec_txt else 'N/A'} | Content-Type OK: {sec_txt.get('content_type_ok') if 'content_type_ok' in sec_txt else 'N/A'}",
                f"- Signature: {summary['signature_label']}",
                f"- Expires: `{_safe_md_val(summary['expires_label'])}`" if summary["expires_value"] else f"- Expires: {summary['expires_label']}",
                f"- Contacts: {', '.join(f'`{_safe_md_val(c)}`' for c in summary['contacts']) if summary['contacts'] else 'None'}",
                f"- Policy URL: {', '.join(f'`{_safe_md_val(p)}`' for p in summary['policies']) if summary['policies'] else 'None'}",
            ]
        )
        for label, key in (
            ("Acknowledgments", "acknowledgments"),
            ("Hiring", "hiring"),
            ("Encryption", "encryption"),
        ):
            vals = summary[key]
            if vals:
                lines.append(f"- {label}: {', '.join(f'`{_safe_md_val(v)}`' for v in vals)}")
        if summary["canonical"]:
            lines.append(
                f"- Canonical: {', '.join(f'`{_safe_md_val(c)}`' for c in summary['canonical'])} "
                f"(matches_url={summary['canonical_matches_url']})"
            )
        if summary["preferred_languages"]:
            lines.append(f"- Preferred-Languages: {', '.join(_safe_md_val(l) for l in summary['preferred_languages'])}")
        if summary["unknown_fields"]:
            lines.append(f"- Unknown Fields: {', '.join(_safe_md_val(u) for u in summary['unknown_fields'])}")
        if summary["too_large_reason"]:
            lines.append(f"- Size Limit: {_safe_md_val(str(summary['too_large_reason']))}")
        for heading, items in (("Errors", summary["errors"]), ("Warnings", summary["warnings"])):
            if items:
                lines.append(f"- {heading}:")
                for msg in items:
                    lines.append(f"  - {_safe_md_val(msg)}")
            else:
                lines.append(f"- {heading}: None")

    advisor_suggestions = advisor_results.get("suggestions") or []
    if advisor_suggestions:
        lines.extend(["", "## Suggested Next Steps (AI Advisor — Advisory Only)"])
        for idx, item in enumerate(advisor_suggestions, start=1):
            mod = item.get("maps_to_module") or "manual verification"
            tier = item.get("risk_tier") or "passive"
            lines.extend(
                [
                    f"{idx}. **{item.get('suggestion')}** (`{mod}`, risk: `{tier}`)",
                    f"   - Rationale: {item.get('rationale')}",
                ]
            )

    return "\n".join(lines) + "\n"
