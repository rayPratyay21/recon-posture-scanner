"""Passive DNS-based SPF, DKIM, and DMARC email-authentication collector.

DNS-only: this module performs read-only DNS TXT and MX lookups using the
project's public DNS resolver settings. It never connects to target mail
servers (SMTP) or web servers.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import re
from typing import Any

import dns.exception
import dns.resolver

from scanner import DNS_QUERY_LIFETIME, DNS_QUERY_TIMEOUT, MAX_WORKERS
from scanner.dns_recon import _extract_failed_resolvers, create_public_resolver

COMMON_DKIM_SELECTORS: tuple[str, ...] = (
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "mail",
    "dkim",
    "s1",
    "s2",
    "mandrill",
    "smtp",
    "zoho",
)

SPF_DNS_LOOKUP_LIMIT: int = 10

_SPF_RECORD_RE = re.compile(r"^v=spf1(?:\s|$)", re.IGNORECASE)
_SPF_ALL_RE = re.compile(r"^([+\-~?])?all$", re.IGNORECASE)
_DMARC_RECORD_RE = re.compile(r"^v=dmarc1(?:\s*;|\s|$)", re.IGNORECASE)
_QUOTED_CHUNKS_RE = re.compile(r'^(?:"(?:[^"\\]|\\.)*"\s*)+$')
_SINGLE_QUOTED_CHUNK_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _extract_txt_value(rdata: Any) -> str:
    """Reconstruct a full TXT string from a dnspython rdata or test stub."""
    raw_strings = getattr(rdata, "strings", None)
    if isinstance(raw_strings, (tuple, list)) and all(
        isinstance(part, (bytes, str)) for part in raw_strings
    ):
        decoded_parts = [
            part.decode("utf-8", errors="replace") if isinstance(part, bytes) else part
            for part in raw_strings
        ]
        return "".join(decoded_parts).strip()

    text = str(rdata.to_text()).strip()
    if _QUOTED_CHUNKS_RE.match(text):
        chunks = _SINGLE_QUOTED_CHUNK_RE.findall(text)
        if chunks:
            return "".join(chunks).replace('\\"', '"').strip()
    return text.strip('"').strip()


def _query_dns_records(
    qname: str,
    rtype: str,
    timeout: float = DNS_QUERY_TIMEOUT,
    lifetime: float = DNS_QUERY_LIFETIME,
) -> tuple[list[str], str | None]:
    """Run a single DNS lookup with its own resolver, timeout, and error isolation."""
    resolver = create_public_resolver(timeout=timeout, lifetime=lifetime)
    try:
        answers = resolver.resolve(qname, rtype)
        values: list[str] = []
        for rdata in answers:
            if rtype == "TXT":
                val = _extract_txt_value(rdata)
            else:
                val = str(rdata.to_text()).strip()
            if val:
                values.append(val)
        return sorted(set(values)), None
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return [], None
    except dns.exception.Timeout as exc:
        failed_ns = _extract_failed_resolvers(exc)
        ns_detail = f" on resolver(s) {', '.join(failed_ns)}" if failed_ns else ""
        return [], f"DNS {rtype} lookup for {qname} timed out{ns_detail} ({type(exc).__name__}: {exc})"
    except dns.resolver.NoNameservers as exc:
        failed_ns = _extract_failed_resolvers(exc)
        ns_detail = f" (resolvers: {', '.join(failed_ns)})" if failed_ns else ""
        return [], f"DNS {rtype} lookup for {qname} failed on all resolvers{ns_detail} ({type(exc).__name__}: {exc})"
    except dns.exception.DNSException as exc:
        return [], f"DNS {rtype} lookup for {qname} failed: {exc}"
    except Exception as exc:  # noqa: BLE001 - isolate unexpected resolver errors per lookup
        return [], f"DNS {rtype} lookup for {qname} failed: {type(exc).__name__}: {exc}"


def _is_null_mx_record(mx_text: str) -> bool:
    """Return True if an MX record points to '.' (RFC 7505 null MX)."""
    tokens = str(mx_text or "").strip().split()
    if not tokens:
        return False
    exchange = tokens[-1].strip()
    return exchange == "."


def _count_spf_dns_lookups(tokens: list[str]) -> int:
    """Count RFC 7208 DNS-lookup mechanisms: include, a, mx, ptr, exists, redirect."""
    count = 0
    for token in tokens:
        lower = token.lower()
        if lower.startswith("redirect="):
            if len(lower) > len("redirect="):
                count += 1
            continue

        mech = lower.lstrip("+-~?")
        if mech.startswith("include:") or mech.startswith("exists:"):
            count += 1
        elif mech == "a" or mech.startswith("a:") or mech.startswith("a/"):
            count += 1
        elif mech == "mx" or mech.startswith("mx:") or mech.startswith("mx/"):
            count += 1
        elif mech == "ptr" or mech.startswith("ptr:"):
            count += 1
    return count


def parse_spf_records(txt_records: list[str]) -> dict[str, Any]:
    """Parse apex TXT records for RFC 7208 SPF policy, terminal mechanism, and lookups."""
    spf_records = [rec for rec in txt_records if _SPF_RECORD_RE.match(rec.strip())]
    if not spf_records:
        return {
            "status": "missing",
            "records": [],
            "record": None,
            "terminal_mechanism": None,
            "all_qualifier": None,
            "policy": None,
            "dns_lookup_count": 0,
            "raw_txt_records": list(txt_records),
            "error": None,
        }

    if len(spf_records) > 1:
        return {
            "status": "invalid_multiple",
            "records": spf_records,
            "record": spf_records[0],
            "terminal_mechanism": None,
            "all_qualifier": None,
            "policy": "invalid_multiple",
            "dns_lookup_count": 0,
            "raw_txt_records": list(txt_records),
            "error": None,
        }

    record = spf_records[0]
    tokens = record.split()[1:]
    dns_lookup_count = _count_spf_dns_lookups(tokens)

    terminal_mechanism: str | None = None
    all_qualifier: str | None = None
    for tok in tokens:
        match = _SPF_ALL_RE.match(tok)
        if match:
            terminal_mechanism = tok
            all_qualifier = match.group(1) or "+"

    policy_map = {
        "-": "strict",
        "~": "softfail",
        "?": "neutral",
        "+": "permissive",
    }
    policy = policy_map.get(all_qualifier) if all_qualifier else None

    return {
        "status": "ok",
        "records": spf_records,
        "record": record,
        "terminal_mechanism": terminal_mechanism,
        "all_qualifier": all_qualifier,
        "policy": policy,
        "dns_lookup_count": dns_lookup_count,
        "raw_txt_records": list(txt_records),
        "error": None,
    }


def parse_dmarc_records(txt_records: list[str]) -> dict[str, Any]:
    """Parse _dmarc TXT records for p=, sp=, pct=, and rua= tags."""
    dmarc_records = [rec for rec in txt_records if _DMARC_RECORD_RE.match(rec.strip())]
    if not dmarc_records:
        return {
            "status": "missing",
            "records": [],
            "record": None,
            "policy": None,
            "subdomain_policy": None,
            "pct": None,
            "rua": [],
            "raw_txt_records": list(txt_records),
            "error": None,
        }

    record = dmarc_records[0]
    tags: dict[str, str] = {}
    for part in record.split(";"):
        segment = part.strip()
        if "=" not in segment:
            continue
        k, v = segment.split("=", 1)
        tags[k.strip().lower()] = v.strip()

    policy = tags["p"].lower() if tags.get("p") else None
    subdomain_policy = tags["sp"].lower() if tags.get("sp") else None

    pct: int | None = None
    if "pct" in tags and tags["pct"] != "":
        try:
            pct = int(tags["pct"])
        except ValueError:
            pct = None

    rua: list[str] = []
    if tags.get("rua"):
        rua = [uri.strip() for uri in tags["rua"].split(",") if uri.strip()]

    return {
        "status": "ok",
        "records": dmarc_records,
        "record": record,
        "policy": policy,
        "subdomain_policy": subdomain_policy,
        "pct": pct,
        "rua": rua,
        "raw_txt_records": list(txt_records),
        "error": None,
    }


def parse_dkim_record(selector: str, fqdn: str, txt_record: str) -> dict[str, Any] | None:
    """Parse a DKIM TXT record and extract its selector and key type (k=)."""
    if not re.search(r"(?:^|;)\s*(?:v\s*=\s*dkim1|p\s*=)", txt_record, re.IGNORECASE):
        return None

    tags: dict[str, str] = {}
    for part in txt_record.split(";"):
        segment = part.strip()
        if "=" not in segment:
            continue
        k, v = segment.split("=", 1)
        tags[k.strip().lower()] = v.strip()

    key_type = tags.get("k").lower() if tags.get("k") else None
    revoked = "p" in tags and tags["p"] == ""
    return {
        "selector": selector,
        "fqdn": fqdn,
        "record": txt_record,
        "key_type": key_type,
        "revoked": revoked,
    }


def evaluate_email_auth_findings(email_result: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Derive deterministic email-authentication findings from a collector result dict."""
    if not email_result or not isinstance(email_result, dict):
        return []

    status = str(email_result.get("email_auth_status") or "").lower()
    if status in {"skipped", "skipped_ip"}:
        return []

    domain = str(email_result.get("domain") or "target domain")
    does_not_send_mail = bool(email_result.get("does_not_send_mail", False))
    findings: list[dict[str, Any]] = []

    # 1. SPF checks
    spf = email_result.get("spf") or {}
    spf_status = str(spf.get("status") or "").lower()
    spf_records = spf.get("records") or []
    spf_record = spf.get("record")
    spf_raw_txt = spf.get("raw_txt_records") or []

    if spf_status == "invalid_multiple" or len(spf_records) > 1:
        records_str = "; ".join(f'"{r}"' for r in spf_records)
        findings.append(
            {
                "rule_id": "EMAIL_SPF_MULTIPLE",
                "category": "Email Authentication",
                "severity": "High",
                "points_deducted": 10,
                "title": "Multiple v=spf1 TXT records published",
                "evidence": (
                    f"Domain {domain} published {len(spf_records)} v=spf1 TXT records "
                    f"(RFC 7208 PermError): {records_str}."
                ),
                "remediation": (
                    f"Merge all authorized senders into a single v=spf1 TXT record on {domain} "
                    "and remove duplicate v=spf1 records."
                ),
            }
        )
    elif spf_status == "missing" and not spf_records:
        if not does_not_send_mail:
            raw_summary = "; ".join(f'"{r}"' for r in spf_raw_txt) if spf_raw_txt else "none"
            findings.append(
                {
                    "rule_id": "EMAIL_SPF_MISSING",
                    "category": "Email Authentication",
                    "severity": "High",
                    "points_deducted": 10,
                    "title": "Missing SPF (v=spf1) TXT record",
                    "evidence": (
                        f"No v=spf1 TXT record found on {domain} "
                        f"(observed apex TXT records: {raw_summary})."
                    ),
                    "remediation": (
                        f"Publish a single v=spf1 TXT record on {domain} listing authorized mail "
                        "servers and ending with '-all'."
                    ),
                }
            )
    elif spf_status == "ok" and spf_record:
        qualifier = spf.get("all_qualifier")
        terminal = spf.get("terminal_mechanism") or (f"{qualifier}all" if qualifier else None)
        lookup_count = int(spf.get("dns_lookup_count") or 0)

        if qualifier == "+":
            findings.append(
                {
                    "rule_id": "EMAIL_SPF_PERMISSIVE",
                    "category": "Email Authentication",
                    "severity": "Critical",
                    "points_deducted": 25,
                    "title": f"Permissive SPF policy ({terminal}) allows any host to send",
                    "evidence": (
                        f"SPF TXT record on {domain} ends in '{terminal}': \"{spf_record}\"."
                    ),
                    "remediation": (
                        f"Replace '{terminal}' with '-all' in the SPF TXT record on {domain} "
                        "so unauthorized senders fail SPF checks."
                    ),
                }
            )
        elif qualifier in {"?", "~"}:
            findings.append(
                {
                    "rule_id": "EMAIL_SPF_SOFTFAIL",
                    "category": "Email Authentication",
                    "severity": "Low",
                    "points_deducted": 2,
                    "title": f"Non-enforcing SPF terminal mechanism ({terminal})",
                    "evidence": (
                        f"SPF TXT record on {domain} uses '{terminal}' rather than '-all': "
                        f"\"{spf_record}\"."
                    ),
                    "remediation": (
                        f"Replace '{terminal}' with '-all' in the SPF TXT record on {domain} "
                        "once all legitimate outbound senders are verified."
                    ),
                }
            )

        if lookup_count > SPF_DNS_LOOKUP_LIMIT:
            findings.append(
                {
                    "rule_id": "EMAIL_SPF_LOOKUP_LIMIT",
                    "category": "Email Authentication",
                    "severity": "Medium",
                    "points_deducted": 5,
                    "title": f"SPF record exceeds {SPF_DNS_LOOKUP_LIMIT}-DNS-lookup limit ({lookup_count} lookups)",
                    "evidence": (
                        f"SPF TXT record on {domain} contains {lookup_count} DNS-lookup mechanisms "
                        f"(RFC 7208 limit is {SPF_DNS_LOOKUP_LIMIT}): \"{spf_record}\"."
                    ),
                    "remediation": (
                        "Consolidate or flatten include/a/mx/ptr/exists/redirect mechanisms so "
                        f"total DNS lookups stay at {SPF_DNS_LOOKUP_LIMIT} or fewer."
                    ),
                }
            )

    # 2. DMARC checks
    dmarc = email_result.get("dmarc") or {}
    dmarc_status = str(dmarc.get("status") or "").lower()
    dmarc_record = dmarc.get("record")
    dmarc_raw_txt = dmarc.get("raw_txt_records") or []

    if dmarc_status == "missing" and not dmarc_record:
        if not does_not_send_mail:
            raw_summary = "; ".join(f'"{r}"' for r in dmarc_raw_txt) if dmarc_raw_txt else "none"
            findings.append(
                {
                    "rule_id": "EMAIL_DMARC_MISSING",
                    "category": "Email Authentication",
                    "severity": "High",
                    "points_deducted": 10,
                    "title": "Missing DMARC (v=DMARC1) TXT record",
                    "evidence": (
                        f"No v=DMARC1 TXT record found at _dmarc.{domain} "
                        f"(observed _dmarc TXT records: {raw_summary})."
                    ),
                    "remediation": (
                        f"Publish a DMARC TXT record at _dmarc.{domain} with at least "
                        f"'v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}' and advance to 'p=reject'."
                    ),
                }
            )
    elif dmarc_status == "ok" and dmarc_record:
        policy = str(dmarc.get("policy") or "").lower()
        pct = dmarc.get("pct")
        effective_pct = 100 if pct is None else int(pct)
        rua = dmarc.get("rua") or []

        if policy == "none":
            findings.append(
                {
                    "rule_id": "EMAIL_DMARC_MONITOR_ONLY",
                    "category": "Email Authentication",
                    "severity": "Medium",
                    "points_deducted": 5,
                    "title": "DMARC policy is monitor-only (p=none)",
                    "evidence": (
                        f"DMARC TXT record at _dmarc.{domain} specifies 'p=none': \"{dmarc_record}\"."
                    ),
                    "remediation": (
                        f"Update the DMARC record at _dmarc.{domain} from 'p=none' to "
                        "'p=quarantine' or 'p=reject' after reviewing aggregate reports."
                    ),
                }
            )
        elif policy == "quarantine" and effective_pct < 100:
            findings.append(
                {
                    "rule_id": "EMAIL_DMARC_PARTIAL",
                    "category": "Email Authentication",
                    "severity": "Low",
                    "points_deducted": 2,
                    "title": f"DMARC p=quarantine applies to only {effective_pct}% of mail",
                    "evidence": (
                        f"DMARC TXT record at _dmarc.{domain} sets 'p=quarantine' with "
                        f"'pct={effective_pct}': \"{dmarc_record}\"."
                    ),
                    "remediation": (
                        f"Set 'pct=100' (or remove 'pct=' so it defaults to 100%) in _dmarc.{domain}."
                    ),
                }
            )

        if not rua:
            findings.append(
                {
                    "rule_id": "EMAIL_DMARC_NO_REPORTING",
                    "category": "Email Authentication",
                    "severity": "Info",
                    "points_deducted": 0,
                    "title": "DMARC record has no aggregate reporting address (rua=)",
                    "evidence": (
                        f"DMARC TXT record at _dmarc.{domain} does not specify 'rua=': "
                        f"\"{dmarc_record}\"."
                    ),
                    "remediation": (
                        f"Add 'rua=mailto:dmarc@{domain}' to the DMARC TXT record at _dmarc.{domain} "
                        "to receive aggregate failure/alignment reports."
                    ),
                }
            )

    # 3. DKIM checks
    dkim = email_result.get("dkim") or {}
    dkim_status = str(dkim.get("status") or "").lower()
    selectors_found = dkim.get("selectors_found") or []
    if not does_not_send_mail and dkim_status == "ok" and not selectors_found:
        checked = ", ".join(dkim.get("checked_selectors") or COMMON_DKIM_SELECTORS)
        findings.append(
            {
                "rule_id": "EMAIL_DKIM_NOT_FOUND",
                "category": "Email Authentication",
                "severity": "Info",
                "points_deducted": 0,
                "title": "No DKIM selector found among common names",
                "evidence": (
                    f"Queried common DKIM TXT selectors ({checked}) under ._domainkey.{domain} "
                    "and observed no DKIM TXT records (DKIM has no discoverable selector index)."
                ),
                "remediation": (
                    f"Check your email provider for the custom selector name in use on {domain} "
                    "and confirm a valid v=DKIM1 TXT or CNAME record is published."
                ),
            }
        )

    return findings


def collect_email_auth(
    domain: str,
    is_ip: bool = False,
    timeout: float = DNS_QUERY_LIFETIME,
    skip_email_auth: bool = False,
) -> dict[str, Any]:
    """Passively audit SPF, DKIM, and DMARC via DNS TXT/MX lookups for ``domain``."""
    if skip_email_auth:
        return {
            "email_auth_status": "skipped",
            "domain": domain,
            "does_not_send_mail": False,
            "mx_records": [],
            "null_mx": False,
            "spf": {
                "status": "skipped",
                "records": [],
                "record": None,
                "terminal_mechanism": None,
                "all_qualifier": None,
                "policy": None,
                "dns_lookup_count": 0,
                "raw_txt_records": [],
                "error": None,
            },
            "dmarc": {
                "status": "skipped",
                "records": [],
                "record": None,
                "policy": None,
                "subdomain_policy": None,
                "pct": None,
                "rua": [],
                "raw_txt_records": [],
                "error": None,
            },
            "dkim": {
                "status": "skipped",
                "checked_selectors": [],
                "selectors_found": [],
                "note": None,
                "errors": [],
            },
            "findings": [],
            "notes": [],
            "errors": [],
        }

    if is_ip:
        return {
            "email_auth_status": "skipped_ip",
            "domain": domain,
            "does_not_send_mail": False,
            "mx_records": [],
            "null_mx": False,
            "spf": {
                "status": "skipped",
                "records": [],
                "record": None,
                "terminal_mechanism": None,
                "all_qualifier": None,
                "policy": None,
                "dns_lookup_count": 0,
                "raw_txt_records": [],
                "error": None,
            },
            "dmarc": {
                "status": "skipped",
                "records": [],
                "record": None,
                "policy": None,
                "subdomain_policy": None,
                "pct": None,
                "rua": [],
                "raw_txt_records": [],
                "error": None,
            },
            "dkim": {
                "status": "skipped",
                "checked_selectors": [],
                "selectors_found": [],
                "note": None,
                "errors": [],
            },
            "findings": [],
            "notes": ["Target is an IP literal; email authentication DNS checks (SPF/DKIM/DMARC) skipped."],
            "errors": [],
        }

    query_lifetime = min(DNS_QUERY_LIFETIME, timeout) if timeout > 0 else DNS_QUERY_LIFETIME
    query_timeout = min(DNS_QUERY_TIMEOUT, query_lifetime)

    notes: list[str] = []
    errors: list[str] = []

    def _lookup_dkim_for_selector(selector: str) -> tuple[str, dict[str, Any] | None, str | None]:
        fqdn = f"{selector}._domainkey.{domain}"
        txt_vals, err = _query_dns_records(fqdn, "TXT", timeout=query_timeout, lifetime=query_lifetime)
        if err:
            return selector, None, err
        for val in txt_vals:
            parsed = parse_dkim_record(selector, fqdn, val)
            if parsed is not None:
                return selector, parsed, None
        return selector, None, None

    dkim_results_by_selector: dict[str, dict[str, Any]] = {}
    dkim_errors: list[str] = []

    total_tasks = 3 + len(COMMON_DKIM_SELECTORS)
    with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, total_tasks)) as pool:
        mx_future = pool.submit(_query_dns_records, domain, "MX", query_timeout, query_lifetime)
        spf_future = pool.submit(_query_dns_records, domain, "TXT", query_timeout, query_lifetime)
        dmarc_future = pool.submit(
            _query_dns_records, f"_dmarc.{domain}", "TXT", query_timeout, query_lifetime
        )
        dkim_futures = {
            pool.submit(_lookup_dkim_for_selector, selector): selector
            for selector in COMMON_DKIM_SELECTORS
        }

        mx_records, mx_error = mx_future.result()
        apex_txt, spf_error = spf_future.result()
        dmarc_txt, dmarc_error = dmarc_future.result()

        for fut in as_completed(dkim_futures):
            selector = dkim_futures[fut]
            try:
                _, parsed_dkim, dkim_err = fut.result()
            except Exception as exc:  # noqa: BLE001
                dkim_err = f"DNS TXT lookup for {selector}._domainkey.{domain} failed: {exc}"
                parsed_dkim = None

            if dkim_err:
                dkim_errors.append(dkim_err)
            elif parsed_dkim is not None:
                dkim_results_by_selector[selector] = parsed_dkim

    if mx_error:
        notes.append(f"Email auth MX: {mx_error}")
    if spf_error:
        notes.append(f"Email auth SPF: {spf_error}")
        spf_info = {
            "status": "unavailable",
            "records": [],
            "record": None,
            "terminal_mechanism": None,
            "all_qualifier": None,
            "policy": None,
            "dns_lookup_count": 0,
            "raw_txt_records": [],
            "error": spf_error,
        }
    else:
        spf_info = parse_spf_records(apex_txt)

    if dmarc_error:
        notes.append(f"Email auth DMARC: {dmarc_error}")
        dmarc_info = {
            "status": "unavailable",
            "records": [],
            "record": None,
            "policy": None,
            "subdomain_policy": None,
            "pct": None,
            "rua": [],
            "raw_txt_records": [],
            "error": dmarc_error,
        }
    else:
        dmarc_info = parse_dmarc_records(dmarc_txt)

    selectors_found = [
        dkim_results_by_selector[sel]
        for sel in COMMON_DKIM_SELECTORS
        if sel in dkim_results_by_selector
    ]
    dkim_note: str | None = None
    if dkim_errors:
        notes.extend(f"Email auth DKIM: {err}" for err in sorted(dkim_errors))

    if selectors_found:
        dkim_status = "ok"
    elif len(dkim_errors) == len(COMMON_DKIM_SELECTORS):
        dkim_status = "unavailable"
        dkim_note = "DKIM lookups unavailable (all common selector queries failed)."
    else:
        dkim_status = "ok"
        dkim_note = "no DKIM selector found among common names."

    dkim_info = {
        "status": dkim_status,
        "checked_selectors": list(COMMON_DKIM_SELECTORS),
        "selectors_found": selectors_found,
        "note": dkim_note,
        "errors": sorted(dkim_errors),
    }

    null_mx = bool(
        mx_error is None
        and len(mx_records) > 0
        and all(_is_null_mx_record(mx) for mx in mx_records)
    )
    spf_present = len(spf_info.get("records") or []) > 0
    dmarc_present = len(dmarc_info.get("records") or []) > 0
    no_mx_no_auth = bool(
        mx_error is None
        and len(mx_records) == 0
        and spf_error is None
        and dmarc_error is None
        and not spf_present
        and not dmarc_present
    )
    does_not_send_mail = null_mx or no_mx_no_auth

    failed_core = sum(1 for e in (mx_error, spf_error, dmarc_error) if e is not None)
    if failed_core == 3 and dkim_status == "unavailable":
        overall_status = "unavailable"
    elif failed_core > 0 or bool(dkim_errors):
        overall_status = "partial"
    else:
        overall_status = "ok"

    result: dict[str, Any] = {
        "email_auth_status": overall_status,
        "domain": domain,
        "does_not_send_mail": does_not_send_mail,
        "mx_records": mx_records,
        "null_mx": null_mx,
        "spf": spf_info,
        "dmarc": dmarc_info,
        "dkim": dkim_info,
        "notes": notes,
        "errors": errors,
    }
    result["findings"] = evaluate_email_auth_findings(result)
    return result
