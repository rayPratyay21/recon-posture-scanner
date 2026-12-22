"""Passive DNS-based CAA (Certification Authority Authorization, RFC 8659) collector.

DNS-only: this module performs read-only DNS CAA lookups using the project's
public DNS resolver settings. It walks up parent domains until it finds the
closest ancestor with CAA records or reaches a public suffix.
"""

from __future__ import annotations

from typing import Any

import dns.exception
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver

from scanner import (
    _MULTI_LABEL_TLDS,
    DNS_QUERY_LIFETIME,
    DNS_QUERY_TIMEOUT,
    extract_apex_domain,
    is_ip_address,
)
from scanner.dns_recon import _extract_failed_resolvers, create_public_resolver

KNOWN_CAA_TAGS: frozenset[str] = frozenset({"issue", "issuewild", "iodef"})
CAA_CRITICAL_FLAG_BIT: int = 128

_CAA_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    set(_MULTI_LABEL_TLDS)
    | {
        "edu.uk",
        "me.uk",
        "ltd.uk",
        "plc.uk",
        "org.nz",
        "net.nz",
        "govt.nz",
        "ac.jp",
        "go.jp",
        "co.kr",
        "or.kr",
        "com.tr",
    }
)


def _is_public_suffix(domain_name: str) -> bool:
    """Return True if ``domain_name`` is a single-label TLD or known multi-label public suffix."""
    cleaned = domain_name.strip().lower().rstrip(".")
    if not cleaned or "." not in cleaned:
        return True
    return cleaned in _CAA_PUBLIC_SUFFIXES


def build_caa_lookup_chain(domain_name: str) -> list[str]:
    """Build the ordered RFC 8659 domain walk-up chain stopping before the public suffix."""
    cleaned = str(domain_name or "").strip().lower().rstrip(".")
    if not cleaned or is_ip_address(cleaned):
        return []

    parts = [part for part in cleaned.split(".") if part]
    chain: list[str] = []
    for idx in range(len(parts)):
        candidate = ".".join(parts[idx:])
        if _is_public_suffix(candidate):
            break
        chain.append(candidate)
    return chain


def _query_caa_records(
    qname: str,
    timeout: float = DNS_QUERY_TIMEOUT,
    lifetime: float = DNS_QUERY_LIFETIME,
) -> tuple[list[Any], str | None]:
    """Query CAA records for ``qname`` with its own resolver, timeout, and error isolation."""
    resolver = create_public_resolver(timeout=timeout, lifetime=lifetime)
    try:
        answers = resolver.resolve(qname, "CAA")
        return list(answers), None
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return [], None
    except dns.exception.Timeout as exc:
        failed_ns = _extract_failed_resolvers(exc)
        ns_detail = f" on resolver(s) {', '.join(failed_ns)}" if failed_ns else ""
        return [], f"DNS CAA lookup for {qname} timed out{ns_detail} ({type(exc).__name__}: {exc})"
    except dns.resolver.NoNameservers as exc:
        failed_ns = _extract_failed_resolvers(exc)
        ns_detail = f" (resolvers: {', '.join(failed_ns)})" if failed_ns else ""
        return [], f"DNS CAA lookup for {qname} failed on all resolvers{ns_detail} ({type(exc).__name__}: {exc})"
    except dns.exception.DNSException as exc:
        return [], f"DNS CAA lookup for {qname} failed: {exc}"
    except Exception as exc:  # noqa: BLE001 - isolate unexpected resolver errors per lookup
        return [], f"DNS CAA lookup for {qname} failed: {type(exc).__name__}: {exc}"


def _decode_field(raw_val: Any) -> str:
    if isinstance(raw_val, bytes):
        return raw_val.decode("utf-8", errors="strict")
    if isinstance(raw_val, str):
        return raw_val
    raise ValueError(f"Unexpected CAA field type: {type(raw_val).__name__}")


def _extract_raw_caa_text(rdata: Any) -> str:
    if isinstance(rdata, str):
        return rdata.strip()
    to_text_fn = getattr(rdata, "to_text", None)
    if callable(to_text_fn):
        return str(to_text_fn()).strip()
    if hasattr(rdata, "flags") and hasattr(rdata, "tag") and hasattr(rdata, "value"):
        tag_text = _decode_field(rdata.tag)
        val_text = _decode_field(rdata.value).replace('"', '\\"')
        return f'{rdata.flags} {tag_text} "{val_text}"'
    return str(rdata).strip()


def _parse_issue_value(value: str) -> tuple[str, bool]:
    """Return ``(issuer_domain, is_deny_all)`` for an ``issue`` or ``issuewild`` value."""
    if ";" in value:
        issuer_raw = value.split(";", 1)[0]
        issuer = issuer_raw.strip().lower().rstrip(".")
        return issuer, (issuer == "")
    issuer = value.strip().lower().rstrip(".")
    return issuer, False


def parse_caa_record(rdata: Any) -> dict[str, Any]:
    """Parse and validate a single CAA record without raising on malformed syntax."""
    raw_text = ""
    try:
        raw_text = _extract_raw_caa_text(rdata)
    except Exception as exc:  # noqa: BLE001
        return {
            "raw": str(rdata),
            "flags": None,
            "critical": False,
            "tag": None,
            "value": None,
            "valid": False,
            "error": f"Failed to read CAA record text: {exc}",
        }

    if not raw_text:
        return {
            "raw": raw_text,
            "flags": None,
            "critical": False,
            "tag": None,
            "value": None,
            "valid": False,
            "error": "Empty CAA record",
        }

    flags: int
    tag_str: str
    val_str: str

    # Prefer parsing presentation text when available so malformed stubs/strings are caught consistently.
    if isinstance(rdata, str) or callable(getattr(rdata, "to_text", None)):
        try:
            parsed = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.CAA, raw_text)
            flags = int(parsed.flags)
            tag_str = _decode_field(parsed.tag)
            val_str = _decode_field(parsed.value)
        except Exception as exc:  # noqa: BLE001
            return {
                "raw": raw_text,
                "flags": None,
                "critical": False,
                "tag": None,
                "value": None,
                "valid": False,
                "error": str(exc),
            }
    elif hasattr(rdata, "flags") and hasattr(rdata, "tag") and hasattr(rdata, "value"):
        try:
            raw_flags = rdata.flags
            if isinstance(raw_flags, bool) or not isinstance(raw_flags, int) or not (0 <= raw_flags <= 255):
                raise ValueError(f"Invalid CAA flags: {raw_flags!r}")
            flags = raw_flags
            tag_str = _decode_field(rdata.tag)
            val_str = _decode_field(rdata.value)
        except Exception as exc:  # noqa: BLE001
            return {
                "raw": raw_text,
                "flags": None,
                "critical": False,
                "tag": None,
                "value": None,
                "valid": False,
                "error": str(exc),
            }
    else:
        return {
            "raw": raw_text,
            "flags": None,
            "critical": False,
            "tag": None,
            "value": None,
            "valid": False,
            "error": "Unsupported CAA record format",
        }

    if not tag_str or not tag_str.isascii() or not tag_str.isalnum():
        return {
            "raw": raw_text,
            "flags": flags,
            "critical": bool(flags & CAA_CRITICAL_FLAG_BIT),
            "tag": tag_str,
            "value": val_str,
            "valid": False,
            "error": f"Invalid CAA tag '{tag_str}': tag must be non-empty ASCII alphanumeric",
        }

    tag_lower = tag_str.lower()
    critical = bool(flags & CAA_CRITICAL_FLAG_BIT)

    if tag_lower in {"issue", "issuewild"}:
        if not val_str.strip():
            return {
                "raw": raw_text,
                "flags": flags,
                "critical": critical,
                "tag": tag_lower,
                "value": val_str,
                "valid": False,
                "error": f"Empty value for CAA '{tag_lower}' tag (use ';' to deny all)",
            }
        issuer_part = val_str.split(";", 1)[0].strip()
        if any(ch.isspace() for ch in issuer_part):
            return {
                "raw": raw_text,
                "flags": flags,
                "critical": critical,
                "tag": tag_lower,
                "value": val_str,
                "valid": False,
                "error": f"Malformed issuer domain in CAA '{tag_lower}' record",
            }
    elif tag_lower == "iodef":
        if not val_str.strip():
            return {
                "raw": raw_text,
                "flags": flags,
                "critical": critical,
                "tag": tag_lower,
                "value": val_str,
                "valid": False,
                "error": "Empty value for CAA 'iodef' tag",
            }
        if any(ch.isspace() for ch in val_str.strip()):
            return {
                "raw": raw_text,
                "flags": flags,
                "critical": critical,
                "tag": tag_lower,
                "value": val_str,
                "valid": False,
                "error": "Malformed reporting URI in CAA 'iodef' record",
            }

    return {
        "raw": raw_text,
        "flags": flags,
        "critical": critical,
        "tag": tag_lower,
        "value": val_str,
        "valid": True,
        "error": None,
    }


def _did_crtsh_fail(dns_errors: list[str] | None) -> bool:
    for err in dns_errors or []:
        lower = str(err or "").lower()
        if "crt.sh" in lower and "skipped" not in lower:
            return True
    return False


def detect_crtsh_wildcards(
    dns_result: dict[str, Any] | None,
) -> tuple[bool | None, list[str], str | None]:
    """Inspect existing crt.sh results in ``dns_result`` for ``*.`` wildcard entries.

    Returns ``(wildcards_in_use, wildcard_certs, unavailable_reason)`` where
    ``wildcards_in_use`` is ``None`` when crt.sh data is unavailable.
    """
    if not isinstance(dns_result, dict) or not dns_result:
        return None, [], "crt.sh results were not available"

    wildcards: set[str] = set()
    for raw in dns_result.get("wildcard_certs") or []:
        cand = str(raw or "").strip().lower().rstrip(".")
        if cand.startswith("*."):
            wildcards.add(cand)
    for raw in dns_result.get("subdomains") or []:
        cand = str(raw or "").strip().lower().rstrip(".")
        if cand.startswith("*."):
            wildcards.add(cand)

    sorted_wildcards = sorted(wildcards)
    if sorted_wildcards:
        return True, sorted_wildcards, None

    crtsh_available = dns_result.get("crtsh_available")
    dns_errors = dns_result.get("errors") or []
    if crtsh_available is False or _did_crtsh_fail(dns_errors):
        return None, [], "crt.sh results were unavailable"

    if crtsh_available is True or "wildcard_certs" in dns_result:
        return False, [], None

    return None, [], "crt.sh wildcard certificate data was not available"


def apply_crtsh_wildcard_context(
    caa_result: dict[str, Any],
    dns_result: dict[str, Any] | None,
) -> dict[str, Any]:
    """Annotate ``caa_result`` with crt.sh wildcard certificate usage when applicable."""
    if not isinstance(caa_result, dict):
        return caa_result
    if str(caa_result.get("caa_status") or "").lower() != "ok":
        return caa_result
    if not caa_result.get("resolved_domain"):
        return caa_result

    wildcards_in_use, wildcard_certs, unavailable_reason = detect_crtsh_wildcards(dns_result)
    caa_result["wildcard_certs_in_use"] = wildcards_in_use
    caa_result["wildcard_certs"] = wildcard_certs

    issue_entries = caa_result.get("issue") or []
    issuewild_entries = caa_result.get("issuewild") or []
    allowed_issue = [
        entry for entry in issue_entries if isinstance(entry, dict) and not entry.get("deny_all")
    ]
    if allowed_issue and not issuewild_entries and wildcards_in_use is None:
        note = (
            "CAA wildcard rule check (CAA_NO_WILDCARD_RULE) skipped: "
            f"{unavailable_reason or 'crt.sh data unavailable'}."
        )
        notes = caa_result.setdefault("notes", [])
        if isinstance(notes, list) and note not in notes:
            notes.append(note)

    return caa_result


def _quote_records(records: list[str]) -> str:
    return ", ".join(f"`{rec}`" for rec in records)


def evaluate_caa_findings(
    caa_result: dict[str, Any] | None,
    dns_data: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Derive deterministic CAA findings from a ``collect_caa`` result dictionary."""
    if not caa_result or not isinstance(caa_result, dict):
        return []

    status = str(caa_result.get("caa_status") or "").lower()
    if status in {"", "skipped", "skipped_ip", "unavailable"}:
        return []

    target_domain = str(caa_result.get("domain") or "target domain")
    apex_domain = str(caa_result.get("apex_domain") or extract_apex_domain(target_domain) or target_domain)
    resolved_domain = caa_result.get("resolved_domain")
    checked_domains = [str(d) for d in (caa_result.get("checked_domains") or []) if d]

    if not resolved_domain:
        checked_label = ", ".join(checked_domains) if checked_domains else target_domain
        return [
            {
                "rule_id": "CAA_MISSING",
                "category": "Certificate Authority Authorization",
                "severity": "Low",
                "points_deducted": 3,
                "title": "Missing CAA DNS record",
                "evidence": (
                    f"No CAA record found at {target_domain} or any parent domain up to the public suffix "
                    f"(checked: {checked_label}; no CAA record present)."
                ),
                "remediation": (
                    f'Publish a CAA record at the apex of {apex_domain}, for example: '
                    f'add 0 issue "letsencrypt.org" at the apex.'
                ),
            }
        ]

    resolved_str = str(resolved_domain)
    findings: list[dict[str, Any]] = []

    malformed_entries = [
        item for item in (caa_result.get("malformed_records") or []) if isinstance(item, dict)
    ]
    if malformed_entries:
        malformed_raws = [str(item.get("raw") or "") for item in malformed_entries if item.get("raw")]
        evidence_records = _quote_records(malformed_raws) if malformed_raws else "(unreadable CAA record)"
        findings.append(
            {
                "rule_id": "CAA_MALFORMED",
                "category": "Certificate Authority Authorization",
                "severity": "Medium",
                "points_deducted": 5,
                "title": "Malformed CAA DNS record detected",
                "evidence": (
                    f"Malformed CAA record(s) found on {resolved_str}: {evidence_records}."
                ),
                "remediation": (
                    f'Fix or remove the malformed CAA record(s) on {resolved_str} using valid RFC 8659 '
                    f'syntax, for example: add 0 issue "letsencrypt.org" at the apex.'
                ),
            }
        )

    unknown_critical_entries = [
        item for item in (caa_result.get("unknown_critical_tags") or []) if isinstance(item, dict)
    ]
    if unknown_critical_entries:
        crit_raws = [
            str(item.get("raw") or "") for item in unknown_critical_entries if item.get("raw")
        ]
        evidence_records = _quote_records(crit_raws)
        findings.append(
            {
                "rule_id": "CAA_UNKNOWN_CRITICAL_TAG",
                "category": "Certificate Authority Authorization",
                "severity": "Medium",
                "points_deducted": 5,
                "title": "CAA record uses an unknown tag with the critical flag set",
                "evidence": (
                    f"CAA record(s) on {resolved_str} set the critical flag (128) on unknown tag(s): "
                    f"{evidence_records}."
                ),
                "remediation": (
                    f"Remove the unsupported critical CAA record(s) on {resolved_str}, replace them "
                    "with standard tags (issue, issuewild, iodef), or clear the critical bit (flags=0)."
                ),
            }
        )

    issue_entries = [item for item in (caa_result.get("issue") or []) if isinstance(item, dict)]
    issuewild_entries = [
        item for item in (caa_result.get("issuewild") or []) if isinstance(item, dict)
    ]
    iodef_entries = [item for item in (caa_result.get("iodef") or []) if isinstance(item, dict)]
    unknown_non_crit_entries = [
        item for item in (caa_result.get("unknown_non_critical_tags") or []) if isinstance(item, dict)
    ]

    allowed_issue = [entry for entry in issue_entries if not entry.get("deny_all")]
    allowed_issuewild = [entry for entry in issuewild_entries if not entry.get("deny_all")]
    deny_all = bool(caa_result.get("deny_all")) or (
        bool(issue_entries) and not allowed_issue and not allowed_issuewild
    )

    if deny_all:
        deny_raws = [
            str(item.get("raw") or "")
            for item in [*issue_entries, *issuewild_entries]
            if item.get("raw")
        ]
        findings.append(
            {
                "rule_id": "CAA_DENY_ALL",
                "category": "Certificate Authority Authorization",
                "severity": "Info",
                "points_deducted": 0,
                "title": 'CAA denies all certificate issuance (issue ";")',
                "evidence": (
                    f"CAA record(s) on {resolved_str} prohibit certificate issuance: "
                    f"{_quote_records(deny_raws)}."
                ),
                "remediation": (
                    f'No change needed if {resolved_str} should never obtain certificates; otherwise '
                    f'authorize a CA, for example: add 0 issue "letsencrypt.org" at the apex.'
                ),
            }
        )
        return findings

    if allowed_issue and not issuewild_entries:
        wildcards_in_use = caa_result.get("wildcard_certs_in_use")
        wildcard_certs = [str(w) for w in (caa_result.get("wildcard_certs") or []) if w]
        if wildcards_in_use is None and dns_data is not None:
            wildcards_in_use, wildcard_certs, _ = detect_crtsh_wildcards(dns_data)

        if wildcards_in_use is True:
            issue_raws = [str(item.get("raw") or "") for item in allowed_issue if item.get("raw")]
            example_ca = str(allowed_issue[0].get("issuer") or "letsencrypt.org")
            wc_preview = ", ".join(wildcard_certs[:5]) if wildcard_certs else "*." + apex_domain
            findings.append(
                {
                    "rule_id": "CAA_NO_WILDCARD_RULE",
                    "category": "Certificate Authority Authorization",
                    "severity": "Low",
                    "points_deducted": 2,
                    "title": "CAA issue record set without issuewild while wildcard certificates are in use",
                    "evidence": (
                        f"CAA on {resolved_str} publishes {_quote_records(issue_raws)} with no issuewild "
                        f"tag, while crt.sh lists wildcard certificate(s): {wc_preview}."
                    ),
                    "remediation": (
                        f'Add an explicit issuewild CAA record at the apex of {apex_domain}, for example: '
                        f'add 0 issuewild "{example_ca}" (or 0 issuewild ";" to block wildcards).'
                    ),
                }
            )

    has_active_caa_policy = bool(allowed_issue or allowed_issuewild or unknown_non_crit_entries)
    if has_active_caa_policy and not iodef_entries:
        valid_raws = [
            str(item.get("raw") or "")
            for item in [*issue_entries, *issuewild_entries, *unknown_non_crit_entries]
            if item.get("raw")
        ]
        findings.append(
            {
                "rule_id": "CAA_NO_REPORTING",
                "category": "Certificate Authority Authorization",
                "severity": "Info",
                "points_deducted": 0,
                "title": "CAA record set has no iodef reporting address",
                "evidence": (
                    f"CAA record(s) on {resolved_str} lack an iodef reporting tag: "
                    f"{_quote_records(valid_raws)}."
                ),
                "remediation": (
                    f'Add an iodef reporting record at the apex of {apex_domain}, for example: '
                    f'add 0 iodef "mailto:security@{apex_domain}" at the apex.'
                ),
            }
        )

    return findings


def _empty_caa_result(
    *,
    status: str,
    domain: str,
    apex_domain: str,
    checked_domains: list[str] | None = None,
    notes: list[str] | None = None,
) -> dict[str, Any]:
    """Return a normalized baseline CAA collector result dictionary."""
    return {
        "caa_status": status,
        "domain": domain,
        "apex_domain": apex_domain,
        "resolved_domain": None,
        "inherited": False,
        "checked_domains": checked_domains or [],
        "records": [],
        "issue": [],
        "issuewild": [],
        "iodef": [],
        "unknown_critical_tags": [],
        "unknown_non_critical_tags": [],
        "malformed_records": [],
        "deny_all": False,
        "wildcard_certs_in_use": None,
        "wildcard_certs": [],
        "notes": notes or [],
        "errors": [],
    }


def collect_caa(
    domain: str,
    is_ip: bool = False,
    timeout: float = DNS_QUERY_LIFETIME,
    skip_caa: bool = False,
) -> dict[str, Any]:
    """Passively audit CAA records for ``domain`` using RFC 8659 ancestor lookup."""
    clean_target = str(domain or "").strip().lower().rstrip(".")
    ip_check_target = clean_target.strip("[]")
    is_ip_target = bool(is_ip or is_ip_address(ip_check_target))
    apex_domain = (
        ip_check_target
        if is_ip_target
        else (extract_apex_domain(clean_target) if clean_target else "")
    )

    if skip_caa:
        return _empty_caa_result(
            status="skipped",
            domain=clean_target,
            apex_domain=apex_domain,
        )

    if is_ip_target:
        return _empty_caa_result(
            status="skipped_ip",
            domain=ip_check_target,
            apex_domain=ip_check_target,
            notes=["Target is an IP literal; CAA DNS checks skipped."],
        )

    lookup_chain = build_caa_lookup_chain(clean_target)
    if not lookup_chain:
        return _empty_caa_result(
            status="unavailable",
            domain=clean_target,
            apex_domain=apex_domain,
            notes=[f"CAA lookup skipped: '{clean_target}' has no non-public-suffix labels."],
        )

    query_lifetime = min(DNS_QUERY_LIFETIME, timeout) if timeout > 0 else DNS_QUERY_LIFETIME
    query_timeout = min(DNS_QUERY_TIMEOUT, query_lifetime)

    checked_domains: list[str] = []
    resolved_domain: str | None = None
    raw_rdatas: list[Any] = []
    notes: list[str] = []
    errors: list[str] = []
    lookup_error: str | None = None

    for candidate in lookup_chain:
        checked_domains.append(candidate)
        rdatas, err = _query_caa_records(candidate, timeout=query_timeout, lifetime=query_lifetime)
        if err:
            lookup_error = err
            notes.append(f"CAA: {err}")
            break
        if rdatas:
            resolved_domain = candidate
            raw_rdatas = rdatas
            break

    if lookup_error is not None:
        return _empty_caa_result(
            status="unavailable",
            domain=clean_target,
            apex_domain=apex_domain,
            checked_domains=checked_domains,
            notes=notes,
        )

    parsed_records: list[dict[str, Any]] = []
    issue_entries: list[dict[str, Any]] = []
    issuewild_entries: list[dict[str, Any]] = []
    iodef_entries: list[dict[str, Any]] = []
    unknown_critical: list[dict[str, Any]] = []
    unknown_non_critical: list[dict[str, Any]] = []
    malformed: list[dict[str, Any]] = []

    for rdata in raw_rdatas:
        parsed = parse_caa_record(rdata)
        parsed_records.append(parsed)
        if not parsed["valid"]:
            malformed.append({"raw": parsed["raw"], "error": parsed["error"]})
            continue

        tag = str(parsed["tag"])
        value = str(parsed["value"])
        flags = int(parsed["flags"])
        critical = bool(parsed["critical"])
        raw = str(parsed["raw"])

        if tag == "issue":
            issuer, is_deny = _parse_issue_value(value)
            issue_entries.append(
                {
                    "raw": raw,
                    "flags": flags,
                    "critical": critical,
                    "value": value,
                    "issuer": issuer,
                    "deny_all": is_deny,
                }
            )
        elif tag == "issuewild":
            issuer, is_deny = _parse_issue_value(value)
            issuewild_entries.append(
                {
                    "raw": raw,
                    "flags": flags,
                    "critical": critical,
                    "value": value,
                    "issuer": issuer,
                    "deny_all": is_deny,
                }
            )
        elif tag == "iodef":
            iodef_entries.append(
                {
                    "raw": raw,
                    "flags": flags,
                    "critical": critical,
                    "value": value,
                }
            )
        else:
            entry = {
                "raw": raw,
                "flags": flags,
                "critical": critical,
                "tag": tag,
                "value": value,
            }
            if critical:
                unknown_critical.append(entry)
            else:
                unknown_non_critical.append(entry)

    allowed_issue = [entry for entry in issue_entries if not entry["deny_all"]]
    allowed_issuewild = [entry for entry in issuewild_entries if not entry["deny_all"]]
    deny_all = bool(issue_entries) and not allowed_issue and not allowed_issuewild
    inherited = resolved_domain is not None and resolved_domain != clean_target

    return {
        "caa_status": "ok",
        "domain": clean_target,
        "apex_domain": apex_domain,
        "resolved_domain": resolved_domain,
        "inherited": inherited,
        "checked_domains": checked_domains,
        "records": parsed_records,
        "issue": issue_entries,
        "issuewild": issuewild_entries,
        "iodef": iodef_entries,
        "unknown_critical_tags": unknown_critical,
        "unknown_non_critical_tags": unknown_non_critical,
        "malformed_records": malformed,
        "deny_all": deny_all,
        "wildcard_certs_in_use": None,
        "wildcard_certs": [],
        "notes": notes,
        "errors": errors,
    }
