"""Pure RFC 9116 security.txt parser and validator (zero network access)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re
from typing import Any
from urllib.parse import urlsplit

MAX_BYTES: int = 32 * 1024  # 32 KB (RFC 9116 section 5.4)
MAX_LINES: int = 1_000
MAX_FIELD_VALUE_CHARS: int = 2_048
EXPIRY_NOTICE_DAYS: int = 30
EXPIRY_MAX_DAYS: int = 366  # RFC 9116 recommends < 1 year into the future

_PGP_SIGNED_BEGIN = "-----BEGIN PGP SIGNED MESSAGE-----"
_PGP_SIG_BEGIN = "-----BEGIN PGP SIGNATURE-----"
_PGP_SIG_END = "-----END PGP SIGNATURE-----"
_PGP_PUBKEY_MARKER = "-----BEGIN PGP PUBLIC KEY"
_PGP_PUBKEY_END_MARKER = "-----END PGP PUBLIC KEY"

_FIELD_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")
_ARMOR_HEADER_RE = re.compile(r"^[A-Za-z0-9-]+:\s*.*$")
_SCHEME_PREFIX_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):(.*)$")
_BARE_EMAIL_RE = re.compile(r"^[^@\s<>:/]+@[^@\s<>:/]+\.[^@\s<>:/]+$")
_RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-](?:[01]\d|2[0-3]):[0-5]\d)$"
)
_LANG_TAG_RE = re.compile(r"^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*$")

CANONICAL_FIELD_NAMES: dict[str, str] = {
    "contact": "Contact",
    "expires": "Expires",
    "canonical": "Canonical",
    "encryption": "Encryption",
    "acknowledgments": "Acknowledgments",
    "policy": "Policy",
    "hiring": "Hiring",
    "preferred-languages": "Preferred-Languages",
}

_HTTPS_ONLY_URL_FIELDS: frozenset[str] = frozenset({"acknowledgments", "policy", "hiring"})


def _make_issue(
    code: str,
    field: str | None,
    message: str,
    line: str | None = None,
) -> dict[str, Any]:
    return {
        "code": code,
        "field": field,
        "message": message,
        "line": line,
    }


def _split_lines_preserving_count(text: str) -> list[str]:
    if not text:
        return []
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if normalized.endswith("\n"):
        normalized = normalized[:-1]
    if not normalized:
        return [""] if text in {"\n", "\r\n", "\r"} else []
    return normalized.split("\n")


def _too_large_result(line_count: int, reason: str) -> dict[str, Any]:
    return {
        "fields": {},
        "signed": False,
        "errors": [],
        "warnings": [],
        "unknown_fields": [],
        "expires": {
            "value": None,
            "days_remaining": None,
            "status": "missing",
        },
        "canonical_matches_url": None,
        "line_count": line_count,
        "status": "too_large",
        "too_large_reason": reason,
    }


def _strip_pgp_wrapper(raw_lines: list[str]) -> tuple[list[str], bool, list[dict[str, Any]]]:
    """Strip an optional OpenPGP clear-signed wrapper without verifying signatures."""
    issues: list[dict[str, Any]] = []
    first_non_empty = next((i for i, ln in enumerate(raw_lines) if ln.strip()), None)
    if first_non_empty is None or raw_lines[first_non_empty].strip() != _PGP_SIGNED_BEGIN:
        return raw_lines, False, issues

    idx = first_non_empty + 1
    # Skip OpenPGP armor header lines (e.g. Hash: SHA512) and the separating blank line.
    saw_armor_header = False
    while idx < len(raw_lines):
        cur = raw_lines[idx].strip()
        if not cur:
            idx += 1
            break
        if cur.lower().startswith("hash:") or (not saw_armor_header and _ARMOR_HEADER_RE.match(cur) and cur.split(":", 1)[0].lower() not in CANONICAL_FIELD_NAMES):
            saw_armor_header = True
            idx += 1
            continue
        break

    sig_start: int | None = None
    for j in range(idx, len(raw_lines)):
        if raw_lines[j].strip() == _PGP_SIG_BEGIN:
            sig_start = j
            break

    if sig_start is None:
        issues.append(
            _make_issue(
                "malformed_pgp_wrapper",
                None,
                "OpenPGP signed header found without a signature block.",
                raw_lines[first_non_empty],
            )
        )
        return raw_lines[idx:], False, issues

    sig_end: int | None = None
    for j in range(sig_start + 1, len(raw_lines)):
        if raw_lines[j].strip() == _PGP_SIG_END:
            sig_end = j
            break

    if sig_end is None:
        issues.append(
            _make_issue(
                "malformed_pgp_wrapper",
                None,
                "Incomplete OpenPGP signature block (missing end marker).",
                raw_lines[sig_start],
            )
        )
    else:
        for trailing in raw_lines[sig_end + 1 :]:
            if trailing.strip():
                issues.append(
                    _make_issue(
                        "unsigned_trailing_content",
                        None,
                        "Unexpected unsigned content after OpenPGP signature block.",
                        trailing,
                    )
                )
                break

    body_lines: list[str] = []
    for line in raw_lines[idx:sig_start]:
        # RFC 4880 dash-escaping prefixes lines with '- '.
        if line.startswith("- "):
            body_lines.append(line[2:])
        else:
            body_lines.append(line)

    return body_lines, True, issues


def _parse_rfc3339_datetime(raw_value: str) -> datetime | None:
    candidate = raw_value.strip()
    if not _RFC3339_RE.match(candidate):
        return None
    if candidate[-1] in {"Z", "z"}:
        candidate = candidate[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _normalize_url_for_canonical(raw_url: str) -> tuple[str, str, str, str] | None:
    candidate = str(raw_url or "").strip()
    if not candidate:
        return None
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.netloc:
        return None
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        port = None
    host_key = hostname if port is None else f"{hostname}:{port}"
    path = parsed.path.rstrip("/")
    return (scheme, host_key, path, parsed.query)


def _is_valid_https_uri(value: str) -> bool:
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    return parsed.scheme.lower() == "https" and bool(parsed.hostname)


def _is_valid_http_uri(value: str) -> bool:
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    return parsed.scheme.lower() == "http" and bool(parsed.hostname)


def _validate_contact_value(
    value: str,
    raw_line: str,
    errors: list[dict[str, Any]],
    warnings: list[dict[str, Any]],
) -> bool:
    """Validate one Contact value. Return True if acceptable (valid URI, http:, or bare email)."""
    if not value:
        errors.append(_make_issue("empty_contact", "Contact", "Empty Contact field value.", raw_line))
        return False

    scheme_match = _SCHEME_PREFIX_RE.match(value)
    if not scheme_match and _BARE_EMAIL_RE.match(value):
        warnings.append(
            _make_issue(
                "contact_bare_email",
                "Contact",
                "Contact uses a bare email address without the required 'mailto:' scheme.",
                raw_line,
            )
        )
        return True

    if not scheme_match:
        warnings.append(
            _make_issue(
                "contact_invalid_uri",
                "Contact",
                "Contact value is neither a valid URI nor a recognizable email address.",
                raw_line,
            )
        )
        return False

    scheme = scheme_match.group(1).lower()
    if scheme == "mailto":
        addr = scheme_match.group(2).lstrip("/")
        addr_part = addr.split("?", 1)[0]
        if _BARE_EMAIL_RE.match(addr_part):
            return True
        warnings.append(
            _make_issue(
                "contact_malformed_mailto",
                "Contact",
                "Contact mailto: URI does not contain a valid email address.",
                raw_line,
            )
        )
        return False

    if scheme == "tel":
        number_part = scheme_match.group(2).split(";", 1)[0].strip()
        if any(ch.isdigit() for ch in number_part) and re.match(r"^[+0-9().\-\s]+$", number_part):
            return True
        warnings.append(
            _make_issue(
                "contact_malformed_tel",
                "Contact",
                "Contact tel: URI does not contain a valid phone number.",
                raw_line,
            )
        )
        return False

    if scheme == "https":
        if _is_valid_https_uri(value):
            return True
        warnings.append(
            _make_issue(
                "contact_invalid_uri",
                "Contact",
                "Contact https: URI is missing a valid hostname.",
                raw_line,
            )
        )
        return False

    if scheme == "http":
        if _is_valid_http_uri(value):
            warnings.append(
                _make_issue(
                    "contact_insecure_http",
                    "Contact",
                    "Contact uses insecure http:// URI instead of https://.",
                    raw_line,
                )
            )
            return True
        warnings.append(
            _make_issue(
                "contact_invalid_uri",
                "Contact",
                "Contact http: URI is missing a valid hostname.",
                raw_line,
            )
        )
        return False

    warnings.append(
        _make_issue(
            "contact_unrecognized_scheme",
            "Contact",
            f"Unrecognized URI scheme '{scheme}:' in Contact field.",
            raw_line,
        )
    )
    return False


def _validate_encryption_value(
    value: str,
    raw_line: str,
    errors: list[dict[str, Any]],
    warnings: list[dict[str, Any]],
) -> None:
    if _PGP_PUBKEY_MARKER in value.upper():
        errors.append(
            _make_issue(
                "inline_pgp_key",
                "Encryption",
                "Encryption field contains an inline PGP public key block instead of a URI.",
                raw_line,
            )
        )
        return

    if not value:
        warnings.append(
            _make_issue("encryption_invalid_uri", "Encryption", "Empty Encryption field value.", raw_line)
        )
        return

    scheme_match = _SCHEME_PREFIX_RE.match(value)
    if not scheme_match:
        warnings.append(
            _make_issue(
                "encryption_invalid_uri",
                "Encryption",
                "Encryption value is not a valid URI.",
                raw_line,
            )
        )
        return

    scheme = scheme_match.group(1).lower()
    if scheme == "https":
        if not _is_valid_https_uri(value):
            warnings.append(
                _make_issue(
                    "encryption_invalid_uri",
                    "Encryption",
                    "Encryption https: URI is missing a valid hostname.",
                    raw_line,
                )
            )
        return

    if scheme == "http":
        warnings.append(
            _make_issue(
                "encryption_insecure_http",
                "Encryption",
                "Encryption uses insecure http:// URI instead of https://.",
                raw_line,
            )
        )
        return

    if scheme in {"dns", "openpgp4fpr"}:
        opaque = scheme_match.group(2).strip()
        if not opaque:
            warnings.append(
                _make_issue(
                    "encryption_invalid_uri",
                    "Encryption",
                    f"Encryption {scheme}: URI has an empty identifier.",
                    raw_line,
                )
            )
        return

    warnings.append(
        _make_issue(
            "encryption_unrecognized_scheme",
            "Encryption",
            f"Unrecognized URI scheme '{scheme}:' in Encryption (expected https, dns, or openpgp4fpr).",
            raw_line,
        )
    )


def _validate_https_url_field(
    canon_field: str,
    lower_field: str,
    value: str,
    raw_line: str,
    warnings: list[dict[str, Any]],
) -> None:
    if not value:
        warnings.append(
            _make_issue(f"{lower_field}_invalid_uri", canon_field, f"Empty {canon_field} field value.", raw_line)
        )
        return

    scheme_match = _SCHEME_PREFIX_RE.match(value)
    if not scheme_match:
        warnings.append(
            _make_issue(
                f"{lower_field}_invalid_uri",
                canon_field,
                f"{canon_field} value must be an https:// URI.",
                raw_line,
            )
        )
        return

    scheme = scheme_match.group(1).lower()
    if scheme == "https":
        if not _is_valid_https_uri(value):
            warnings.append(
                _make_issue(
                    f"{lower_field}_invalid_uri",
                    canon_field,
                    f"{canon_field} https: URI is missing a valid hostname.",
                    raw_line,
                )
            )
        return

    if scheme == "http":
        warnings.append(
            _make_issue(
                f"{lower_field}_insecure_http",
                canon_field,
                f"{canon_field} uses insecure http:// URI instead of https://.",
                raw_line,
            )
        )
        return

    warnings.append(
        _make_issue(
            f"{lower_field}_invalid_uri",
            canon_field,
            f"{canon_field} uses unsupported URI scheme '{scheme}:' (expected https://).",
            raw_line,
        )
    )


def parse_security_txt(
    text: str,
    fetched_url: str | None = None,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Parse and validate a security.txt payload per RFC 9116 without network access."""
    raw_text = text if isinstance(text, str) else str(text or "")
    if raw_text.startswith("\ufeff"):
        raw_text = raw_text[1:]

    raw_lines = _split_lines_preserving_count(raw_text)
    line_count = len(raw_lines)

    byte_length = len(raw_text.encode("utf-8", errors="replace"))
    if byte_length > MAX_BYTES:
        return _too_large_result(
            line_count,
            f"File size ({byte_length} bytes) exceeds RFC 9116 limit of {MAX_BYTES} bytes.",
        )

    if line_count > MAX_LINES:
        return _too_large_result(
            line_count,
            f"Line count ({line_count}) exceeds RFC 9116 limit of {MAX_LINES} lines.",
        )

    body_lines, signed, pgp_issues = _strip_pgp_wrapper(raw_lines)

    # First pass over non-comment lines to enforce the 2,048-char field value limit
    # before committing any parsed fields.
    entries: list[tuple[str, str, str]] = []
    syntax_issues: list[dict[str, Any]] = list(pgp_issues)
    unknown_fields: list[str] = []
    unknown_seen_lower: set[str] = set()

    in_inline_pubkey_block = False
    pending_empty_encryption_idx: int | None = None

    for line in body_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        upper_line = stripped.upper()
        if _PGP_PUBKEY_MARKER in upper_line and ":" not in stripped.split(_PGP_PUBKEY_MARKER, 1)[0]:
            if pending_empty_encryption_idx is not None:
                entries[pending_empty_encryption_idx] = (
                    "Encryption",
                    stripped,
                    f"Encryption: {stripped}",
                )
                pending_empty_encryption_idx = None
            else:
                syntax_issues.append(
                    _make_issue(
                        "inline_pgp_key",
                        "Encryption",
                        "File contains an inline PGP public key block instead of an Encryption URI.",
                        line,
                    )
                )
            in_inline_pubkey_block = True
            continue

        if in_inline_pubkey_block:
            if _PGP_PUBKEY_END_MARKER in upper_line:
                in_inline_pubkey_block = False
            continue

        pending_empty_encryption_idx = None

        if ":" not in line:
            syntax_issues.append(
                _make_issue(
                    "syntax_error",
                    None,
                    "Line is not a valid 'Field: value' pair.",
                    line,
                )
            )
            continue

        raw_name, raw_value = line.split(":", 1)
        field_name = raw_name.strip()
        value = raw_value.strip()

        if len(value) > MAX_FIELD_VALUE_CHARS:
            return _too_large_result(
                line_count,
                f"Field '{field_name}' value ({len(value)} chars) exceeds {MAX_FIELD_VALUE_CHARS} characters.",
            )

        if not field_name or not _FIELD_NAME_RE.match(field_name):
            syntax_issues.append(
                _make_issue(
                    "syntax_error",
                    None,
                    "Malformed field name in 'Field: value' line.",
                    line,
                )
            )
            continue

        lower_name = field_name.lower()
        if lower_name not in CANONICAL_FIELD_NAMES:
            if lower_name not in unknown_seen_lower:
                unknown_seen_lower.add(lower_name)
                unknown_fields.append(field_name)
            continue

        if lower_name == "encryption" and not value:
            pending_empty_encryption_idx = len(entries)
        entries.append((CANONICAL_FIELD_NAMES[lower_name], value, line))

    fields: dict[str, Any] = {
        "contact": [],
        "expires": None,
        "canonical": [],
        "encryption": [],
        "acknowledgments": [],
        "policy": [],
        "hiring": [],
        "preferred_languages": [],
    }
    errors: list[dict[str, Any]] = list(syntax_issues)
    warnings: list[dict[str, Any]] = []

    expires_entries: list[tuple[str, str]] = []
    preferred_lang_entries: list[tuple[str, str]] = []
    acceptable_contact_count = 0

    for canon_field, value, raw_line in entries:
        lower_field = canon_field.lower()

        if lower_field == "contact":
            fields["contact"].append(value)
            if _validate_contact_value(value, raw_line, errors, warnings):
                acceptable_contact_count += 1
        elif lower_field == "expires":
            expires_entries.append((value, raw_line))
        elif lower_field == "canonical":
            fields["canonical"].append(value)
            _validate_https_url_field("Canonical", "canonical", value, raw_line, warnings)
        elif lower_field == "encryption":
            fields["encryption"].append(value)
            _validate_encryption_value(value, raw_line, errors, warnings)
        elif lower_field in _HTTPS_ONLY_URL_FIELDS:
            fields[lower_field].append(value)
            _validate_https_url_field(canon_field, lower_field, value, raw_line, warnings)
        elif lower_field == "preferred-languages":
            preferred_lang_entries.append((value, raw_line))

    if not fields["contact"]:
        errors.append(
            _make_issue("missing_contact", "Contact", "Missing required Contact field.", None)
        )
    elif acceptable_contact_count == 0:
        errors.append(
            _make_issue(
                "no_valid_contact",
                "Contact",
                "No valid Contact URI (mailto:, tel:, or https:) found.",
                entries[0][2] if entries else None,
            )
        )

    # Validate Expires (required, exactly once, RFC 3339).
    ref_now = now or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)
    else:
        ref_now = ref_now.astimezone(timezone.utc)

    expires_info: dict[str, Any] = {
        "value": None,
        "days_remaining": None,
        "status": "missing",
    }

    if not expires_entries:
        errors.append(
            _make_issue("missing_expires", "Expires", "Missing required Expires field.", None)
        )
    elif len(expires_entries) > 1:
        fields["expires"] = expires_entries[0][0]
        expires_info = {
            "value": expires_entries[0][0],
            "days_remaining": None,
            "status": "invalid",
        }
        errors.append(
            _make_issue(
                "duplicate_expires",
                "Expires",
                "Expires field must appear at most once (multiple Expires lines found).",
                expires_entries[1][1],
            )
        )
    else:
        exp_val, exp_line = expires_entries[0]
        fields["expires"] = exp_val
        parsed_exp = _parse_rfc3339_datetime(exp_val)
        if parsed_exp is None:
            expires_info = {
                "value": exp_val,
                "days_remaining": None,
                "status": "invalid",
            }
            errors.append(
                _make_issue(
                    "invalid_expires",
                    "Expires",
                    "Expires value is not a valid RFC 3339 date-time.",
                    exp_line,
                )
            )
        else:
            delta = parsed_exp - ref_now
            days_remaining = int(delta.total_seconds() // 86400)
            if delta.total_seconds() < 0:
                expires_info = {
                    "value": exp_val,
                    "days_remaining": days_remaining,
                    "status": "expired",
                }
                errors.append(
                    _make_issue(
                        "expired",
                        "Expires",
                        f"security.txt expired on {exp_val}.",
                        exp_line,
                    )
                )
            elif delta > timedelta(days=EXPIRY_MAX_DAYS):
                expires_info = {
                    "value": exp_val,
                    "days_remaining": days_remaining,
                    "status": "too_far",
                }
                warnings.append(
                    _make_issue(
                        "expires_too_far",
                        "Expires",
                        f"Expires date is {days_remaining} days ahead; RFC 9116 recommends less than 1 year.",
                        exp_line,
                    )
                )
            elif delta < timedelta(days=EXPIRY_NOTICE_DAYS):
                expires_info = {
                    "value": exp_val,
                    "days_remaining": days_remaining,
                    "status": "valid",
                }
                warnings.append(
                    _make_issue(
                        "expires_soon",
                        "Expires",
                        f"security.txt expires soon ({days_remaining} days remaining).",
                        exp_line,
                    )
                )
            else:
                expires_info = {
                    "value": exp_val,
                    "days_remaining": days_remaining,
                    "status": "valid",
                }

    # Validate Preferred-Languages (at most once, comma-separated).
    if len(preferred_lang_entries) > 1:
        errors.append(
            _make_issue(
                "duplicate_preferred_languages",
                "Preferred-Languages",
                "Preferred-Languages field must appear at most once.",
                preferred_lang_entries[1][1],
            )
        )
    if preferred_lang_entries:
        lang_val, lang_line = preferred_lang_entries[0]
        raw_tags = [part.strip() for part in lang_val.split(",")]
        parsed_tags: list[str] = []
        for tag in raw_tags:
            if not tag:
                warnings.append(
                    _make_issue(
                        "invalid_language_tag",
                        "Preferred-Languages",
                        "Empty language tag in Preferred-Languages.",
                        lang_line,
                    )
                )
                continue
            parsed_tags.append(tag)
            if not _LANG_TAG_RE.match(tag):
                warnings.append(
                    _make_issue(
                        "invalid_language_tag",
                        "Preferred-Languages",
                        f"Invalid language tag '{tag}' in Preferred-Languages.",
                        lang_line,
                    )
                )
        fields["preferred_languages"] = parsed_tags

    # Validate Canonical against fetched_url if Canonical is present.
    canonical_matches_url: bool | None = None
    if fields["canonical"] and fetched_url:
        norm_fetched = _normalize_url_for_canonical(fetched_url)
        if norm_fetched is not None:
            matched = any(
                _normalize_url_for_canonical(item) == norm_fetched
                for item in fields["canonical"]
            )
            canonical_matches_url = matched
            if not matched:
                first_canon_line = next(
                    (ln for f, _, ln in entries if f == "Canonical"),
                    f"Canonical: {fields['canonical'][0]}",
                )
                warnings.append(
                    _make_issue(
                        "canonical_mismatch",
                        "Canonical",
                        f"Fetched URL '{fetched_url}' is not listed in Canonical.",
                        first_canon_line,
                    )
                )

    status = "invalid" if errors else "valid"

    return {
        "fields": fields,
        "signed": signed,
        "errors": errors,
        "warnings": warnings,
        "unknown_fields": unknown_fields,
        "expires": expires_info,
        "canonical_matches_url": canonical_matches_url,
        "line_count": line_count,
        "status": status,
        "too_large_reason": None,
    }


def _resolve_security_txt_status(
    sec_txt: dict[str, Any],
    parsed: dict[str, Any],
    expires: dict[str, Any],
) -> str:
    raw_status = str(sec_txt.get("status") or "").strip().lower()
    if raw_status:
        return raw_status
    if sec_txt.get("waf_blocked"):
        return "unknown"
    if sec_txt.get("present"):
        if expires.get("status") == "expired":
            return "expired"
        return str(parsed.get("status") or "valid")
    return "missing"


def build_security_txt_ai_summary(
    passive_checks: dict[str, Any],
    *,
    minimal: bool = False,
) -> dict[str, Any]:
    """Build a bounded, untrusted-data summary of security.txt for AI advisor/assistant."""
    sec_txt = passive_checks.get("security_txt")
    if not isinstance(sec_txt, dict) or not sec_txt:
        return {
            "present": False,
            "status": "not_checked",
            "expiry_status": None,
            "error_codes": [],
        }

    parsed = sec_txt.get("parsed") if isinstance(sec_txt.get("parsed"), dict) else {}
    expires = parsed.get("expires") if isinstance(parsed.get("expires"), dict) else {}
    errors = parsed.get("errors") if isinstance(parsed.get("errors"), list) else []
    warnings = parsed.get("warnings") if isinstance(parsed.get("warnings"), list) else []
    error_codes = [str(e.get("code"))[:64] for e in errors[:20] if isinstance(e, dict) and e.get("code")]
    warning_codes = [str(w.get("code"))[:64] for w in warnings[:20] if isinstance(w, dict) and w.get("code")]

    overall_status = _resolve_security_txt_status(sec_txt, parsed, expires)
    summary: dict[str, Any] = {
        "present": bool(sec_txt.get("present", False)),
        "status": overall_status[:40],
        "location": sec_txt.get("location"),
        "https": sec_txt.get("https"),
        "content_type_ok": sec_txt.get("content_type_ok"),
        "signed": bool(parsed.get("signed", False)) if parsed else None,
        "signed_verified": False if parsed.get("signed") else None,
        "expiry_status": expires.get("status"),
        "days_remaining": expires.get("days_remaining"),
        "canonical_matches_url": parsed.get("canonical_matches_url") if parsed else None,
        "error_codes": error_codes,
        "warning_codes": warning_codes,
        "unknown_fields": [str(u)[:64] for u in (parsed.get("unknown_fields") or [])[:15]],
    }
    if minimal:
        # Minimal mode omits all raw Contact values, URLs, final_url, and raw lines.
        return summary

    fields = parsed.get("fields") if isinstance(parsed.get("fields"), dict) else {}
    summary.update(
        {
            "status_code": sec_txt.get("status_code"),
            "path": sec_txt.get("path"),
            "final_url": str(sec_txt.get("final_url") or "")[:250] or None,
            "expires_value": str(expires.get("value") or "")[:80] or None,
            "fields": {
                "contact": [str(v)[:200] for v in (fields.get("contact") or [])[:10]],
                "policy": [str(v)[:250] for v in (fields.get("policy") or [])[:10]],
                "acknowledgments": [str(v)[:250] for v in (fields.get("acknowledgments") or [])[:10]],
                "hiring": [str(v)[:250] for v in (fields.get("hiring") or [])[:10]],
                "encryption": [str(v)[:250] for v in (fields.get("encryption") or [])[:10]],
                "canonical": [str(v)[:250] for v in (fields.get("canonical") or [])[:10]],
                "preferred_languages": [str(v)[:40] for v in (fields.get("preferred_languages") or [])[:15]],
            },
            "errors": [
                {
                    "code": e.get("code"),
                    "field": e.get("field"),
                    "message": str(e.get("message") or "")[:200],
                }
                for e in errors[:15]
                if isinstance(e, dict)
            ],
            "warnings": [
                {
                    "code": w.get("code"),
                    "field": w.get("field"),
                    "message": str(w.get("message") or "")[:200],
                }
                for w in warnings[:15]
                if isinstance(w, dict)
            ],
        }
    )
    return summary


def summarize_security_txt_display(sec_txt: dict[str, Any]) -> dict[str, Any]:
    """Build normalized display fields for terminal and Markdown security.txt blocks."""
    parsed = sec_txt.get("parsed") if isinstance(sec_txt.get("parsed"), dict) else {}
    expires = parsed.get("expires") if isinstance(parsed.get("expires"), dict) else {}
    fields = parsed.get("fields") if isinstance(parsed.get("fields"), dict) else {}
    raw_status = _resolve_security_txt_status(sec_txt, parsed, expires)
    validity_label = "unknown (WAF/blocked)" if raw_status == "unknown" else raw_status

    loc = sec_txt.get("location")
    path = sec_txt.get("path")
    if loc and path:
        loc_label = f"{loc} ({path})"
    elif loc or path:
        loc_label = str(loc or path)
    else:
        loc_label = "none"

    if not sec_txt.get("present"):
        sig_label = "N/A"
    elif parsed.get("status") == "too_large" or raw_status == "too_large":
        sig_label = "unparsed (too_large)"
    elif parsed.get("signed"):
        sig_label = "signed (unverified)"
    else:
        sig_label = "unsigned (unverified)"

    exp_val = expires.get("value")
    exp_days = expires.get("days_remaining")
    exp_status = expires.get("status")
    if exp_val:
        if exp_days is not None:
            exp_label = f"{exp_val} ({int(exp_days)} days remaining, status={exp_status})"
        else:
            exp_label = f"{exp_val} (status={exp_status})"
    elif sec_txt.get("present"):
        exp_label = f"N/A (status={exp_status or 'missing'})"
    else:
        exp_label = "N/A"

    def _format_issues(items: list[Any]) -> list[str]:
        formatted: list[str] = []
        for item in items:
            if isinstance(item, dict):
                code = item.get("code")
                msg = str(item.get("message") or "")
                formatted.append(f"[{code}] {msg}" if code else msg)
            else:
                formatted.append(str(item))
        return formatted

    return {
        "validity_label": validity_label,
        "location_label": loc_label,
        "signature_label": sig_label,
        "expires_label": exp_label,
        "expires_value": exp_val,
        "contacts": [str(v) for v in (fields.get("contact") or [])],
        "policies": [str(v) for v in (fields.get("policy") or [])],
        "acknowledgments": [str(v) for v in (fields.get("acknowledgments") or [])],
        "hiring": [str(v) for v in (fields.get("hiring") or [])],
        "encryption": [str(v) for v in (fields.get("encryption") or [])],
        "canonical": [str(v) for v in (fields.get("canonical") or [])],
        "canonical_matches_url": parsed.get("canonical_matches_url"),
        "preferred_languages": [str(v) for v in (fields.get("preferred_languages") or [])],
        "unknown_fields": [str(v) for v in (parsed.get("unknown_fields") or [])],
        "too_large_reason": parsed.get("too_large_reason"),
        "errors": _format_issues(parsed.get("errors") or []),
        "warnings": _format_issues(parsed.get("warnings") or []),
    }


__all__ = [
    "CANONICAL_FIELD_NAMES",
    "EXPIRY_MAX_DAYS",
    "EXPIRY_NOTICE_DAYS",
    "MAX_BYTES",
    "MAX_FIELD_VALUE_CHARS",
    "MAX_LINES",
    "build_security_txt_ai_summary",
    "parse_security_txt",
    "summarize_security_txt_display",
]
