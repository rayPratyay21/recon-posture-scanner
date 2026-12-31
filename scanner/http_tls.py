"""HTTPS/TLS certificate inspection, HTTP redirect analysis, and security header auditing."""

from __future__ import annotations

from datetime import datetime, timezone
import socket
import ssl
from typing import Any

import requests

from scanner import HTTP_TIMEOUT_SECONDS, USER_AGENT, detect_waf_or_rate_limit

SECURITY_HEADER_NAMES: tuple[str, ...] = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Embedder-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
)

BANNER_HEADER_NAMES: tuple[str, ...] = (
    "Server",
    "X-Powered-By",
    "X-AspNet-Version",
    "X-Generator",
)

_MAX_HTML_BYTES = 262_144  # 256 KB read cap for passive analysis


def _flatten_rdn(rdn_tuple: Any) -> str:
    parts: list[str] = []
    for rdn in rdn_tuple or ():
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def _parse_cert_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _extract_cert_fields(cert: dict[str, Any] | None) -> dict[str, Any]:
    if not cert:
        return {
            "cert_subject": None,
            "cert_issuer": None,
            "cert_valid_from": None,
            "cert_valid_until": None,
            "cert_days_remaining": None,
            "cert_san": [],
        }

    not_before = _parse_cert_datetime(cert.get("notBefore"))
    not_after = _parse_cert_datetime(cert.get("notAfter"))
    days_remaining: int | None = None
    if not_after is not None:
        days_remaining = int((not_after - datetime.now(timezone.utc)).total_seconds() // 86400)

    sans = [value for kind, value in (cert.get("subjectAltName") or ()) if kind == "DNS"]
    return {
        "cert_subject": _flatten_rdn(cert.get("subject")) or None,
        "cert_issuer": _flatten_rdn(cert.get("issuer")) or None,
        "cert_valid_from": not_before.date().isoformat() if not_before else cert.get("notBefore"),
        "cert_valid_until": not_after.date().isoformat() if not_after else cert.get("notAfter"),
        "cert_days_remaining": days_remaining,
        "cert_san": sans[:20],
    }


def _classify_verify_error(exc: ssl.SSLError, cert_fields: dict[str, Any]) -> str:
    msg = str(exc).lower()
    days = cert_fields.get("cert_days_remaining")
    if (isinstance(days, int) and days < 0) or "expired" in msg:
        return "expired"
    if "hostname" in msg or "ip address mismatch" in msg:
        return "hostname_mismatch"
    if "self-signed" in msg or "self signed" in msg:
        return "self_signed"
    return "untrusted"


def _peek_unverified_cert(hostname: str, port: int, timeout: float) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                # Note: with CERT_NONE, getpeercert() returns {} in Python stdlib unless binary_form=True;
                # still capture negotiated TLS version and cipher safely.
                return {
                    "tls_version": ssock.version(),
                    "cipher": ssock.cipher()[0] if ssock.cipher() else None,
                }
    except OSError:
        return {}


def inspect_tls(hostname: str, port: int = 443, timeout: float = HTTP_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Perform a passive TLS handshake and extract protocol, cipher, and certificate status."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert_fields = _extract_cert_fields(ssock.getpeercert())
                days = cert_fields.get("cert_days_remaining")
                cert_status = "expired" if (isinstance(days, int) and days < 0) else "valid"
                cipher_info = ssock.cipher()
                return {
                    "https_supported": True,
                    "tls_version": ssock.version(),
                    "cipher_suite": cipher_info[0] if cipher_info else None,
                    "cert_status": cert_status,
                    "tls_error": None,
                    **cert_fields,
                }
    except ssl.SSLCertVerificationError as exc:
        peek = _peek_unverified_cert(hostname, port, timeout)
        cert_fields = _extract_cert_fields(None)
        return {
            "https_supported": True,
            "tls_version": peek.get("tls_version"),
            "cipher_suite": peek.get("cipher"),
            "cert_status": _classify_verify_error(exc, cert_fields),
            "tls_error": str(exc),
            **cert_fields,
        }
    except (ssl.SSLError, socket.timeout, ConnectionRefusedError, OSError) as exc:
        return {
            "https_supported": False,
            "tls_version": None,
            "cipher_suite": None,
            "cert_status": "unavailable",
            "tls_error": f"{type(exc).__name__}: {exc}",
            **_extract_cert_fields(None),
        }


def _extract_set_cookies(resp: requests.Response) -> list[str]:
    raw_headers = getattr(resp.raw, "headers", None)
    if raw_headers is not None and hasattr(raw_headers, "getlist"):
        values = raw_headers.getlist("Set-Cookie")
        if values:
            return list(values)
    header_val = resp.headers.get("Set-Cookie")
    return [header_val] if header_val else []


def _check_http_redirect(hostname: str, timeout: float = HTTP_TIMEOUT_SECONDS) -> dict[str, Any]:
    url = f"http://{hostname}/"
    try:
        resp = requests.get(
            url,
            headers={"User-Agent": USER_AGENT},
            timeout=timeout,
            allow_redirects=False,
        )
        location = resp.headers.get("Location")
        redirects_to_https = bool(
            300 <= resp.status_code < 400 and location and location.lower().startswith("https://")
        )
        waf_signals = detect_waf_or_rate_limit(resp.status_code, dict(resp.headers))
        return {
            "http_reachable": True,
            "http_status_code": resp.status_code,
            "http_redirect_location": location,
            "http_redirects_to_https": redirects_to_https,
            "http_waf_signals": waf_signals,
        }
    except requests.RequestException as exc:
        return {
            "http_reachable": False,
            "http_status_code": None,
            "http_redirect_location": None,
            "http_redirects_to_https": False,
            "http_redirect_error": str(exc),
            "http_waf_signals": [],
        }


def inspect_http_and_tls(
    target_info: dict[str, Any],
    timeout: float = HTTP_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Inspect TLS certificate, HTTP->HTTPS redirect, headers, and bounded response HTML."""
    hostname = target_info["hostname"]
    explicit_port = target_info.get("port")
    tls_port = explicit_port if (target_info["scheme"] == "https" and explicit_port) else 443

    tls_info = inspect_tls(hostname, port=tls_port, timeout=timeout)
    redirect_info = _check_http_redirect(hostname, timeout=timeout)

    if tls_info["https_supported"]:
        fetch_url = (
            target_info["base_url"]
            if target_info["scheme"] == "https"
            else f"https://{hostname}"
        )
    else:
        fetch_url = (
            target_info["base_url"]
            if target_info["scheme"] == "http"
            else f"http://{hostname}"
        )

    headers_dict: dict[str, str] = {}
    set_cookies: list[str] = []
    html_body = ""
    final_url = fetch_url
    status_code: int | None = None
    reachable = False
    http_error: str | None = None

    verify_ssl = tls_info.get("cert_status") == "valid"
    try:
        resp = requests.get(
            fetch_url,
            headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"},
            timeout=timeout,
            allow_redirects=True,
            stream=True,
            verify=verify_ssl,
        )
        reachable = True
        status_code = resp.status_code
        final_url = resp.url
        headers_dict = dict(resp.headers)
        set_cookies = _extract_set_cookies(resp)

        chunks: list[bytes] = []
        total_read = 0
        for chunk in resp.iter_content(chunk_size=16384):
            if not chunk:
                continue
            remaining = _MAX_HTML_BYTES - total_read
            if remaining <= 0:
                break
            chunks.append(chunk[:remaining])
            total_read += len(chunks[-1])
        resp.close()
        raw_bytes = b"".join(chunks)
        encoding = resp.encoding or "utf-8"
        html_body = raw_bytes.decode(encoding, errors="replace")
    except requests.RequestException as exc:
        http_error = str(exc)

    lower_headers = {k.lower(): v for k, v in headers_dict.items()}
    security_headers = {name: lower_headers.get(name.lower()) for name in SECURITY_HEADER_NAMES}
    server_banners = {
        name: lower_headers.get(name.lower())
        for name in BANNER_HEADER_NAMES
        if lower_headers.get(name.lower())
    }

    redirect_waf_signals = redirect_info.pop("http_waf_signals", [])
    primary_waf_signals = detect_waf_or_rate_limit(status_code, headers_dict)
    waf_signals = list(dict.fromkeys([*primary_waf_signals, *redirect_waf_signals]))
    notes: list[str] = []
    if waf_signals:
        notes.append(
            f"HTTP/TLS: Detected {', '.join(waf_signals)}; "
            "responses may come from a WAF/CDN rather than the origin server."
        )

    return {
        "reachable": reachable,
        "final_url": final_url,
        "status_code": status_code,
        "http_error": http_error,
        "headers": headers_dict,
        "security_headers": security_headers,
        "server_banners": server_banners,
        "set_cookies": set_cookies,
        "html_snippet": html_body,
        "waf_detected": bool(waf_signals),
        "waf_signals": waf_signals,
        "notes": notes,
        **tls_info,
        **redirect_info,
    }
