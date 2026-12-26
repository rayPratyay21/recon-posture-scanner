"""Unit tests for public DNS enforcement, adaptive timeouts, WAF detection, and scoring guards."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import dns.exception
import dns.resolver

from scanner import (
    DNS_QUERY_LIFETIME,
    DNS_QUERY_TIMEOUT,
    HTTP_TIMEOUT_SECONDS,
    PORT_TIMEOUT_SECONDS,
    normalize_target,
)
from scanner.dns_recon import collect_dns_recon, create_public_resolver, fetch_crtsh_subdomains
from scanner.http_tls import inspect_http_and_tls
from scanner.passive_checks import run_passive_checks
from scanner.port_check import check_common_ports
from scanner.runner import run_scan
from scanner.scorer import score_posture


def test_create_public_resolver_forces_configure_false_and_public_nameservers() -> None:
    fake_resolver = MagicMock()
    with patch("scanner.dns_recon.dns.resolver.Resolver", return_value=fake_resolver) as mock_cls:
        res = create_public_resolver()

    mock_cls.assert_called_once_with(configure=False)
    assert res.nameservers == ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
    assert res.timeout == DNS_QUERY_TIMEOUT == 1.5
    assert res.lifetime == DNS_QUERY_LIFETIME == 3.0


def test_collect_dns_recon_records_public_resolver_note_and_timeout_details() -> None:
    timeout_exc = dns.resolver.LifetimeTimeout(
        timeout=3.0,
        errors=[
            ("Do53:1.1.1.1@53", False, 53, dns.exception.Timeout("timed out"), None),
            ("Do53:8.8.8.8@53", False, 53, dns.exception.Timeout("timed out"), None),
        ],
    )

    def fake_resolve(hostname: str, rtype: str):
        if rtype == "A":
            rdata = SimpleNamespace(to_text=lambda: "93.184.216.34")
            ans = MagicMock()
            ans.__iter__.return_value = iter([rdata])
            ans.nameserver = "8.8.8.8"
            return ans
        if rtype == "AAAA":
            raise timeout_exc
        raise dns.resolver.NoAnswer()

    fake_resolver = MagicMock()
    fake_resolver.resolve.side_effect = fake_resolve

    seen_crt_timeouts: list[float] = []

    def fake_crtsh(domain: str, timeout: float = HTTP_TIMEOUT_SECONDS):
        seen_crt_timeouts.append(timeout)
        return {"subdomains": ["www.example.com"], "source": "crt.sh", "error": None}

    with (
        patch("scanner.dns_recon.dns.resolver.Resolver", return_value=fake_resolver) as mock_cls,
        patch("scanner.dns_recon.fetch_crtsh_subdomains", side_effect=fake_crtsh),
    ):
        result = collect_dns_recon("example.com", "example.com")

    assert all(call.kwargs == {"configure": False} for call in mock_cls.call_args_list)
    assert seen_crt_timeouts == [5.0]
    assert result["records"]["A"] == ["93.184.216.34"]
    assert result["subdomains"] == ["www.example.com"]

    joined_notes = " | ".join(result["errors"])
    assert "1.1.1.1, 8.8.8.8, 9.9.9.9" in joined_notes
    assert "DNS AAAA: timed out on resolver(s) 1.1.1.1, 8.8.8.8" in joined_notes
    assert "fell back past 1.1.1.1 to 8.8.8.8" in joined_notes


def test_crtsh_timeout_uses_5s_default() -> None:
    captured: dict[str, object] = {}

    def fake_get(url: str, headers: dict, timeout: float):
        captured["timeout"] = timeout
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = []
        return resp

    with patch("scanner.dns_recon.requests.get", side_effect=fake_get):
        res = fetch_crtsh_subdomains("example.com")

    assert captured["timeout"] == 5.0
    assert res["error"] is None


def test_http_tls_detects_waf_headers_and_403_429() -> None:
    target_info = normalize_target("https://example.com")
    tls_stub = {
        "https_supported": True,
        "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "cert_status": "valid",
        "tls_error": None,
        "cert_subject": "CN=example.com",
        "cert_issuer": "CN=CA",
        "cert_valid_from": "2026-01-01",
        "cert_valid_until": "2027-01-01",
        "cert_days_remaining": 180,
        "cert_san": ["example.com"],
    }

    captured_timeouts: list[float] = []

    def fake_get(url: str, **kwargs):
        captured_timeouts.append(kwargs["timeout"])
        resp = MagicMock()
        if url.startswith("http://"):
            resp.status_code = 301
            resp.headers = {"Location": "https://example.com/"}
            return resp
        resp.status_code = 403
        resp.url = "https://example.com/"
        resp.headers = {"CF-Mitigated": "challenge", "Server": "cloudflare"}
        resp.encoding = "utf-8"
        resp.iter_content.return_value = iter([b"<html>Access denied</html>"])
        return resp

    with (
        patch("scanner.http_tls.inspect_tls", return_value=tls_stub),
        patch("scanner.http_tls.requests.get", side_effect=fake_get),
    ):
        result = inspect_http_and_tls(target_info)

    assert captured_timeouts == [5.0, 5.0]
    assert result["waf_detected"] is True
    assert "HTTP 403" in result["waf_signals"]
    assert "header cf-mitigated" in result["waf_signals"]
    assert any("WAF/CDN rather than the origin server" in note for note in result["notes"])


def test_passive_checks_detects_waf_and_rate_limit_without_marking_exposed() -> None:
    http_tls_stub = {
        "reachable": True,
        "final_url": "https://example.com",
        "cert_status": "valid",
        "set_cookies": [],
        "html_snippet": "",
    }

    def fake_head(url: str, **kwargs):
        resp = MagicMock()
        if url.endswith("/.env"):
            resp.status_code = 403
            resp.headers = {"X-Sucuri-ID": "12345"}
        else:
            resp.status_code = 429
            resp.headers = {"X-Akamai-Transformed": "9 - 0 pmb=mRUM,1"}
        return resp

    def fake_get(url: str, **kwargs):
        resp = MagicMock()
        resp.status_code = 429
        resp.headers = {"Content-Type": "text/plain", "cf-mitigated": "challenge"}
        resp.encoding = "utf-8"
        resp.iter_content.return_value = iter([b"Rate limited"])
        return resp

    with (
        patch("scanner.passive_checks.requests.head", side_effect=fake_head),
        patch("scanner.passive_checks.requests.get", side_effect=fake_get),
    ):
        result = run_passive_checks("https://example.com", http_tls_stub)

    assert all(item["exposed"] is False for item in result["exposed_paths"])
    assert result["waf_detected"] is True
    assert set(result["waf_signals"]) >= {
        "HTTP 403",
        "HTTP 429",
        "header cf-mitigated",
        "header x-sucuri-id",
        "header x-akamai-transformed",
    }
    assert any("WAF/CDN rather than the origin server" in note for note in result["notes"])


def test_scorer_never_penalizes_403_or_429_as_exposed_path() -> None:
    scan = {
        "http_tls": {
            "reachable": True,
            "https_supported": True,
            "tls_version": "TLSv1.3",
            "cert_status": "valid",
            "cert_days_remaining": 180,
            "headers": {
                "Strict-Transport-Security": "max-age=31536000",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin",
            },
        },
        "whois": {"days_until_expiration": 180, "dnssec_status": "signed"},
        "tech_stack": [],
        "passive_checks": {
            "cookies": [],
            "exposed_paths": [
                {"path": "/.env", "status_code": 403, "exposed": True},
                {"path": "/.git/HEAD", "status_code": 429, "exposed": True},
            ],
        },
        "open_ports": [],
    }
    scored = score_posture(scan)
    assert scored["posture_score"] == 100
    assert scored["findings"] == []


def test_runner_adaptive_timeouts_and_collector_notes_wiring() -> None:
    recorded_timeouts: dict[str, tuple[float, ...]] = {}

    def fake_dns(hostname: str, domain: str, is_ip: bool, timeout: float, crt_timeout: float):
        recorded_timeouts["dns"] = (timeout, crt_timeout)
        return {
            "records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []},
            "subdomains": [],
            "errors": ["DNS: Using public resolvers directly (1.1.1.1, 8.8.8.8, 9.9.9.9; timeout=1.5s, lifetime=3s)."],
        }

    def fake_whois(domain: str, is_ip: bool, timeout: float):
        recorded_timeouts["whois"] = (timeout,)
        return {"days_until_expiration": 180, "dnssec_status": "signed", "error": None}

    def fake_http(target_info: dict, timeout: float):
        recorded_timeouts["http"] = (timeout,)
        return {
            "reachable": True,
            "final_url": "https://example.com",
            "status_code": 403,
            "http_error": None,
            "headers": {"CF-Mitigated": "challenge"},
            "security_headers": {},
            "server_banners": {},
            "set_cookies": [],
            "html_snippet": "",
            "https_supported": True,
            "tls_version": "TLSv1.3",
            "cert_status": "valid",
            "cert_days_remaining": 180,
            "notes": ["HTTP/TLS: Detected HTTP 403, header cf-mitigated; responses may come from a WAF/CDN rather than the origin server."],
        }

    def fake_ports(hostname: str, timeout: float):
        recorded_timeouts["ports"] = (timeout,)
        return {"checked_ports": [80, 443], "open_ports": [], "errors": []}

    def fake_passive(base_url: str, http_tls_result: dict, timeout: float):
        recorded_timeouts["passive"] = (timeout,)
        return {
            "robots_txt": {"present": False, "status_code": 429, "disallow_count": 0},
            "security_txt": {"present": False, "status_code": 429, "path": None},
            "exposed_paths": [
                {"path": "/.env", "status_code": 403, "exposed": False},
                {"path": "/.git/HEAD", "status_code": 429, "exposed": False},
            ],
            "mixed_content": [],
            "cookies": [],
            "notes": ["Passive checks: Detected HTTP 429 on /robots.txt; responses may come from a WAF/CDN rather than the origin server."],
        }

    with (
        patch("scanner.runner.collect_dns_recon", side_effect=fake_dns),
        patch("scanner.runner.collect_whois", side_effect=fake_whois),
        patch("scanner.runner.inspect_http_and_tls", side_effect=fake_http),
        patch("scanner.runner.check_common_ports", side_effect=fake_ports),
        patch("scanner.runner.run_passive_checks", side_effect=fake_passive),
        patch("scanner.runner.collect_email_auth", return_value={"email_auth_status": "skipped", "does_not_send_mail": False, "spf": {"status": "skipped"}, "dmarc": {"status": "skipped"}, "dkim": {"status": "skipped", "selectors_found": []}, "notes": [], "errors": []}),
        patch("scanner.runner.collect_caa", return_value={"caa_status": "skipped", "notes": [], "errors": []}),
        patch("scanner.runner.collect_hsts_preload", return_value={"hsts_preload_status": "skipped", "list_status": "unknown", "notes": [], "errors": []}),
        patch("scanner.runner.collect_breach_leak", return_value={"breach_leak_status": "skipped", "notes": [], "errors": []}),
    ):
        result = run_scan("example.com", authorized=True, save_to_db=False)

    assert recorded_timeouts["dns"] == (3.0, 5.0)
    assert recorded_timeouts["http"] == (5.0,)
    assert recorded_timeouts["passive"] == (5.0,)
    assert 2.0 <= recorded_timeouts["ports"][0] <= 3.0
    assert recorded_timeouts["ports"] == (PORT_TIMEOUT_SECONDS,)
    assert len(result["errors"]) == 3
    assert any("1.1.1.1, 8.8.8.8, 9.9.9.9" in note for note in result["errors"])
    assert any("HTTP/TLS:" in note and "WAF/CDN" in note for note in result["errors"])
    assert any("Passive checks:" in note and "WAF/CDN" in note for note in result["errors"])


def test_port_check_default_timeout_is_between_2_and_3_seconds() -> None:
    captured: list[float] = []

    def fake_create_connection(addr, timeout: float):
        captured.append(timeout)
        raise OSError("closed")

    with (
        patch("scanner.port_check.socket.getaddrinfo", return_value=[]),
        patch("scanner.port_check.socket.create_connection", side_effect=fake_create_connection),
    ):
        check_common_ports("example.com")

    assert captured
    assert all(2.0 <= t <= 3.0 for t in captured)
