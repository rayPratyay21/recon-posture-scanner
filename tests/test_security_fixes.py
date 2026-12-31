"""Unit tests covering SSRF guards, API auth/rate-limit/error-handling, CDN scoring, WHOIS executor, and timeouts."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import logging
import socket
import time
from unittest.mock import MagicMock, patch

import pytest

import app as app_module
import cli
import scanner
from scanner import InvalidTargetError, TIMEOUT_SECONDS, is_private_or_reserved_ip
from scanner.runner import run_scan
from scanner.scorer import _looks_like_waf_block, score_posture
from scanner.whois_recon import _WHOIS_EXECUTOR, collect_whois


def _mock_clean_collectors():
    dns_stub = {
        "records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []},
        "subdomains": [],
        "errors": [],
    }
    whois_stub = {"days_until_expiration": 180, "dnssec_status": "signed", "error": None}
    http_stub = {
        "reachable": True,
        "final_url": "https://example.com",
        "status_code": 200,
        "http_error": None,
        "headers": {
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        },
        "security_headers": {},
        "server_banners": {},
        "set_cookies": [],
        "html_snippet": "",
        "https_supported": True,
        "tls_version": "TLSv1.3",
        "cert_status": "valid",
        "cert_days_remaining": 180,
        "notes": [],
    }
    ports_stub = {"checked_ports": [80, 443], "open_ports": [], "errors": []}
    passive_stub = {
        "robots_txt": {"present": False, "status_code": 404, "disallow_count": 0},
        "security_txt": {
            "present": True,
            "status_code": 200,
            "path": "/.well-known/security.txt",
            "location": "well-known",
            "final_url": "https://example.com/.well-known/security.txt",
            "https": True,
            "content_type_ok": True,
            "status": "valid",
            "parsed": {
                "fields": {"contact": ["mailto:security@example.com"], "expires": "2027-06-01T00:00:00Z"},
                "signed": True,
                "errors": [],
                "warnings": [],
                "unknown_fields": [],
                "expires": {"value": "2027-06-01T00:00:00Z", "days_remaining": 180, "status": "valid"},
                "canonical_matches_url": None,
                "line_count": 2,
                "status": "valid",
            },
        },
        "exposed_paths": [],
        "mixed_content": [],
        "cookies": [],
        "notes": [],
    }
    return dns_stub, whois_stub, http_stub, ports_stub, passive_stub


def test_is_private_or_reserved_ip_and_export() -> None:
    assert "is_private_or_reserved_ip" in scanner.__all__

    for addr in (
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.50",
        "169.254.169.254",
        "0.0.0.0",
        "224.0.0.1",
        "240.0.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "::",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ):
        assert is_private_or_reserved_ip(addr) is True, addr

    for addr in ("93.184.216.34", "8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "not-an-ip"):
        assert is_private_or_reserved_ip(addr) is False, addr


def test_runner_blocks_private_targets_before_collectors() -> None:
    with patch("scanner.runner.collect_dns_recon") as mock_dns:
        for target in ("http://127.0.0.1", "http://169.254.169.254/latest/meta-data", "http://[::1]:8080"):
            with pytest.raises(InvalidTargetError):
                run_scan(target, authorized=True, save_to_db=False)
        mock_dns.assert_not_called()

    fake_addrinfo = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.30.40", 0))]
    with (
        patch("scanner.runner.socket.getaddrinfo", return_value=fake_addrinfo),
        patch("scanner.runner.collect_dns_recon") as mock_dns,
    ):
        with pytest.raises(InvalidTargetError):
            run_scan("internal.example.com", authorized=True, save_to_db=False)
        mock_dns.assert_not_called()


def test_runner_allow_private_permits_private_ip() -> None:
    dns_stub, whois_stub, http_stub, ports_stub, passive_stub = _mock_clean_collectors()
    with (
        patch("scanner.runner.collect_dns_recon", return_value=dns_stub),
        patch("scanner.runner.collect_whois", return_value=whois_stub),
        patch("scanner.runner.inspect_http_and_tls", return_value=http_stub),
        patch("scanner.runner.check_common_ports", return_value=ports_stub),
        patch("scanner.runner.run_passive_checks", return_value=passive_stub),
    ):
        result = run_scan("http://127.0.0.1", authorized=True, save_to_db=False, allow_private=True)

    assert result["hostname"] == "127.0.0.1"
    assert result["score"]["posture_score"] == 100


def test_cli_flags_allow_private_and_timeout() -> None:
    default_args = cli.build_parser().parse_args(["example.com"])
    assert default_args.timeout == TIMEOUT_SECONDS
    assert default_args.allow_private is False

    assert cli.main(["127.0.0.1", "--authorized", "--no-save"]) == 2

    with patch("cli.run_scan", return_value={"hostname": "127.0.0.1", "target": "https://127.0.0.1", "scanned_at": "now", "score": {"posture_score": 100, "grade": "A", "risk_level": "Low", "exposure_risk_score": 0, "findings_count": 0, "findings": []}, "dns": {}, "whois": {}, "open_ports": [], "tech_stack": [], "http_tls": {}}) as mock_run:
        rc = cli.main(["127.0.0.1", "--authorized", "--allow-private", "--timeout", "7.5", "--no-save", "--format", "json"])
    assert rc == 0
    mock_run.assert_called_once_with(
        raw_target="127.0.0.1",
        authorized=True,
        save_to_db=False,
        db_path=None,
        timeout=7.5,
        allow_private=True,
        skip_cve=False,
        skip_takeover_check=False,
        skip_email_auth=False,
        skip_caa=False,
        skip_hsts_preload=False,
        skip_breach_check=False,
        origin_discovery=False,
        skip_advisor=False,
        advisor_minimal=False,
    )


def test_api_key_auth_on_scan_and_delete(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("POSTURE_API_KEY", "secret-token")
    db_file = str(tmp_path / "api_auth.db")
    test_app = app_module.create_app(db_path=db_file)
    client = test_app.test_client()

    r_unauth_scan = client.post("/api/scan", json={"target": "example.com", "authorized": True})
    assert r_unauth_scan.status_code == 401

    r_wrong_scan = client.post(
        "/api/scan",
        headers={"X-API-Key": "wrong"},
        json={"target": "example.com", "authorized": True},
    )
    assert r_wrong_scan.status_code == 401

    r_unauth_del = client.delete("/api/scans/1")
    assert r_unauth_del.status_code == 401

    r_wrong_del = client.delete("/api/scans/1", headers={"X-API-Key": "wrong"})
    assert r_wrong_del.status_code == 401

    with patch("app.run_scan", return_value={"scan_id": 1, "hostname": "example.com"}) as mock_run:
        r_ok = client.post(
            "/api/scan",
            headers={"X-API-Key": "secret-token"},
            json={"target": "example.com", "authorized": True},
        )
    assert r_ok.status_code == 200
    assert mock_run.called

    r_del_ok = client.delete("/api/scans/999", headers={"X-API-Key": "secret-token"})
    assert r_del_ok.status_code == 404


def test_api_scan_rate_limit(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("POSTURE_API_KEY", raising=False)
    test_app = app_module.create_app(db_path=str(tmp_path / "ratelimit.db"))
    client = test_app.test_client()

    current_time = [1000.0]
    monkeypatch.setattr(app_module.time, "monotonic", lambda: current_time[0])

    with patch("app.run_scan", return_value={"scan_id": 1, "hostname": "example.com"}) as mock_run:
        for _ in range(10):
            resp = client.post(
                "/api/scan",
                environ_base={"REMOTE_ADDR": "203.0.113.5"},
                json={"target": "example.com", "authorized": True},
            )
            assert resp.status_code == 200

        blocked = client.post(
            "/api/scan",
            environ_base={"REMOTE_ADDR": "203.0.113.5"},
            json={"target": "example.com", "authorized": True},
        )
        assert blocked.status_code == 429
        assert "Rate limit" in blocked.get_json()["error"]
        assert mock_run.call_count == 10

        other_ip = client.post(
            "/api/scan",
            environ_base={"REMOTE_ADDR": "203.0.113.6"},
            json={"target": "example.com", "authorized": True},
        )
        assert other_ip.status_code == 200

        current_time[0] += 61.0
        after_window = client.post(
            "/api/scan",
            environ_base={"REMOTE_ADDR": "203.0.113.5"},
            json={"target": "example.com", "authorized": True},
        )
        assert after_window.status_code == 200


def test_api_scan_hides_internal_errors_and_uses_timeout_env(tmp_path, monkeypatch, caplog) -> None:
    monkeypatch.delenv("POSTURE_API_KEY", raising=False)
    monkeypatch.setenv("POSTURE_SCAN_TIMEOUT", "11.5")
    test_app = app_module.create_app(db_path=str(tmp_path / "err_timeout.db"))
    client = test_app.test_client()

    with patch("app.run_scan", side_effect=RuntimeError("secret internal stack detail")) as mock_run:
        with caplog.at_level(logging.ERROR):
            resp = client.post("/api/scan", json={"target": "example.com", "authorized": True})

    assert resp.status_code == 500
    body = resp.get_json()
    assert body == {"error": "Scan failed due to an internal error. Check server logs for details."}
    assert "secret internal stack detail" not in body["error"]
    assert "secret internal stack detail" in caplog.text
    assert mock_run.call_args.kwargs["timeout"] == 11.5


def test_startup_safety_warning(caplog) -> None:
    with caplog.at_level(logging.WARNING):
        app_module._warn_if_exposed_without_auth("127.0.0.1", None)
        app_module._warn_if_exposed_without_auth("localhost", None)
        app_module._warn_if_exposed_without_auth("::1", None)
        app_module._warn_if_exposed_without_auth("0.0.0.0", "configured-key")
    assert caplog.records == []

    with caplog.at_level(logging.WARNING):
        app_module._warn_if_exposed_without_auth("0.0.0.0", None)
    assert len(caplog.records) == 1
    assert "no authentication" in caplog.records[0].message


def test_cdn_waf_aware_scoring() -> None:
    assert _looks_like_waf_block({"tls_error": "SSLError: sslv3 alert handshake failure"}) is True
    assert _looks_like_waf_block({"http_error": "Connection reset by peer"}) is True
    assert _looks_like_waf_block({"status_code": 403}) is True
    assert _looks_like_waf_block({"status_code": 200, "tls_error": "Connection refused"}) is False

    blocked_cdn_scan = {
        "http_tls": {
            "reachable": True,
            "https_supported": False,
            "status_code": 403,
            "tls_error": "SSLError: sslv3 alert handshake failure",
            "headers": {
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin",
            },
        },
        "whois": {"days_until_expiration": 180, "dnssec_status": "signed"},
        "tech_stack": [{"name": "Cloudflare", "category": "CDN/WAF", "version": None}],
        "passive_checks": {"cookies": [], "exposed_paths": []},
        "open_ports": [
            {"port": 22, "service": "SSH", "state": "open"},
            {"port": 3306, "service": "MySQL", "state": "open"},
        ],
    }
    scored_blocked = score_posture(blocked_cdn_scan)
    assert scored_blocked["cdn_waf_detected"] is True
    rules = {f["rule_id"]: f for f in scored_blocked["findings"]}
    assert "TLS_UNREACHABLE_BEHIND_CDN" in rules
    assert "TLS_NO_HTTPS" not in rules
    assert rules["TLS_UNREACHABLE_BEHIND_CDN"]["severity"] == "Info"
    assert rules["TLS_UNREACHABLE_BEHIND_CDN"]["points_deducted"] == 2
    assert "PORT_SCAN_UNRELIABLE_BEHIND_CDN" in rules
    assert "PORT_SENSITIVE_22" not in rules
    assert "PORT_SENSITIVE_3306" not in rules
    assert rules["PORT_SCAN_UNRELIABLE_BEHIND_CDN"]["severity"] == "Info"
    assert rules["PORT_SCAN_UNRELIABLE_BEHIND_CDN"]["points_deducted"] == 1
    assert scored_blocked["posture_score"] == 97

    # Normal CDN response without block signature must still penalize open sensitive ports at full severity
    normal_cdn_scan = {
        **blocked_cdn_scan,
        "http_tls": {
            "reachable": True,
            "https_supported": True,
            "tls_version": "TLSv1.3",
            "cert_status": "valid",
            "cert_days_remaining": 180,
            "status_code": 200,
            "headers": {
                "Strict-Transport-Security": "max-age=31536000",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin",
            },
        },
    }
    scored_normal = score_posture(normal_cdn_scan)
    assert scored_normal["cdn_waf_detected"] is True
    normal_rules = {f["rule_id"] for f in scored_normal["findings"]}
    assert normal_rules == {"PORT_SENSITIVE_22", "PORT_SENSITIVE_3306"}
    assert scored_normal["posture_score"] == 80


def test_whois_reuses_bounded_module_executor() -> None:
    assert isinstance(_WHOIS_EXECUTOR, ThreadPoolExecutor)
    assert _WHOIS_EXECUTOR._max_workers == 2
    assert _WHOIS_EXECUTOR._thread_name_prefix == "whois-worker"

    def slow_whois(domain: str):
        time.sleep(0.15)
        return {"registrar": "Example"}

    with (
        patch("scanner.whois_recon._check_dnssec_via_dns", return_value="signed"),
        patch("scanner.whois_recon.whois.whois", side_effect=slow_whois),
    ):
        res1 = collect_whois("example.com", timeout=0.02)
        res2 = collect_whois("example.org", timeout=0.5)

    assert "timed out" in (res1["error"] or "")
    assert res2["registrar"] == "Example"
    assert _WHOIS_EXECUTOR._shutdown is False
