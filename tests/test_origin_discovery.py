"""Unit tests for passive origin-exposure discovery, guardrails, scoring, caching, and UI."""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, timezone
import json
import logging
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import dns.exception
import dns.resolver
import pytest
import requests

import app as app_module
import cli
from scanner.ai_advisor import _SYSTEM_INSTRUCTION as ADVISOR_SYS_INSTRUCTION, build_advisor_scan_payload
from scanner.assistant import ALLOWED_ASSISTANT_ACTIONS, _SYSTEM_INSTRUCTION as ASSISTANT_SYS_INSTRUCTION, build_assistant_scan_payload
from scanner.db import get_cached_origin_source, get_scan, init_db, save_scan
from scanner.origin_discovery import (
    CLOUDFLARE_CACHE_KEY,
    CLOUDFLARE_IPV4_URL,
    CLOUDFLARE_IPV6_URL,
    ORIGIN_USER_AGENT,
    SECURITYTRAILS_HISTORY_URL,
    UNVERIFIED_CANDIDATE_CAVEAT,
    collect_origin_discovery,
)
from scanner.runner import render_markdown_report, run_scan
from scanner.scorer import score_posture

ROOT_DIR = Path(__file__).resolve().parent.parent
WEB_DIR = ROOT_DIR / "web"


def _mock_http_resp(status_code: int, *, text: str = "", payload: object = None) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = text
    resp.json.return_value = payload
    return resp


def _cloudflare_http_side_effect(v4: str = "104.16.0.0/13\n173.245.48.0/20\n", v6: str = "2606:4700::/32\n"):
    def _handler(url: str, **kwargs):
        assert (kwargs.get("headers") or {}).get("User-Agent") == ORIGIN_USER_AGENT
        if url == CLOUDFLARE_IPV4_URL:
            return _mock_http_resp(200, text=v4)
        if url == CLOUDFLARE_IPV6_URL:
            return _mock_http_resp(200, text=v6)
        raise AssertionError(f"Unexpected HTTP call: {url}")

    return _handler


def _make_dns_resolver(mapping: dict[tuple[str, str], list[str] | Exception]):
    def _create_resolver(*args, **kwargs):
        res = MagicMock()

        def _resolve(qname, rdtype):
            key = (str(qname).rstrip(".").lower(), str(rdtype).upper())
            val = mapping.get(key)
            if isinstance(val, Exception):
                raise val
            if not val:
                raise dns.resolver.NXDOMAIN()
            out = []
            for item in val:
                if key[1] == "PTR":
                    out.append(SimpleNamespace(target=item, to_text=lambda i=item: i))
                else:
                    out.append(SimpleNamespace(address=item, to_text=lambda i=item: i))
            return out

        res.resolve.side_effect = _resolve
        return res

    return _create_resolver


def _clean_baseline_for_origin(*, cdn_name: str | None = "Cloudflare") -> dict:
    tech = [{"name": cdn_name, "category": "CDN/WAF", "version": None, "evidence": "Header"}] if cdn_name else []
    return {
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
        "whois": {"days_until_expiration": 180, "dnssec_status": "signed", "error": None},
        "tech_stack": tech,
        "passive_checks": {"cookies": [], "exposed_paths": []},
        "open_ports": [],
    }


@contextmanager
def _mock_runner_deps(*, cdn_name: str | None = "Cloudflare", dns_subdomains: list[str] | None = None, mx_records: list[str] | None = None, spf_record: str | None = None):
    headers = {
        "Strict-Transport-Security": "max-age=31536000",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
    }
    if cdn_name == "Cloudflare":
        headers["Server"] = "cloudflare"
        headers["CF-RAY"] = "abc123"
    elif cdn_name == "Fastly":
        headers["Fastly-Debug-Digest"] = "xyz"

    spf_obj = (
        {"status": "ok", "records": [spf_record], "record": spf_record, "all_qualifier": "-", "dns_lookup_count": 0}
        if spf_record
        else {"status": "skipped"}
    )
    with ExitStack() as stack:
        for target, val in (
            ("scanner.runner.collect_dns_recon", {"records": {"A": ["104.16.1.1"], "AAAA": [], "MX": mx_records or [], "NS": [], "TXT": [], "CNAME": []}, "subdomains": dns_subdomains or [], "errors": []}),
            ("scanner.runner.collect_whois", {"days_until_expiration": 180, "dnssec_status": "signed", "error": None}),
            ("scanner.runner.inspect_http_and_tls", {"reachable": True, "https_supported": True, "tls_version": "TLSv1.3", "cert_status": "valid", "cert_days_remaining": 180, "status_code": 200, "http_redirects_to_https": True, "headers": headers, "security_headers": {}, "server_banners": {}, "set_cookies": [], "html_snippet": "", "notes": []}),
            ("scanner.runner.check_common_ports", {"checked_ports": [443], "open_ports": [], "errors": []}),
            ("scanner.runner.run_passive_checks", {"cookies": [], "exposed_paths": [], "notes": []}),
            ("scanner.runner.lookup_cves_for_tech_stack", {"cve_lookup_status": "ok", "matches": [], "notes": [], "errors": []}),
            ("scanner.runner.check_subdomain_takeovers", {"takeover_check_status": "skipped_no_subdomains", "checked_count": 0, "candidates": [], "notes": [], "errors": []}),
            ("scanner.runner.collect_email_auth", {"email_auth_status": "ok", "does_not_send_mail": False, "mx_records": mx_records or [], "spf": spf_obj, "dmarc": {"status": "skipped"}, "dkim": {"status": "skipped", "selectors_found": []}, "notes": [], "errors": []}),
            ("scanner.runner.collect_caa", {"caa_status": "skipped", "notes": [], "errors": []}),
            ("scanner.runner.collect_hsts_preload", {"hsts_preload_status": "skipped", "list_status": "unknown", "notes": [], "errors": []}),
            ("scanner.runner.collect_breach_leak", {"breach_leak_status": "skipped", "notes": [], "errors": []}),
        ):
            stack.enter_context(patch(target, return_value=val))
        yield


def test_no_cdn_detected_returns_not_applicable_and_makes_no_lookups(tmp_path) -> None:
    with (
        patch("scanner.origin_discovery.requests.get") as mock_get,
        patch("scanner.origin_discovery.create_public_resolver") as mock_dns,
    ):
        res = collect_origin_discovery(
            "example.com",
            tech_stack=[{"name": "Nginx", "category": "Web Server", "version": "1.22.1"}],
            origin_discovery=True,
            db_path=str(tmp_path / "nocdn.db"),
        )

    mock_get.assert_not_called()
    mock_dns.assert_not_called()
    assert res["origin_discovery_status"] == "not_applicable"
    assert res["candidates"] == []

    scored = score_posture({**_clean_baseline_for_origin(cdn_name=None), "origin_discovery": res})
    assert [f["rule_id"] for f in scored["findings"]] == ["ORIGIN_NOT_APPLICABLE"]
    assert scored["findings"][0]["points_deducted"] == 0
    assert scored["posture_score"] == 100


def test_direct_subdomain_outside_cloudflare_ranges_produces_single_source_candidate(tmp_path) -> None:
    dns_map = {
        ("direct.example.com", "A"): ["93.184.216.42"],
        ("42.216.184.93.in-addr.arpa", "PTR"): ["origin-host.example.net."],
    }
    with (
        patch("scanner.origin_discovery.requests.get", side_effect=_cloudflare_http_side_effect()),
        patch("scanner.origin_discovery.create_public_resolver", side_effect=_make_dns_resolver(dns_map)),
    ):
        res = collect_origin_discovery(
            "www.example.com",
            apex_domain="example.com",
            tech_stack=[{"name": "Cloudflare", "category": "CDN/WAF"}],
            dns_result={"records": {}, "subdomains": ["www.example.com"]},
            email_auth_result={"mx_records": [], "spf": {"records": []}},
            origin_discovery=True,
            db_path=str(tmp_path / "direct.db"),
        )

    assert len(res["candidates"]) == 1
    cand = res["candidates"][0]
    assert cand["ip"] == "93.184.216.42"
    assert cand["confidence"] == "single_source"
    assert cand["sources"] == ["unproxied_dns"]
    assert cand["hostnames"] == ["direct.example.com"]
    assert cand["ptr"] == "origin-host.example.net"
    assert cand["verified"] is False

    scored = score_posture({**_clean_baseline_for_origin(), "origin_discovery": res})
    rules = {f["rule_id"]: f for f in scored["findings"]}
    assert "ORIGIN_IP_POSSIBLE" in rules
    assert rules["ORIGIN_IP_POSSIBLE"]["severity"] == "Low"
    assert rules["ORIGIN_IP_POSSIBLE"]["points_deducted"] == 2
    assert UNVERIFIED_CANDIDATE_CAVEAT in rules["ORIGIN_IP_POSSIBLE"]["evidence"]
    assert "direct.example.com" in rules["ORIGIN_IP_POSSIBLE"]["evidence"]
    assert "93.184.216.42" in rules["ORIGIN_IP_POSSIBLE"]["evidence"]


def test_same_ip_in_a_record_and_spf_is_corroborated_origin_ip_exposed(tmp_path) -> None:
    dns_map = {
        ("direct.example.com", "A"): ["45.33.32.77"],
        ("77.32.33.45.in-addr.arpa", "PTR"): ["web01.example.com."],
    }
    with (
        patch("scanner.origin_discovery.requests.get", side_effect=_cloudflare_http_side_effect()),
        patch("scanner.origin_discovery.create_public_resolver", side_effect=_make_dns_resolver(dns_map)),
    ):
        res = collect_origin_discovery(
            "example.com",
            tech_stack=[{"name": "Cloudflare", "category": "CDN/WAF"}],
            dns_result={"records": {}, "subdomains": []},
            email_auth_result={"mx_records": [], "spf": {"records": ["v=spf1 ip4:45.33.32.77 -all"]}},
            origin_discovery=True,
            db_path=str(tmp_path / "corroborated.db"),
        )

    assert len(res["candidates"]) == 1
    cand = res["candidates"][0]
    assert cand["ip"] == "45.33.32.77"
    assert cand["confidence"] == "corroborated"
    assert cand["sources"] == ["mail_infra", "unproxied_dns"]
    assert "direct.example.com" in cand["hostnames"]
    assert "spf:example.com" in cand["hostnames"]

    scored = score_posture({**_clean_baseline_for_origin(), "origin_discovery": res})
    rules = {f["rule_id"]: f for f in scored["findings"]}
    assert "ORIGIN_IP_EXPOSED" in rules
    assert rules["ORIGIN_IP_EXPOSED"]["severity"] == "Medium"
    assert rules["ORIGIN_IP_EXPOSED"]["points_deducted"] == 5
    assert UNVERIFIED_CANDIDATE_CAVEAT in rules["ORIGIN_IP_EXPOSED"]["evidence"]
    assert "authenticated origin pulls" in rules["ORIGIN_IP_EXPOSED"]["remediation"].lower()


def test_cloudflare_range_ips_are_never_reported(tmp_path) -> None:
    dns_map = {
        ("direct.example.com", "A"): ["104.16.5.10"],
        ("api.example.com", "AAAA"): ["2606:4700::1234"],
    }
    with (
        patch("scanner.origin_discovery.requests.get", side_effect=_cloudflare_http_side_effect()),
        patch("scanner.origin_discovery.create_public_resolver", side_effect=_make_dns_resolver(dns_map)),
    ):
        res = collect_origin_discovery(
            "example.com",
            tech_stack=[{"name": "Cloudflare", "category": "CDN/WAF"}],
            dns_result={"records": {}, "subdomains": []},
            email_auth_result={"mx_records": [], "spf": {"records": ["v=spf1 ip4:173.245.48.10 -all"]}},
            origin_discovery=True,
            db_path=str(tmp_path / "cf_filtered.db"),
        )

    assert res["candidates"] == []


def test_private_ips_are_dropped_and_counted_never_listed(tmp_path) -> None:
    private_ips = ["127.0.0.1", "10.20.30.40", "192.168.1.50", "169.254.169.254"]
    dns_map = {
        ("dev.example.com", "A"): ["127.0.0.1", "10.20.30.40"],
        ("mail.example.com", "A"): ["192.168.1.50", "93.184.216.88"],
    }
    with (
        patch("scanner.origin_discovery.requests.get", side_effect=_cloudflare_http_side_effect()),
        patch("scanner.origin_discovery.create_public_resolver", side_effect=_make_dns_resolver(dns_map)),
    ):
        res = collect_origin_discovery(
            "example.com",
            tech_stack=[{"name": "Cloudflare", "category": "CDN/WAF"}],
            dns_result={"records": {}, "subdomains": []},
            email_auth_result={"mx_records": [], "spf": {"records": ["v=spf1 ip4:169.254.169.254 -all"]}},
            origin_discovery=True,
            db_path=str(tmp_path / "private_drop.db"),
        )

    assert res["dropped_private_count"] == 4
    assert [c["ip"] for c in res["candidates"]] == ["93.184.216.88"]
    serialized = json.dumps(res)
    for priv in private_ips:
        assert priv not in serialized


def test_hosted_mail_mx_hosts_are_ignored(tmp_path) -> None:
    queried_hosts: list[str] = []

    def tracking_resolver(*args, **kwargs):
        res = MagicMock()

        def _resolve(qname, rdtype):
            host = str(qname).rstrip(".").lower()
            queried_hosts.append(host)
            if host == "mx-custom.example.com" and str(rdtype).upper() == "A":
                return [SimpleNamespace(address="93.184.216.77", to_text=lambda: "93.184.216.77")]
            raise dns.resolver.NXDOMAIN()

        res.resolve.side_effect = _resolve
        return res

    with (
        patch("scanner.origin_discovery.requests.get", side_effect=_cloudflare_http_side_effect()),
        patch("scanner.origin_discovery.create_public_resolver", side_effect=tracking_resolver),
    ):
        res = collect_origin_discovery(
            "example.com",
            tech_stack=[{"name": "Cloudflare", "category": "CDN/WAF"}],
            dns_result={"records": {}, "subdomains": []},
            email_auth_result={
                "mx_records": [
                    "10 aspmx.l.google.com.",
                    "20 example-com.mail.protection.outlook.com.",
                    "30 mx.zoho.com.",
                    "40 mx-custom.example.com.",
                ],
                "spf": {"records": []},
            },
            origin_discovery=True,
            db_path=str(tmp_path / "hosted_mx.db"),
        )

    assert "aspmx.l.google.com" not in queried_hosts
    assert "example-com.mail.protection.outlook.com" not in queried_hosts
    assert "mx.zoho.com" not in queried_hosts
    assert "mx-custom.example.com" in queried_hosts
    assert sorted(res["sources"]["mail_infra"]["ignored_hosted_mx"]) == [
        "aspmx.l.google.com",
        "example-com.mail.protection.outlook.com",
        "mx.zoho.com",
    ]
    assert [c["ip"] for c in res["candidates"]] == ["93.184.216.77"]


def test_non_cloudflare_cdn_returns_cdn_ranges_unavailable_and_no_exposure_findings(tmp_path) -> None:
    with (
        patch("scanner.origin_discovery.requests.get") as mock_get,
        patch("scanner.origin_discovery.create_public_resolver") as mock_dns,
    ):
        res = collect_origin_discovery(
            "example.com",
            tech_stack=[{"name": "Fastly", "category": "CDN/WAF"}],
            origin_discovery=True,
            db_path=str(tmp_path / "fastly.db"),
        )

    mock_get.assert_not_called()
    mock_dns.assert_not_called()
    assert res["origin_discovery_status"] == "cdn_ranges_unavailable"
    assert res["sources"]["cdn_ranges"]["status"] == "cdn_ranges_unavailable"
    assert res["candidates"] == []

    scored = score_posture({**_clean_baseline_for_origin(cdn_name="Fastly"), "origin_discovery": res})
    assert not any(f["rule_id"].startswith("ORIGIN_IP_") for f in scored["findings"])
    assert all(f["points_deducted"] == 0 for f in scored["findings"])


def test_no_securitytrails_key_sets_skipped_no_key_with_no_request(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("SECURITYTRAILS_API_KEY", raising=False)
    called_urls: list[str] = []

    def fake_get(url: str, **kwargs):
        called_urls.append(url)
        return _cloudflare_http_side_effect()(url, **kwargs)

    with (
        patch("scanner.origin_discovery.requests.get", side_effect=fake_get),
        patch("scanner.origin_discovery.create_public_resolver", side_effect=_make_dns_resolver({})),
    ):
        res = collect_origin_discovery(
            "example.com",
            tech_stack=[{"name": "Cloudflare", "category": "CDN/WAF"}],
            dns_result={"records": {}, "subdomains": []},
            email_auth_result={"mx_records": [], "spf": {"records": []}},
            origin_discovery=True,
            db_path=str(tmp_path / "st_nokey.db"),
        )

    assert res["sources"]["historical_dns"]["status"] == "skipped_no_key"
    assert not any("securitytrails.com" in u for u in called_urls)


def test_historical_ips_trigger_origin_ip_historical_with_first_and_last_seen(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SECURITYTRAILS_API_KEY", "dummy-st-key")
    st_headers_seen: list[dict] = []

    def fake_get(url: str, **kwargs):
        if url in (CLOUDFLARE_IPV4_URL, CLOUDFLARE_IPV6_URL):
            return _cloudflare_http_side_effect()(url, **kwargs)
        if url == SECURITYTRAILS_HISTORY_URL.format(hostname="example.com"):
            st_headers_seen.append(dict(kwargs.get("headers") or {}))
            return _mock_http_resp(
                200,
                payload={
                    "endpoint": "/v1/history/example.com/dns/a",
                    "type": "a/ipv4",
                    "pages": 1,
                    "records": [
                        {
                            "first_seen": "2019-03-01",
                            "last_seen": "2022-11-15",
                            "values": [{"ip": "45.33.32.200", "ip_count": 1}, {"ip": "104.16.10.10", "ip_count": 1}],
                        }
                    ],
                },
            )
        raise AssertionError(f"Unexpected URL: {url}")

    with (
        patch("scanner.origin_discovery.requests.get", side_effect=fake_get),
        patch("scanner.origin_discovery.create_public_resolver", side_effect=_make_dns_resolver({})),
    ):
        res = collect_origin_discovery(
            "example.com",
            tech_stack=[{"name": "Cloudflare", "category": "CDN/WAF"}],
            dns_result={"records": {}, "subdomains": []},
            email_auth_result={"mx_records": [], "spf": {"records": []}},
            origin_discovery=True,
            db_path=str(tmp_path / "historical.db"),
        )

    assert len(st_headers_seen) == 1
    assert st_headers_seen[0]["APIKEY"] == "dummy-st-key"
    assert st_headers_seen[0]["User-Agent"] == ORIGIN_USER_AGENT
    assert len(res["candidates"]) == 1
    cand = res["candidates"][0]
    assert cand["ip"] == "45.33.32.200"
    assert cand["sources"] == ["historical_dns"]
    assert cand["first_seen"] == "2019-03-01"
    assert cand["last_seen"] == "2022-11-15"

    scored = score_posture({**_clean_baseline_for_origin(), "origin_discovery": res})
    rules = {f["rule_id"]: f for f in scored["findings"]}
    assert "ORIGIN_IP_HISTORICAL" in rules
    hist_f = rules["ORIGIN_IP_HISTORICAL"]
    assert hist_f["severity"] == "Low"
    assert hist_f["points_deducted"] == 2
    assert "2019-03-01" in hist_f["evidence"]
    assert "2022-11-15" in hist_f["evidence"]
    assert UNVERIFIED_CANDIDATE_CAVEAT in hist_f["evidence"]


def test_source_429_or_timeout_isolates_failure_and_keeps_other_sources(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SECURITYTRAILS_API_KEY", "dummy-st-key")

    def fake_get(url: str, **kwargs):
        if url in (CLOUDFLARE_IPV4_URL, CLOUDFLARE_IPV6_URL):
            raise requests.Timeout("cloudflare timeout")
        if url == SECURITYTRAILS_HISTORY_URL.format(hostname="example.com"):
            return _mock_http_resp(429, payload={"message": "quota exceeded"})
        raise AssertionError(f"Unexpected URL: {url}")

    dns_map = {
        ("direct.example.com", "A"): ["45.33.32.55"],
    }
    with (
        patch("scanner.origin_discovery.requests.get", side_effect=fake_get),
        patch("scanner.origin_discovery.create_public_resolver", side_effect=_make_dns_resolver(dns_map)),
    ):
        res = collect_origin_discovery(
            "example.com",
            tech_stack=[{"name": "Cloudflare", "category": "CDN/WAF"}],
            dns_result={"records": {}, "subdomains": []},
            email_auth_result={"mx_records": [], "spf": {"records": []}},
            origin_discovery=True,
            db_path=str(tmp_path / "isolated.db"),
        )

    assert res["sources"]["cdn_ranges"]["status"] == "fallback_snapshot"
    assert res["sources"]["historical_dns"]["status"] == "rate_limited"
    assert res["sources"]["unproxied_dns"]["status"] == "ok"
    assert [c["ip"] for c in res["candidates"]] == ["45.33.32.55"]

    scored = score_posture({**_clean_baseline_for_origin(), "origin_discovery": res})
    rules = {f["rule_id"]: f for f in scored["findings"]}
    assert "ORIGIN_IP_POSSIBLE" in rules
    assert "ORIGIN_DISCOVERY_INCOMPLETE" in rules


def test_no_socket_connect_or_http_request_to_candidate_ips(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SECURITYTRAILS_API_KEY", "dummy-st-key")
    candidate_ips = {"93.184.216.66", "45.33.32.66"}

    def guarded_get(url: str, **kwargs):
        for ip in candidate_ips:
            assert ip not in url, f"Attempted HTTP request to candidate IP {ip}"
        if url in (CLOUDFLARE_IPV4_URL, CLOUDFLARE_IPV6_URL):
            return _cloudflare_http_side_effect()(url, **kwargs)
        if url == SECURITYTRAILS_HISTORY_URL.format(hostname="example.com"):
            return _mock_http_resp(
                200,
                payload={"records": [{"first_seen": "2021-01-01", "last_seen": "2022-01-01", "values": [{"ip": "45.33.32.66"}]}]},
            )
        raise AssertionError(f"Unexpected requests.get URL: {url}")

    def fail_connect(self, address):
        host = address[0] if isinstance(address, tuple) and address else str(address)
        raise AssertionError(f"socket.connect unexpectedly called for {host}")

    def fail_create_conn(address, *args, **kwargs):
        raise AssertionError(f"socket.create_connection unexpectedly called for {address}")

    dns_map = {
        ("direct.example.com", "A"): ["93.184.216.66"],
        ("66.216.184.93.in-addr.arpa", "PTR"): ["host.example.com."],
    }

    with (
        patch("socket.socket.connect", side_effect=fail_connect),
        patch("socket.create_connection", side_effect=fail_create_conn),
        patch("scanner.origin_discovery.requests.get", side_effect=guarded_get),
        patch("scanner.origin_discovery.create_public_resolver", side_effect=_make_dns_resolver(dns_map)),
    ):
        res = collect_origin_discovery(
            "example.com",
            tech_stack=[{"name": "Cloudflare", "category": "CDN/WAF"}],
            dns_result={"records": {}, "subdomains": []},
            email_auth_result={"mx_records": [], "spf": {"records": []}},
            origin_discovery=True,
            db_path=str(tmp_path / "noconnect.db"),
        )

    assert {c["ip"] for c in res["candidates"]} == candidate_ips


def test_candidate_ips_are_never_passed_to_other_collectors(tmp_path) -> None:
    candidate_ip = "93.184.216.99"
    dns_map = {("direct.example.com", "A"): [candidate_ip]}

    with (
        _mock_runner_deps(cdn_name="Cloudflare"),
        patch("scanner.runner.check_common_ports", return_value={"checked_ports": [443], "open_ports": [], "errors": []}) as mock_ports,
        patch("scanner.runner.inspect_http_and_tls", return_value={"reachable": True, "https_supported": True, "tls_version": "TLSv1.3", "cert_status": "valid", "cert_days_remaining": 180, "status_code": 200, "http_redirects_to_https": True, "headers": {"Server": "cloudflare", "CF-RAY": "1"}, "security_headers": {}, "server_banners": {}, "set_cookies": [], "html_snippet": "", "notes": []}) as mock_http,
        patch("scanner.runner.lookup_cves_for_tech_stack", return_value={"cve_lookup_status": "ok", "matches": [], "notes": [], "errors": []}) as mock_cve,
        patch("scanner.origin_discovery.requests.get", side_effect=_cloudflare_http_side_effect()),
        patch("scanner.origin_discovery.create_public_resolver", side_effect=_make_dns_resolver(dns_map)),
    ):
        res = run_scan("example.com", authorized=True, origin_discovery=True, save_to_db=False, db_path=str(tmp_path / "isolated_collectors.db"))

    assert [c["ip"] for c in res["origin_discovery"]["candidates"]] == [candidate_ip]
    assert mock_ports.call_count == 1
    assert candidate_ip not in repr(mock_ports.call_args)
    assert mock_http.call_count == 1
    assert candidate_ip not in repr(mock_http.call_args)
    assert mock_cve.call_count == 1
    assert candidate_ip not in repr(mock_cve.call_args)


def test_securitytrails_api_key_never_appears_in_output_logs_or_exports(tmp_path, monkeypatch, caplog) -> None:
    st_sentinel = "ST-SENTINEL-SECRET-KEY-555666"
    monkeypatch.setenv("SECURITYTRAILS_API_KEY", st_sentinel)

    def fake_get(url: str, **kwargs):
        if url in (CLOUDFLARE_IPV4_URL, CLOUDFLARE_IPV6_URL):
            return _cloudflare_http_side_effect()(url, **kwargs)
        raise RuntimeError(f"SecurityTrails error echoing {st_sentinel}")

    db_file = str(tmp_path / "st_secret.db")
    with (
        caplog.at_level(logging.DEBUG),
        _mock_runner_deps(cdn_name="Cloudflare"),
        patch("scanner.origin_discovery.requests.get", side_effect=fake_get),
        patch("scanner.origin_discovery.create_public_resolver", side_effect=_make_dns_resolver({})),
    ):
        res = run_scan("example.com", authorized=True, origin_discovery=True, save_to_db=True, db_path=db_file)

    assert st_sentinel not in caplog.text
    assert st_sentinel not in json.dumps(res)

    monkeypatch.delenv("POSTURE_API_KEY", raising=False)
    test_app = app_module.create_app(db_path=db_file)
    client = test_app.test_client()
    export_resp = client.get(f"/api/scans/{res['scan_id']}/export?format=json")
    assert export_resp.status_code == 200
    assert st_sentinel not in export_resp.get_data(as_text=True)


def test_hostile_origin_hostname_renders_as_text_and_ips_render_with_no_links() -> None:
    if shutil.which("node") is None:
        pytest.skip("Node.js not installed")

    app_js_path = (WEB_DIR / "app.js").as_posix()
    index_html_path = (WEB_DIR / "index.html").as_posix()

    node_script = r"""
const fs = require("node:fs");
const assert = require("node:assert/strict");

const html = fs.readFileSync(process.env.INDEX_HTML_PATH, "utf8");
const appJs = fs.readFileSync(process.env.APP_JS_PATH, "utf8");

class FakeClassList {
  constructor() { this.set = new Set(); }
  add(...names) { names.forEach((n) => this.set.add(n)); }
  remove(...names) { names.forEach((n) => this.set.delete(n)); }
  toggle(name, force) {
    if (force === undefined) {
      if (this.set.has(name)) { this.set.delete(name); return false; }
      this.set.add(name); return true;
    }
    if (force) this.set.add(name); else this.set.delete(name);
    return Boolean(force);
  }
  contains(name) { return this.set.has(name); }
}

class FakeElement {
  constructor(tagName = "div", id = "") {
    this.tagName = tagName.toUpperCase();
    this.id = id;
    this.children = [];
    this.childNodes = [];
    this.attributes = {};
    this.dataset = {};
    this.style = {};
    this.listeners = {};
    this.classList = new FakeClassList();
    this._textContent = "";
    this._innerHTML = "";
    this.value = "";
    this.checked = false;
    this.disabled = false;
    this.href = "";
    this.options = [];
    this.parentNode = null;
  }
  set className(val) { this.classList.set = new Set(String(val || "").split(/\s+/).filter(Boolean)); }
  get className() { return Array.from(this.classList.set).join(" "); }
  set textContent(val) { this._textContent = String(val ?? ""); this._innerHTML = ""; this.children = []; this.childNodes = []; }
  get textContent() { return this.childNodes.length > 0 ? this.childNodes.map((c) => c.textContent).join("") : this._textContent; }
  set innerHTML(val) { this._innerHTML = String(val ?? ""); this.children = []; this.childNodes = []; }
  get innerHTML() { return this._innerHTML; }
  appendChild(child) {
    child.parentNode = this;
    this.childNodes.push(child);
    this.children.push(child);
    if (this.tagName === "SELECT" && child.tagName === "OPTION") this.options.push(child);
    return child;
  }
  replaceChildren(...nodes) {
    this._innerHTML = ""; this._textContent = ""; this.children = []; this.childNodes = []; this.options = [];
    for (const node of nodes) {
      if (node.tagName === "FRAGMENT") for (const ch of node.children) this.appendChild(ch);
      else this.appendChild(node);
    }
  }
  setAttribute(k, v) { this.attributes[String(k).toLowerCase()] = String(v); }
  getAttribute(k) { return this.attributes[String(k).toLowerCase()] ?? null; }
  addEventListener(type, fn) { this.listeners[type] = this.listeners[type] || []; this.listeners[type].push(fn); }
  async dispatch(type, eventObj = {}) {
    const evt = { preventDefault() {}, stopPropagation() {}, target: this, ...eventObj };
    for (const fn of this.listeners[type] || []) await fn(evt);
  }
  querySelector(sel) { return sel === ".btn-label" ? new FakeElement("span") : null; }
  closest() { return null; }
  focus() {}
  scrollIntoView() {}
  remove() {}
}

const byId = new Map();
for (const match of html.matchAll(/<([a-zA-Z0-9]+)[^>]*\bid="([^"]+)"[^>]*>/g)) {
  const el = new FakeElement(match[1], match[2]);
  if (/class="[^"]*\bhidden\b/.test(match[0])) el.classList.add("hidden");
  byId.set(match[2], el);
}
global.window = { matchMedia: () => ({ matches: false, addEventListener() {} }), location: { href: "" } };
global.document = {
  getElementById(id) { if (!byId.has(id)) byId.set(id, new FakeElement("div", id)); return byId.get(id); },
  createElement(tag) { return new FakeElement(tag); },
  createDocumentFragment() { return new FakeElement("fragment"); },
  querySelectorAll() { return []; },
};
global.localStorage = { getItem: () => null, setItem() {} };
global.requestAnimationFrame = (fn) => fn();

let nextScanResponse = null;
const fetchBodies = [];
global.fetch = async (url, opts = {}) => {
  if (url === "/api/scans") return { ok: true, json: async () => ({ scans: [] }) };
  if (url === "/api/scan") {
    fetchBodies.push(JSON.parse(opts.body));
    return { ok: true, json: async () => nextScanResponse };
  }
  throw new Error("Unexpected fetch: " + url);
};

eval(appJs);

function findElements(node, pred, out = []) {
  if (pred(node)) out.push(node);
  for (const ch of node.children || []) findElements(ch, pred, out);
  return out;
}

(async () => {
  const originCheck = byId.get("originDiscoveryCheck");
  assert.equal(originCheck.checked, false);
  originCheck.checked = true;
  byId.get("authorizedCheck").checked = true;
  byId.get("targetInput").value = "example.com";

  const hostileHost = '<img src=x onerror=alert(1)>.example.com';
  const hostilePtr = '"><script>alert(1)</script>.ptr.example';

  nextScanResponse = {
    scan_id: 77,
    target: "https://example.com",
    hostname: "example.com",
    scanned_at: "2026-12-26T12:00:00Z",
    http_tls: { reachable: true, https_supported: true, waf_signals: [], headers: {}, security_headers: {}, server_banners: {} },
    dns: { records: {}, subdomains: [] },
    whois: {},
    open_ports: [],
    tech_stack: [{ name: "Cloudflare", category: "CDN/WAF" }],
    passive_checks: { cookies: [], exposed_paths: [] },
    origin_discovery_status: "ok",
    origin_discovery: {
      origin_discovery_status: "ok",
      cdn_provider: "Cloudflare",
      dropped_private_count: 1,
      sources: {
        unproxied_dns: { status: "ok" },
        mail_infra: { status: "ok" },
        cdn_ranges: { status: "ok" },
        historical_dns: { status: "skipped_no_key" },
      },
      candidates: [
        {
          ip: "198.51.100.44",
          confidence: "corroborated",
          sources: ["unproxied_dns", "mail_infra"],
          hostnames: [hostileHost],
          first_seen: "2021-01-01",
          last_seen: "2023-01-01",
          ptr: hostilePtr,
          verified: false,
        },
      ],
      caveat: "unverified candidate. Shared hosting and reused IPs can produce false matches.",
      notes: [],
      errors: [],
    },
    score: { posture_score: 95, exposure_risk_score: 5, grade: "A", risk_level: "Low", total_deductions: 5, findings_count: 0, severity_counts: {}, cdn_waf_detected: true, findings: [] },
    errors: [],
  };

  await byId.get("scanForm").dispatch("submit");
  assert.equal(fetchBodies[0].origin_discovery, true);

  const originBody = byId.get("originDiscoveryResultsBody");
  const originCaveat = byId.get("originDiscoveryCaveat");
  assert.equal(originBody.innerHTML, "");
  assert.match(originCaveat.textContent.toLowerCase(), /unverified/);
  assert.equal(findElements(originBody, (n) => n.tagName === "A").length, 0);
  assert.equal(findElements(originBody, (n) => n.tagName === "BUTTON").length, 0);
  assert.equal(findElements(originBody, (n) => n.tagName === "IMG" || n.tagName === "SCRIPT").length, 0);
  assert.equal(originBody.textContent.includes("198.51.100.44"), true);
  assert.equal(originBody.textContent.includes(hostileHost), true);
  assert.equal(originBody.textContent.includes(hostilePtr), true);
  assert.equal(originBody.textContent.includes("Dropped 1 private/reserved"), true);

  console.log("ORIGIN_UI_PASSED");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
    proc = subprocess.run(
        ["node", "-e", node_script],
        env={
            **dict(
                __import__("os").environ,
                INDEX_HTML_PATH=index_html_path,
                APP_JS_PATH=app_js_path,
            )
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Node test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "ORIGIN_UI_PASSED" in proc.stdout


def test_opt_in_off_by_default_in_cli_api_and_runner_makes_no_lookups(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.delenv("POSTURE_API_KEY", raising=False)
    default_args = cli.build_parser().parse_args(["example.com"])
    assert default_args.origin_discovery is False

    test_app = app_module.create_app(db_path=str(tmp_path / "optin_api.db"))
    client = test_app.test_client()
    with patch(
        "app.run_scan",
        return_value={"scan_id": 1, "hostname": "example.com", "origin_discovery_status": "not_run"},
    ) as mock_api_run:
        resp = client.post("/api/scan", json={"target": "example.com", "authorized": True})
    assert resp.status_code == 200
    assert mock_api_run.call_args.kwargs["origin_discovery"] is False

    with (
        _mock_runner_deps(cdn_name="Cloudflare"),
        patch("scanner.runner.collect_origin_discovery") as mock_origin,
        patch("scanner.origin_discovery.requests.get") as mock_get,
    ):
        scan_res = run_scan("example.com", authorized=True, save_to_db=False)
    mock_origin.assert_not_called()
    mock_get.assert_not_called()
    assert scan_res["origin_discovery_status"] == "not_run"

    cli._print_terminal_summary(scan_res)
    out = capsys.readouterr().out
    assert "Origin Exposure:" in out
    assert "not run (opt-in)" in out


def test_ip_literal_target_skipped_with_note(tmp_path) -> None:
    with (
        patch("scanner.origin_discovery.requests.get") as mock_get,
        patch("scanner.origin_discovery.create_public_resolver") as mock_dns,
    ):
        res = collect_origin_discovery(
            "93.184.216.34",
            is_ip=True,
            tech_stack=[{"name": "Cloudflare", "category": "CDN/WAF"}],
            origin_discovery=True,
            db_path=str(tmp_path / "ip_skip.db"),
        )

    mock_get.assert_not_called()
    mock_dns.assert_not_called()
    assert res["origin_discovery_status"] == "skipped_ip"
    assert any("ip literal" in n.lower() for n in res["notes"])


def test_sqlite_roundtrip_and_migration_keep_origin_discovery_result(tmp_path) -> None:
    db_file = str(tmp_path / "origin_roundtrip.db")
    with sqlite3.connect(db_file) as conn:
        conn.executescript(
            """
            CREATE TABLE scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                hostname TEXT NOT NULL,
                domain TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                posture_score INTEGER NOT NULL,
                exposure_risk_score INTEGER NOT NULL,
                grade TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                total_deductions INTEGER NOT NULL,
                findings_count INTEGER NOT NULL,
                http_tls_json TEXT NOT NULL,
                passive_checks_json TEXT NOT NULL,
                errors_json TEXT NOT NULL
            );
            """
        )

    origin_payload = {
        "origin_discovery_status": "ok",
        "domain": "example.com",
        "apex_domain": "example.com",
        "cdn_provider": "Cloudflare",
        "dropped_private_count": 1,
        "sources": {
            "unproxied_dns": {"status": "ok"},
            "mail_infra": {"status": "ok"},
            "cdn_ranges": {"status": "ok"},
            "historical_dns": {"status": "skipped_no_key"},
        },
        "candidates": [
            {
                "ip": "198.51.100.12",
                "confidence": "corroborated",
                "sources": ["mail_infra", "unproxied_dns"],
                "hostnames": ["direct.example.com", "spf:example.com"],
                "first_seen": None,
                "last_seen": None,
                "ptr": "origin.example.net",
                "verified": False,
            }
        ],
        "caveat": UNVERIFIED_CANDIDATE_CAVEAT,
        "notes": [],
        "errors": [],
    }
    baseline = _clean_baseline_for_origin()
    scored = score_posture({**baseline, "origin_discovery": origin_payload})
    full_scan = {
        "target": "https://example.com",
        "hostname": "example.com",
        "domain": "example.com",
        "scanned_at": "2026-12-26T00:00:00+00:00",
        "dns": {"records": {"A": [], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}, "subdomains": []},
        "whois": baseline["whois"],
        "tech_stack": baseline["tech_stack"],
        "http_tls": baseline["http_tls"],
        "open_ports": [],
        "passive_checks": baseline["passive_checks"],
        "origin_discovery_status": "ok",
        "origin_discovery": origin_payload,
        "score": scored,
        "errors": [],
    }
    scan_id = save_scan(full_scan, db_path=db_file)
    loaded = get_scan(scan_id, db_path=db_file)
    assert loaded is not None
    assert loaded["origin_discovery_status"] == "ok"
    assert loaded["origin_discovery"] == origin_payload


def test_caching_ttl_24h_lookup_and_7d_history_and_cap_and_ai_boundaries(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SECURITYTRAILS_API_KEY", "dummy-st-key")
    db_file = str(tmp_path / "origin_cache.db")
    http_calls = {"cf": 0, "st": 0}
    dns_calls = {"count": 0}

    def fake_get(url: str, **kwargs):
        if url in (CLOUDFLARE_IPV4_URL, CLOUDFLARE_IPV6_URL):
            http_calls["cf"] += 1
            return _cloudflare_http_side_effect()(url, **kwargs)
        if url == SECURITYTRAILS_HISTORY_URL.format(hostname="example.com"):
            http_calls["st"] += 1
            return _mock_http_resp(
                200,
                payload={"records": [{"first_seen": "2020-01-01", "last_seen": "2021-01-01", "values": [{"ip": "45.33.32.10"}]}]},
            )
        raise AssertionError(f"Unexpected URL: {url}")

    def counting_resolver(*args, **kwargs):
        res = MagicMock()

        def _resolve(qname, rdtype):
            dns_calls["count"] += 1
            if str(qname).rstrip(".").lower() == "direct.example.com" and str(rdtype).upper() == "A":
                return [SimpleNamespace(address="93.184.216.10", to_text=lambda: "93.184.216.10")]
            raise dns.resolver.NXDOMAIN()

        res.resolve.side_effect = _resolve
        return res

    with (
        patch("scanner.origin_discovery.requests.get", side_effect=fake_get),
        patch("scanner.origin_discovery.create_public_resolver", side_effect=counting_resolver),
    ):
        first = collect_origin_discovery(
            "example.com",
            tech_stack=[{"name": "Cloudflare", "category": "CDN/WAF"}],
            dns_result={"records": {}, "subdomains": []},
            email_auth_result={"mx_records": [], "spf": {"records": []}},
            origin_discovery=True,
            db_path=db_file,
        )
        dns_after_first = dns_calls["count"]
        second = collect_origin_discovery(
            "example.com",
            tech_stack=[{"name": "Cloudflare", "category": "CDN/WAF"}],
            dns_result={"records": {}, "subdomains": []},
            email_auth_result={"mx_records": [], "spf": {"records": []}},
            origin_discovery=True,
            db_path=db_file,
        )

    assert http_calls == {"cf": 2, "st": 1}
    assert dns_calls["count"] == dns_after_first
    assert first["sources"]["historical_dns"]["from_cache"] is False
    assert second["sources"]["historical_dns"]["from_cache"] is True
    assert second["sources"]["unproxied_dns"]["from_cache"] is True

    # After 30 hours: 24h lookup cache expires while 7d historical cache remains valid
    init_db(db_file)
    thirty_hours_ago = (datetime.now(timezone.utc) - timedelta(hours=30)).isoformat()
    with sqlite3.connect(db_file) as conn:
        conn.execute("UPDATE origin_cache SET fetched_at = ? WHERE source != 'historical_dns'", (thirty_hours_ago,))
    assert get_cached_origin_source("example.com", "unproxied_dns", ttl_hours=24.0, db_path=db_file) is None
    assert get_cached_origin_source(CLOUDFLARE_CACHE_KEY, "cdn_ranges", ttl_hours=24.0, db_path=db_file) is None
    assert get_cached_origin_source("example.com", "historical_dns", ttl_hours=168.0, db_path=db_file) is not None

    # Module deduction cap at -10
    many_corroborated = {
        "origin_discovery_status": "ok",
        "apex_domain": "example.com",
        "sources": {"unproxied_dns": {"status": "ok"}, "mail_infra": {"status": "ok"}, "cdn_ranges": {"status": "ok"}, "historical_dns": {"status": "ok"}},
        "candidates": [
            {"ip": f"198.51.100.{i}", "confidence": "corroborated", "sources": ["unproxied_dns", "mail_infra"], "hostnames": ["direct.example.com"]}
            for i in range(1, 5)
        ],
    }
    capped_score = score_posture({**_clean_baseline_for_origin(), "origin_discovery": many_corroborated})
    assert capped_score["total_deductions"] == 10
    assert capped_score["posture_score"] == 90

    # Advisor and assistant guardrails + ALLOWED_ASSISTANT_ACTIONS unchanged
    assert ALLOWED_ASSISTANT_ACTIONS == frozenset({"run_scan", "view_scan", "export_json", "none"})
    assert "connecting to any candidate origin ip" in ADVISOR_SYS_INSTRUCTION.lower()
    assert "connect to any candidate origin ip" in ASSISTANT_SYS_INSTRUCTION.lower()
    adv = build_advisor_scan_payload({"hostname": "example.com", "origin_discovery": many_corroborated})
    ast = build_assistant_scan_payload({"hostname": "example.com", "origin_discovery": many_corroborated})
    assert adv["origin_discovery"]["candidates"][0]["ip"] == "198.51.100.1"
    assert ast["origin_discovery"]["candidates"][0]["verified"] is False


def test_cli_api_markdown_and_cdn_aware_scoring_unchanged(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.delenv("POSTURE_API_KEY", raising=False)
    dns_map = {
        ("direct.example.com", "A"): ["93.184.216.42"],
        ("42.216.184.93.in-addr.arpa", "PTR"): ["origin.example.net."],
    }
    with (
        _mock_runner_deps(cdn_name="Cloudflare"),
        patch("scanner.origin_discovery.requests.get", side_effect=_cloudflare_http_side_effect()),
        patch("scanner.origin_discovery.create_public_resolver", side_effect=_make_dns_resolver(dns_map)),
    ):
        rc = cli.main(["example.com", "--authorized", "--origin-discovery", "--no-save"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Origin Exposure:" in out
    assert "93.184.216.42" in out
    assert "origin.example.net" in out
    assert "unverified candidate" in out.lower()

    test_app = app_module.create_app(db_path=str(tmp_path / "api_origin_on.db"))
    client = test_app.test_client()
    with patch(
        "app.run_scan",
        return_value={"scan_id": 1, "hostname": "example.com", "origin_discovery_status": "ok"},
    ) as mock_api_run:
        resp = client.post(
            "/api/scan",
            json={"target": "example.com", "authorized": True, "origin_discovery": True},
        )
    assert resp.status_code == 200
    assert mock_api_run.call_args.kwargs["origin_discovery"] is True

    # Markdown report includes Origin Exposure section & unverified caveat
    md = render_markdown_report(
        {
            "hostname": "example.com",
            "target": "https://example.com",
            "scanned_at": "2026-12-26T00:00:00Z",
            "score": {"posture_score": 98, "grade": "A", "risk_level": "Low", "exposure_risk_score": 2, "findings_count": 0, "findings": []},
            "origin_discovery_status": "ok",
            "origin_discovery": {
                "origin_discovery_status": "ok",
                "sources": {"unproxied_dns": {"status": "ok"}, "mail_infra": {"status": "ok"}, "cdn_ranges": {"status": "ok"}, "historical_dns": {"status": "skipped_no_key"}},
                "candidates": [{"ip": "93.184.216.42", "confidence": "single_source", "sources": ["unproxied_dns"], "hostnames": ["direct.example.com"], "first_seen": None, "last_seen": None, "ptr": "origin.example.net"}],
                "caveat": UNVERIFIED_CANDIDATE_CAVEAT,
            },
        }
    )
    assert "## Origin Exposure" in md
    assert "93.184.216.42" in md
    assert UNVERIFIED_CANDIDATE_CAVEAT in md

    # Existing CDN-aware scoring (TLS_UNREACHABLE_BEHIND_CDN, PORT_SCAN_UNRELIABLE_BEHIND_CDN) remains unchanged
    cdn_block_scan = {
        "http_tls": {
            "reachable": False,
            "https_supported": False,
            "status_code": 403,
            "tls_error": "handshake failure",
            "headers": {"Server": "cloudflare", "CF-RAY": "xyz"},
        },
        "whois": {"days_until_expiration": 180, "dnssec_status": "signed", "error": None},
        "tech_stack": [{"name": "Cloudflare", "category": "CDN/WAF"}],
        "passive_checks": {"cookies": [], "exposed_paths": []},
        "open_ports": [{"port": 22, "service": "SSH", "state": "open", "is_sensitive": True, "banner": ""}],
    }
    scored_without = score_posture(cdn_block_scan)
    scored_with_not_run = score_posture({**cdn_block_scan, "origin_discovery": {"origin_discovery_status": "not_run"}})
    assert scored_without == scored_with_not_run
    rule_ids = {f["rule_id"] for f in scored_without["findings"]}
    assert "TLS_UNREACHABLE_BEHIND_CDN" in rule_ids
    assert "PORT_SCAN_UNRELIABLE_BEHIND_CDN" in rule_ids
