"""Tests for dashboard UI controls, CDN/WAF badge, CVE panel, takeover panel, and XSS safety."""

from __future__ import annotations

from html.parser import HTMLParser
import json
from pathlib import Path
import re
import shutil
import subprocess
from unittest.mock import patch

import pytest

import app as app_module

ROOT_DIR = Path(__file__).resolve().parent.parent
WEB_DIR = ROOT_DIR / "web"


class _ElementCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.by_id: dict[str, tuple[str, dict[str, str | None]]] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        el_id = attr_map.get("id")
        if el_id:
            self.by_id[el_id] = (tag, attr_map)


def test_index_html_has_skip_checkboxes_and_result_panels(tmp_path) -> None:
    test_app = app_module.create_app(db_path=str(tmp_path / "ui_index.db"))
    client = test_app.test_client()
    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)

    parser = _ElementCollector()
    parser.feed(html)

    for required_id in (
        "skipCveCheck",
        "skipTakeoverCheck",
        "skipEmailAuthCheck",
        "skipCaaCheck",
        "skipHstsPreloadCheck",
        "skipAdvisorCheck",
        "advisorMinimalCheck",
        "cdnWafIndicator",
        "cdnWafBadge",
        "wafSignalsList",
        "cvePanel",
        "cveStatusBadge",
        "cveCaveat",
        "cveResultsBody",
        "takeoverPanel",
        "takeoverStatusBadge",
        "takeoverCaveat",
        "takeoverResultsBody",
        "emailAuthPanel",
        "emailAuthMailPolicyBadge",
        "emailAuthStatusBadge",
        "emailAuthCaveat",
        "emailAuthResultsBody",
        "caaPanel",
        "caaPolicyBadge",
        "caaStatusBadge",
        "caaCaveat",
        "caaResultsBody",
        "hstsPreloadDetails",
        "hstsPreloadValue",
    ):
        assert required_id in parser.by_id, f"Missing element #{required_id}"

    tag_cve, attrs_cve = parser.by_id["skipCveCheck"]
    assert tag_cve == "input"
    assert attrs_cve.get("type") == "checkbox"
    assert "checked" not in attrs_cve

    tag_takeover, attrs_takeover = parser.by_id["skipTakeoverCheck"]
    assert tag_takeover == "input"
    assert attrs_takeover.get("type") == "checkbox"
    assert "checked" not in attrs_takeover

    tag_email, attrs_email = parser.by_id["skipEmailAuthCheck"]
    assert tag_email == "input"
    assert attrs_email.get("type") == "checkbox"
    assert "checked" not in attrs_email

    tag_caa, attrs_caa = parser.by_id["skipCaaCheck"]
    assert tag_caa == "input"
    assert attrs_caa.get("type") == "checkbox"
    assert "checked" not in attrs_caa

    tag_hsts, attrs_hsts = parser.by_id["skipHstsPreloadCheck"]
    assert tag_hsts == "input"
    assert attrs_hsts.get("type") == "checkbox"
    assert "checked" not in attrs_hsts

    assert "Skip CVE lookup" in html
    assert "Skip subdomain takeover check" in html
    assert "Skip email auth check" in html
    assert "Skip CAA check" in html
    assert "Skip HSTS preload check" in html


def test_app_js_keeps_advisor_module_actions_and_never_uses_unescaped_innerhtml() -> None:
    js = (WEB_DIR / "app.js").read_text(encoding="utf-8")

    # ADVISOR_MODULE_ACTIONS re-run buttons must still explicitly set skip_* to false.
    assert "cve_lookup:" in js
    assert "payload: { skip_cve: false }" in js
    assert "takeover_check:" in js
    assert "payload: { skip_takeover_check: false }" in js

    # Audit every innerHTML assignment in web/app.js.
    innerhtml_lines = [
        (idx + 1, line.strip())
        for idx, line in enumerate(js.splitlines())
        if "innerHTML" in line
    ]
    assert innerhtml_lines, "Expected existing dashboard renderers to be audited"
    # New panels and assistant must use DOM APIs (textContent / createElement), not innerHTML.
    for _, line in innerhtml_lines:
        for forbidden_target in (
            "cdnWaf",
            "wafSignals",
            "cveResultsBody",
            "cveCaveat",
            "takeoverResultsBody",
            "takeoverCaveat",
            "emailAuth",
            "caa",
            "hstsPreload",
            "assistant",
        ):
            assert forbidden_target not in line

    # Every interpolation inside existing innerHTML template literals must go through escapeHtml()
    # or static tags/numeric-safe expressions.
    for match in re.finditer(r"\.innerHTML\s*=\s*([^;]+);", js, re.DOTALL):
        rhs = match.group(1)
        for interp in re.findall(r"\$\{([^}]+)\}", rhs):
            allowed = (
                "escapeHtml(" in interp
                or "severityBadge(" in interp
                or interp.strip() in {"tierBadge", "modBadge", "actionButton", "body"}
                or "badge-" in interp
                or "c.is_session_cookie" in interp
                or "c.secure" in interp
                or "c.httponly" in interp
                or "p.is_sensitive" in interp
                or "exposed.length" in interp
                or "mixed.length" in interp
                or "subs.length" in interp
                or "t.version ?" in interp
                or "headerRows" in interp
                or "bannerRows" in interp
            )
            assert allowed, f"Unchecked innerHTML interpolation: {interp}"


def test_app_js_runtime_controls_panels_and_xss_escaping() -> None:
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
  constructor(el) { this.el = el; this.set = new Set(); }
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
    this.attributes = {};
    this.dataset = {};
    this.style = {};
    this.listeners = {};
    this.classList = new FakeClassList(this);
    this._textContent = "";
    this._innerHTML = "";
    this.value = "";
    this.checked = false;
    this.disabled = false;
    this.href = "";
    this.target = "";
    this.rel = "";
    this.title = "";
    this.options = [];
    this.parentNode = null;
  }
  set className(val) {
    this.classList.set = new Set(String(val || "").split(/\s+/).filter(Boolean));
  }
  get className() {
    return Array.from(this.classList.set).join(" ");
  }
  set textContent(val) {
    this._textContent = String(val ?? "");
    this.children = [];
  }
  get textContent() {
    if (this.children.length > 0) {
      return this.children.map((c) => c.textContent).join("");
    }
    return this._textContent;
  }
  set innerHTML(val) {
    this._innerHTML = String(val ?? "");
    this.children = [];
  }
  get innerHTML() {
    return this._innerHTML;
  }
  appendChild(child) {
    child.parentNode = this;
    this.children.push(child);
    if (this.tagName === "SELECT" && child.tagName === "OPTION") {
      this.options.push(child);
    }
    return child;
  }
  replaceChildren(...nodes) {
    this.children = [];
    this.options = [];
    for (const node of nodes) {
      if (node.tagName === "FRAGMENT") {
        for (const ch of node.children) this.appendChild(ch);
      } else {
        this.appendChild(node);
      }
    }
  }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  getAttribute(k) { return this.attributes[k] ?? null; }
  addEventListener(type, fn) {
    this.listeners[type] = this.listeners[type] || [];
    this.listeners[type].push(fn);
  }
  async dispatch(type, eventObj = {}) {
    const evt = { preventDefault() {}, stopPropagation() {}, target: this, ...eventObj };
    for (const fn of this.listeners[type] || []) {
      await fn(evt);
    }
  }
  querySelector(sel) {
    if (sel === ".btn-label") return new FakeElement("span");
    return null;
  }
  closest() { return null; }
  focus() {}
  scrollIntoView() {}
  remove() {}
}

const byId = new Map();
for (const match of html.matchAll(/<([a-zA-Z0-9]+)[^>]*\bid="([^"]+)"[^>]*>/g)) {
  const tag = match[1];
  const id = match[2];
  const el = new FakeElement(tag, id);
  if (/class="[^"]*\bhidden\b/.test(match[0])) el.classList.add("hidden");
  byId.set(id, el);
}

const fakeDoc = {
  getElementById(id) {
    if (!byId.has(id)) byId.set(id, new FakeElement("div", id));
    return byId.get(id);
  },
  createElement(tag) { return new FakeElement(tag); },
  createDocumentFragment() { return new FakeElement("fragment"); },
  querySelectorAll() { return []; },
};

const fetchCalls = [];
let nextScanResponse = null;

global.window = {
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  location: { href: "" },
};
global.document = fakeDoc;
global.localStorage = { getItem: () => null, setItem() {} };
global.requestAnimationFrame = (fn) => fn();
global.fetch = async (url, opts = {}) => {
  fetchCalls.push({ url, opts });
  if (url === "/api/scans") {
    return { ok: true, json: async () => ({ scans: [] }) };
  }
  if (url === "/api/scan") {
    return { ok: true, json: async () => nextScanResponse };
  }
  throw new Error("Unexpected fetch: " + url);
};

eval(appJs);

function collectLinks(node, out = []) {
  if (node.tagName === "A") out.push(node);
  for (const ch of node.children || []) collectLinks(ch, out);
  return out;
}

(async () => {
  const scanForm = byId.get("scanForm");
  const targetInput = byId.get("targetInput");
  const authorizedCheck = byId.get("authorizedCheck");
  const skipCveCheck = byId.get("skipCveCheck");
  const skipTakeoverCheck = byId.get("skipTakeoverCheck");
  const skipEmailAuthCheck = byId.get("skipEmailAuthCheck");
  const skipCaaCheck = byId.get("skipCaaCheck");
  const skipHstsPreloadCheck = byId.get("skipHstsPreloadCheck");

  assert.equal(skipCveCheck.checked, false);
  assert.equal(skipTakeoverCheck.checked, false);
  assert.equal(skipEmailAuthCheck.checked, false);
  assert.equal(skipCaaCheck.checked, false);
  assert.equal(skipHstsPreloadCheck.checked, false);

  authorizedCheck.checked = true;
  targetInput.value = "example.com";

  // 1) Options OFF + CDN/WAF + CVE matches (with XSS payload) + Takeover candidates (with XSS payload)
  nextScanResponse = {
    scan_id: 10,
    target: "https://example.com",
    hostname: "example.com",
    scanned_at: "2026-12-22T00:00:00Z",
    http_tls: {
      reachable: true,
      https_supported: true,
      waf_signals: ["HTTP 403", "header cf-mitigated"],
      headers: {},
      security_headers: {},
      server_banners: {},
    },
    dns: { records: {}, subdomains: ["docs.example.com"] },
    whois: {},
    open_ports: [],
    tech_stack: [{ name: "Nginx", category: "Web Server", version: "1.22.1" }],
    passive_checks: { cookies: [], exposed_paths: [] },
    cve_lookup_status: "ok",
    cve_results: {
      cve_lookup_status: "ok",
      matches: [
        {
          tech_name: "Nginx",
          version: "1.22.1",
          product: "nginx",
          cves: [
            {
              cve_id: "CVE-2023-44487",
              cvss_score: 7.5,
              cvss_severity: "HIGH",
              nvd_url: "javascript:alert(1)",
              description: '<img src=x onerror="alert(1)"> HTTP/2 rapid reset',
              tech_name: "Nginx",
              tech_version: "1.22.1",
            },
          ],
        },
      ],
      notes: [],
      errors: [],
    },
    takeover_check_status: "ok",
    takeover_results: {
      takeover_check_status: "ok",
      checked_count: 1,
      candidates: [
        {
          subdomain: '<script>alert(1)</script>.example.com',
          cname: "victim.github.io",
          service: "GitHub Pages",
          signal: "nxdomain",
          nxdomain: true,
        },
        {
          subdomain: "app.example.com",
          cname: "victim.herokuapp.com",
          service: "Heroku",
          signal: "http_fingerprint",
          http_status: 404,
        },
      ],
      notes: [],
      errors: [],
    },
    advisor_status: "skipped_no_key",
    advisor_results: { advisor_status: "skipped_no_key", suggestions: [] },
    score: {
      posture_score: 70,
      exposure_risk_score: 30,
      grade: "C",
      risk_level: "Moderate",
      total_deductions: 30,
      findings_count: 0,
      severity_counts: {},
      cdn_waf_detected: true,
      findings: [],
    },
    errors: [],
  };

  await scanForm.dispatch("submit");

  const firstPost = fetchCalls.filter((c) => c.url === "/api/scan")[0];
  const sent1 = JSON.parse(firstPost.opts.body);
  assert.equal(sent1.skip_cve, false);
  assert.equal(sent1.skip_takeover_check, false);
  assert.equal(sent1.skip_email_auth, false);
  assert.equal(sent1.skip_caa, false);
  assert.equal(sent1.skip_hsts_preload, false);

  // CDN/WAF badge and signals shown, not added to findings
  const cdnWafIndicator = byId.get("cdnWafIndicator");
  const cdnWafBadge = byId.get("cdnWafBadge");
  const wafSignalsList = byId.get("wafSignalsList");
  const findingsTableBody = byId.get("findingsTableBody");
  assert.equal(cdnWafIndicator.classList.contains("hidden"), false);
  assert.match(cdnWafBadge.textContent, /CDN\/WAF detected: results may reflect the edge, not the origin\./);
  assert.equal(wafSignalsList.children.length, 2);
  assert.match(wafSignalsList.textContent, /HTTP 403/);
  assert.match(cdnWafBadge.title, /header cf-mitigated/);
  assert.doesNotMatch(findingsTableBody.innerHTML, /cf-mitigated/);

  // CVE panel populated with safe NVD URL, caveat, and zero raw innerHTML injection
  const cveResultsBody = byId.get("cveResultsBody");
  const cveCaveat = byId.get("cveCaveat");
  assert.equal(cveResultsBody.innerHTML, "");
  assert.match(cveCaveat.textContent.toLowerCase(), /verify manually/);
  assert.match(cveResultsBody.textContent, /CVE-2023-44487/);
  assert.match(cveResultsBody.textContent, /7\.5/);
  assert.match(cveResultsBody.textContent, /Nginx 1\.22\.1/);
  const cveLinks = collectLinks(cveResultsBody);
  assert.equal(cveLinks.length, 1);
  assert.equal(cveLinks[0].href, "https://nvd.nist.gov/vuln/detail/CVE-2023-44487");

  // Takeover panel populated with candidates, signals, caveat, and zero innerHTML injection
  const takeoverResultsBody = byId.get("takeoverResultsBody");
  const takeoverCaveat = byId.get("takeoverCaveat");
  assert.equal(takeoverResultsBody.innerHTML, "");
  assert.match(takeoverCaveat.textContent.toLowerCase(), /fingerprint-based heuristic/);
  assert.match(takeoverCaveat.textContent.toLowerCase(), /verify/);
  assert.match(takeoverResultsBody.textContent, /<script>alert\(1\)<\/script>\.example\.com/);
  assert.match(takeoverResultsBody.textContent, /victim\.github\.io/);
  assert.match(takeoverResultsBody.textContent, /GitHub Pages/);
  assert.match(takeoverResultsBody.textContent, /NXDOMAIN/);
  assert.match(takeoverResultsBody.textContent, /HTTP fingerprint/);

  // 2) Options ON: skipCveCheck & skipTakeoverCheck -> payload sends true, panels reflect skipped/not checked
  skipCveCheck.checked = true;
  skipTakeoverCheck.checked = true;
  nextScanResponse = {
    ...nextScanResponse,
    scan_id: 11,
    http_tls: { ...nextScanResponse.http_tls, waf_signals: [] },
    score: { ...nextScanResponse.score, cdn_waf_detected: false },
    cve_lookup_status: "skipped",
    cve_results: { cve_lookup_status: "skipped", matches: [], notes: ["Skipped by user"], errors: [] },
    takeover_check_status: "skipped",
    takeover_results: { takeover_check_status: "skipped", checked_count: 0, candidates: [], notes: [], errors: [] },
  };
  await scanForm.dispatch("submit");

  const secondPost = fetchCalls.filter((c) => c.url === "/api/scan")[1];
  const sent2 = JSON.parse(secondPost.opts.body);
  assert.equal(sent2.skip_cve, true);
  assert.equal(sent2.skip_takeover_check, true);
  assert.equal(byId.get("cdnWafIndicator").classList.contains("hidden"), true);
  assert.match(byId.get("cveResultsBody").textContent, /Skipped by user/);
  assert.match(byId.get("takeoverStatusBadge").textContent.toLowerCase(), /not checked/);

  // 3) CVE "ok" with 0 matches, and Takeover "skipped_enumeration_failed" -> "not checked", NOT "clear"
  nextScanResponse = {
    ...nextScanResponse,
    scan_id: 12,
    cve_lookup_status: "ok",
    cve_results: { cve_lookup_status: "ok", matches: [], notes: [], errors: [] },
    takeover_check_status: "skipped_enumeration_failed",
    takeover_results: {
      takeover_check_status: "skipped_enumeration_failed",
      checked_count: 0,
      candidates: [],
      notes: ["crt.sh timed out"],
      errors: [],
    },
  };
  await scanForm.dispatch("submit");
  assert.match(byId.get("cveResultsBody").textContent, /No known CVEs matched the detected versions\./);
  assert.equal(byId.get("takeoverStatusBadge").textContent, "not checked");
  assert.match(byId.get("takeoverResultsBody").textContent.toLowerCase(), /not checked/);
  assert.doesNotMatch(byId.get("takeoverResultsBody").textContent.toLowerCase(), /\bclear\b/);

  // 4) Takeover "ok" with 0 candidates -> "no candidates" message
  nextScanResponse = {
    ...nextScanResponse,
    scan_id: 13,
    cve_lookup_status: "unavailable",
    cve_results: { cve_lookup_status: "unavailable", matches: [], notes: ["NVD unreachable"], errors: ["Timeout"] },
    takeover_check_status: "ok",
    takeover_results: { takeover_check_status: "ok", checked_count: 4, candidates: [], notes: [], errors: [] },
  };
  await scanForm.dispatch("submit");
  assert.match(byId.get("cveResultsBody").textContent, /NVD unreachable/);
  assert.match(byId.get("takeoverResultsBody").textContent.toLowerCase(), /no takeover candidates/);

  // 5) Advisor re-run action still forces skip_cve: false even when skipCveCheck is checked
  nextScanResponse = {
    ...nextScanResponse,
    scan_id: 14,
    advisor_status: "ok",
    advisor_results: {
      advisor_status: "ok",
      suggestions: [{ suggestion: "Check CVEs", rationale: "Skipped earlier", maps_to_module: "cve_lookup", risk_tier: "passive" }],
    },
  };
  await scanForm.dispatch("submit");
  const advisorList = byId.get("advisorSuggestionsList");
  await advisorList.dispatch("click", {
    target: {
      closest(sel) {
        if (sel === "[data-advisor-module]") return { dataset: { advisorModule: "cve_lookup" } };
        return null;
      },
    },
  });
  const advisorPost = fetchCalls.filter((c) => c.url === "/api/scan").pop();
  assert.equal(JSON.parse(advisorPost.opts.body).skip_cve, false);

  // 6) Email Auth (+all SPF in red with XSS escaping, DKIM selector, DMARC) and CAA (inherited parent + permitted CAs)
  function findElements(node, pred, out = []) {
    if (pred(node)) out.push(node);
    for (const ch of node.children || []) findElements(ch, pred, out);
    return out;
  }

  skipEmailAuthCheck.checked = false;
  skipCaaCheck.checked = false;
  const xssSpfRecord = 'v=spf1 include:<img src=x onerror="alert(1)"> +all';
  const xssDkimRecord = 'v=DKIM1; k=rsa; p=MIIBIj<script>alert(1)</script>';
  const xssDmarcRecord = 'v=DMARC1; p=reject; rua=mailto:sec+<script>@example.com';
  nextScanResponse = {
    ...nextScanResponse,
    scan_id: 15,
    email_auth_status: "ok",
    email_auth: {
      email_auth_status: "ok",
      domain: "sub.example.com",
      does_not_send_mail: false,
      null_mx: false,
      spf: {
        status: "ok",
        records: [xssSpfRecord],
        record: xssSpfRecord,
        all_qualifier: "+",
        dns_lookup_count: 1,
      },
      dkim: {
        status: "ok",
        checked_selectors: ["google", "default"],
        selectors_found: [
          { selector: "google", key_type: "rsa", fqdn: "google._domainkey.example.com", record: xssDkimRecord, revoked: false },
        ],
      },
      dmarc: {
        status: "ok",
        records: [xssDmarcRecord],
        record: xssDmarcRecord,
        policy: "reject",
        pct: 100,
        rua: ["mailto:sec+<script>@example.com"],
      },
      notes: [],
      errors: [],
    },
    caa_status: "ok",
    caa: {
      caa_status: "ok",
      domain: "sub.example.com",
      apex_domain: "example.com",
      resolved_domain: "example.com",
      inherited: true,
      checked_domains: ["sub.example.com", "example.com"],
      issue: [
        { raw: '0 issue "letsencrypt.org"', value: "letsencrypt.org", issuer: "letsencrypt.org", deny_all: false },
        { raw: '0 issue "<svg onload=alert(1)>"', value: "<svg onload=alert(1)>", issuer: "<svg onload=alert(1)>", deny_all: false },
      ],
      issuewild: [
        { raw: '0 issuewild "digicert.com"', value: "digicert.com", issuer: "digicert.com", deny_all: false },
      ],
      iodef: [
        { raw: '0 iodef "mailto:caa@example.com"', value: "mailto:caa@example.com" },
      ],
      unknown_critical_tags: [],
      malformed_records: [],
      deny_all: false,
      notes: [],
      errors: [],
    },
  };
  await scanForm.dispatch("submit");

  const emailBody = byId.get("emailAuthResultsBody");
  assert.equal(emailBody.innerHTML, "");
  assert.equal(byId.get("emailAuthMailPolicyBadge").classList.contains("hidden"), true);
  const emailRows = findElements(emailBody, (n) => n.tagName === "TR" && n.parentNode && n.parentNode.tagName === "TBODY");
  assert.equal(emailRows.length, 3);
  assert.equal(emailRows[0].classList.contains("row-status-fail"), true);
  assert.match(emailRows[0].textContent, /SPF/);
  assert.match(emailRows[0].textContent, /weak/);
  assert.equal(emailRows[0].textContent.includes(xssSpfRecord), true);
  assert.equal(findElements(emailRows[0], (n) => n.classList.contains("badge-critical")).length, 1);
  assert.match(emailRows[1].textContent, /DKIM/);
  assert.match(emailRows[1].textContent, /pass/);
  assert.match(emailRows[1].textContent, /google \(rsa\)/);
  assert.equal(emailRows[1].textContent.includes(xssDkimRecord), true);
  assert.match(emailRows[2].textContent, /DMARC/);
  assert.match(emailRows[2].textContent, /pass/);
  assert.equal(emailRows[2].textContent.includes(xssDmarcRecord), true);

  const caaBody = byId.get("caaResultsBody");
  assert.equal(caaBody.innerHTML, "");
  assert.match(caaBody.textContent, /example\.com/);
  assert.match(caaBody.textContent, /inherited from parent/);
  assert.match(caaBody.textContent, /letsencrypt\.org/);
  assert.equal(caaBody.textContent.includes("<svg onload=alert(1)>"), true);
  assert.match(caaBody.textContent, /digicert\.com/);
  assert.match(caaBody.textContent, /mailto:caa@example\.com/);

  // 7) Email Auth does_not_send_mail + missing DKIM common names; CAA deny_all
  nextScanResponse = {
    ...nextScanResponse,
    scan_id: 16,
    email_auth_status: "ok",
    email_auth: {
      email_auth_status: "ok",
      domain: "parked.example",
      does_not_send_mail: true,
      null_mx: true,
      spf: { status: "missing", records: [], record: null },
      dkim: { status: "ok", checked_selectors: ["default", "google"], selectors_found: [] },
      dmarc: { status: "missing", records: [], record: null },
      notes: [],
      errors: [],
    },
    caa_status: "ok",
    caa_results: {
      caa_status: "ok",
      domain: "parked.example",
      apex_domain: "parked.example",
      resolved_domain: "parked.example",
      inherited: false,
      issue: [{ raw: '0 issue ";"', value: ";", issuer: "", deny_all: true }],
      issuewild: [],
      iodef: [],
      deny_all: true,
      notes: [],
      errors: [],
    },
    caa: undefined,
  };
  await scanForm.dispatch("submit");

  assert.equal(byId.get("emailAuthMailPolicyBadge").classList.contains("hidden"), false);
  assert.equal(byId.get("emailAuthMailPolicyBadge").textContent, "does not send mail");
  const emailRowsNull = findElements(emailBody, (n) => n.tagName === "TR" && n.parentNode && n.parentNode.tagName === "TBODY");
  assert.equal(emailRowsNull.length, 3);
  assert.equal(emailRowsNull.some((r) => r.classList.contains("row-status-fail")), false);
  assert.equal(findElements(emailBody, (n) => n.classList.contains("badge-critical")).length, 0);
  assert.match(emailRowsNull[1].textContent, /no DKIM selector among common names/);
  assert.match(emailRowsNull[1].textContent.toLowerCase(), /limit of check/);

  assert.equal(byId.get("caaPolicyBadge").classList.contains("hidden"), false);
  assert.equal(byId.get("caaPolicyBadge").textContent, "deny all");
  assert.match(caaBody.textContent, /deny all/);
  assert.match(caaBody.textContent, /0 issue ";"/);

  // 8) CAA No CAA record + Skip email auth, Skip CAA, Skip HSTS preload toggles
  skipEmailAuthCheck.checked = true;
  skipCaaCheck.checked = true;
  skipHstsPreloadCheck.checked = true;
  nextScanResponse = {
    ...nextScanResponse,
    scan_id: 17,
    email_auth_status: "skipped",
    email_auth: { email_auth_status: "skipped", spf: { status: "skipped" }, dkim: { status: "skipped" }, dmarc: { status: "skipped" } },
    caa_status: "ok",
    caa_results: {
      caa_status: "ok",
      domain: "nocaa.example",
      apex_domain: "nocaa.example",
      resolved_domain: null,
      checked_domains: ["nocaa.example"],
      notes: [],
      errors: [],
    },
    hsts_preload_status: "skipped",
    hsts_preload: {
      hsts_preload_status: "skipped",
      list_status: "unknown",
      header_present: false,
      header_value: null,
      max_age_valid: false,
      include_subdomains: false,
      preload: false,
    },
  };
  await scanForm.dispatch("submit");

  const skipPost = fetchCalls.filter((c) => c.url === "/api/scan").pop();
  const skipSent = JSON.parse(skipPost.opts.body);
  assert.equal(skipSent.skip_email_auth, true);
  assert.equal(skipSent.skip_caa, true);
  assert.equal(skipSent.skip_hsts_preload, true);
  assert.equal(byId.get("emailAuthStatusBadge").textContent, "not checked");
  assert.match(emailBody.textContent, /not checked/);
  assert.equal(byId.get("caaPolicyBadge").classList.contains("hidden"), false);
  assert.equal(byId.get("caaPolicyBadge").textContent, "No CAA record");
  assert.match(byId.get("hstsPreloadValue").textContent, /unknown/);

  // 9) TLS panel HSTS preload row: preloaded vs not preloaded (short max-age + XSS header escaping)
  skipHstsPreloadCheck.checked = false;
  nextScanResponse = {
    ...nextScanResponse,
    scan_id: 18,
    hsts_preload_status: "ok",
    hsts_preload: {
      hsts_preload_status: "ok",
      list_status: "preloaded",
      header_present: true,
      header_value: "max-age=31536000; includeSubDomains; preload",
      max_age: 31536000,
      max_age_valid: true,
      include_subdomains: true,
      preload: true,
    },
  };
  await scanForm.dispatch("submit");
  const hstsValEl = byId.get("hstsPreloadValue");
  assert.equal(hstsValEl.innerHTML, "");
  assert.match(hstsValEl.textContent, /preloaded/);
  assert.match(hstsValEl.textContent, /max-age >= 31536000: present/);
  assert.match(hstsValEl.textContent, /includeSubDomains: present/);
  assert.match(hstsValEl.textContent, /preload: present/);

  const xssHsts = 'max-age=60; <img src=x onerror="alert(1)">';
  nextScanResponse = {
    ...nextScanResponse,
    scan_id: 19,
    hsts_preload_status: "ok",
    hsts_preload: {
      hsts_preload_status: "ok",
      list_status: "not_preloaded",
      header_present: true,
      header_value: xssHsts,
      max_age: 60,
      max_age_valid: false,
      include_subdomains: false,
      preload: false,
    },
  };
  await scanForm.dispatch("submit");
  assert.equal(hstsValEl.innerHTML, "");
  assert.match(hstsValEl.textContent, /not preloaded/);
  assert.match(hstsValEl.textContent, /Short max-age \(60s < 300s\)/);
  assert.equal(hstsValEl.textContent.includes(xssHsts), true);
  assert.match(hstsValEl.textContent, /max-age >= 31536000: missing/);
  assert.match(hstsValEl.textContent, /includeSubDomains: missing/);
  assert.match(hstsValEl.textContent, /preload: missing/);

  console.log("ALL_JS_DASHBOARD_ASSERTIONS_PASSED");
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
    assert "ALL_JS_DASHBOARD_ASSERTIONS_PASSED" in proc.stdout


def test_api_scan_accepts_skip_cve_and_skip_takeover_flags_on_and_off(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("POSTURE_API_KEY", raising=False)
    test_app = app_module.create_app(db_path=str(tmp_path / "scan_options.db"))
    client = test_app.test_client()

    dns_stub = {
        "records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []},
        "subdomains": ["docs.example.com"],
        "errors": [],
    }
    whois_stub = {"days_until_expiration": 180, "dnssec_status": "signed", "error": None}
    http_stub = {
        "reachable": True,
        "final_url": "https://example.com",
        "status_code": 403,
        "http_error": None,
        "headers": {"Server": "cloudflare", "CF-RAY": "abc"},
        "security_headers": {},
        "server_banners": {"Server": "cloudflare"},
        "set_cookies": [],
        "html_snippet": "",
        "https_supported": True,
        "tls_version": "TLSv1.3",
        "cert_status": "valid",
        "cert_days_remaining": 180,
        "waf_detected": True,
        "waf_signals": ["HTTP 403"],
        "notes": [],
    }
    ports_stub = {"checked_ports": [443], "open_ports": [], "errors": []}
    passive_stub = {"cookies": [], "exposed_paths": [], "mixed_content": [], "notes": []}

    with (
        patch("scanner.runner.collect_dns_recon", return_value=dns_stub),
        patch("scanner.runner.collect_whois", return_value=whois_stub),
        patch("scanner.runner.inspect_http_and_tls", return_value=http_stub),
        patch("scanner.runner.check_common_ports", return_value=ports_stub),
        patch("scanner.runner.run_passive_checks", return_value=passive_stub),
        patch("scanner.runner.collect_email_auth", return_value={"email_auth_status": "skipped", "does_not_send_mail": False, "spf": {"status": "skipped"}, "dmarc": {"status": "skipped"}, "dkim": {"status": "skipped", "selectors_found": []}, "notes": [], "errors": []}),
        patch("scanner.runner.collect_caa", return_value={"caa_status": "skipped", "notes": [], "errors": []}),
        patch("scanner.runner.collect_hsts_preload", return_value={"hsts_preload_status": "skipped", "list_status": "unknown", "notes": [], "errors": []}),
        patch(
            "scanner.runner.lookup_cves_for_tech_stack",
            side_effect=lambda **kwargs: (
                {"cve_lookup_status": "skipped", "matches": [], "notes": [], "errors": []}
                if kwargs.get("skip_cve")
                else {"cve_lookup_status": "ok", "matches": [], "notes": [], "errors": []}
            ),
        ),
        patch(
            "scanner.runner.check_subdomain_takeovers",
            side_effect=lambda **kwargs: (
                {"takeover_check_status": "skipped", "checked_count": 0, "candidates": [], "notes": [], "errors": []}
                if kwargs.get("skip_takeover_check")
                else {"takeover_check_status": "ok", "checked_count": 1, "candidates": [], "notes": [], "errors": []}
            ),
        ),
    ):
        resp_on = client.post(
            "/api/scan",
            json={
                "target": "example.com",
                "authorized": True,
                "skip_cve": True,
                "skip_takeover_check": True,
                "skip_email_auth": True,
                "skip_caa": True,
                "skip_hsts_preload": True,
                "skip_advisor": True,
            },
        )
        assert resp_on.status_code == 200
        body_on = resp_on.get_json()
        assert body_on["cve_lookup_status"] == "skipped"
        assert body_on["takeover_check_status"] == "skipped"
        assert body_on["email_auth_status"] == "skipped"
        assert body_on["caa_status"] == "skipped"
        assert body_on["hsts_preload_status"] == "skipped"
        assert body_on["score"]["cdn_waf_detected"] is True
        assert body_on["http_tls"]["waf_signals"] == ["HTTP 403"]

        resp_off = client.post(
            "/api/scan",
            json={
                "target": "example.com",
                "authorized": True,
                "skip_cve": False,
                "skip_takeover_check": False,
                "skip_email_auth": False,
                "skip_caa": False,
                "skip_hsts_preload": False,
                "skip_advisor": True,
            },
        )
        assert resp_off.status_code == 200
        body_off = resp_off.get_json()
        assert body_off["cve_lookup_status"] == "ok"
        assert body_off["takeover_check_status"] == "ok"
        assert body_off["takeover_results"]["checked_count"] == 1
