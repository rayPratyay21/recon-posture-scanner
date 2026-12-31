(() => {
  "use strict";

  let activeScan = null;
  let activeSeverityFilter = "All";
  let recentScans = [];
  let assistantHistory = [];
  let assistantPending = false;

  const SIDEBAR_STORAGE_KEY = "postureguard.sidebarCollapsed";
  const MAX_ASSISTANT_HISTORY_TURNS = 10;
  const MAX_ASSISTANT_MESSAGE_LENGTH = 2000;
  const ASSISTANT_ACTION_LABELS = Object.freeze({
    run_scan: "Re-run Scan",
    view_scan: "View Scan",
    export_json: "Export JSON",
    none: "Advisory Note",
  });
  const ALLOWED_ASSISTANT_ACTIONS = new Set(Object.keys(ASSISTANT_ACTION_LABELS));
  const ALLOWED_SEVERITY_CLASSES = new Set(["critical", "high", "medium", "low", "info", "ok"]);
  const VALID_CVE_ID_RE = /^CVE-\d{4}-\d{4,}$/i;
  const mobileMediaQuery = window.matchMedia("(max-width: 900px)");

  const appShell = document.getElementById("appShell");
  const sidebar = document.getElementById("sidebar");
  const sidebarCollapseBtn = document.getElementById("sidebarCollapseBtn");
  const sidebarExpandBtn = document.getElementById("sidebarExpandBtn");
  const scanForm = document.getElementById("scanForm");
  const targetInput = document.getElementById("targetInput");
  const authorizedCheck = document.getElementById("authorizedCheck");
  const skipCveCheck = document.getElementById("skipCveCheck");
  const skipTakeoverCheck = document.getElementById("skipTakeoverCheck");
  const skipEmailAuthCheck = document.getElementById("skipEmailAuthCheck");
  const skipCaaCheck = document.getElementById("skipCaaCheck");
  const skipHstsPreloadCheck = document.getElementById("skipHstsPreloadCheck");
  const skipBreachCheck = document.getElementById("skipBreachCheck");
  const originDiscoveryCheck = document.getElementById("originDiscoveryCheck");
  const skipAdvisorCheck = document.getElementById("skipAdvisorCheck");
  const advisorMinimalCheck = document.getElementById("advisorMinimalCheck");
  const runScanBtn = document.getElementById("runScanBtn");
  const scanSpinner = document.getElementById("scanSpinner");
  const statusBanner = document.getElementById("statusBanner");
  const emptyState = document.getElementById("emptyState");
  const dashboardBody = document.getElementById("dashboardBody");
  const scoreCard = document.getElementById("scoreCard");
  const cdnWafIndicator = document.getElementById("cdnWafIndicator");
  const cdnWafBadge = document.getElementById("cdnWafBadge");
  const wafSignalsList = document.getElementById("wafSignalsList");
  const cveStatusBadge = document.getElementById("cveStatusBadge");
  const cveCaveat = document.getElementById("cveCaveat");
  const cveResultsBody = document.getElementById("cveResultsBody");
  const takeoverStatusBadge = document.getElementById("takeoverStatusBadge");
  const takeoverCaveat = document.getElementById("takeoverCaveat");
  const takeoverResultsBody = document.getElementById("takeoverResultsBody");
  const emailAuthMailPolicyBadge = document.getElementById("emailAuthMailPolicyBadge");
  const emailAuthStatusBadge = document.getElementById("emailAuthStatusBadge");
  const emailAuthCaveat = document.getElementById("emailAuthCaveat");
  const emailAuthResultsBody = document.getElementById("emailAuthResultsBody");
  const caaPolicyBadge = document.getElementById("caaPolicyBadge");
  const caaStatusBadge = document.getElementById("caaStatusBadge");
  const caaCaveat = document.getElementById("caaCaveat");
  const caaResultsBody = document.getElementById("caaResultsBody");
  const breachLeakStatusBadge = document.getElementById("breachLeakStatusBadge");
  const breachLeakCaveat = document.getElementById("breachLeakCaveat");
  const breachLeakResultsBody = document.getElementById("breachLeakResultsBody");
  const breachLeakAttribution = document.getElementById("breachLeakAttribution");
  const originDiscoveryStatusBadge = document.getElementById("originDiscoveryStatusBadge");
  const originDiscoveryCaveat = document.getElementById("originDiscoveryCaveat");
  const originDiscoveryResultsBody = document.getElementById("originDiscoveryResultsBody");
  const hstsPreloadValue = document.getElementById("hstsPreloadValue");
  const headerGradeChip = document.getElementById("headerGradeChip");
  const headerGradeBadge = document.getElementById("headerGradeBadge");
  const headerGradeSummary = document.getElementById("headerGradeSummary");
  const headerGradeTableBody = document.getElementById("headerGradeTableBody");
  const headerGradeDisclaimer = document.getElementById("headerGradeDisclaimer");
  const securityTxtStatusBadge = document.getElementById("securityTxtStatusBadge");
  const securityTxtSignedBadge = document.getElementById("securityTxtSignedBadge");
  const securityTxtBody = document.getElementById("securityTxtBody");
  const HEADER_GRADE_DISCLAIMER =
    "Not an official Mozilla score. Subset of Observatory tests; may differ from the live Observatory result.";
  const advisorPanel = document.getElementById("advisorPanel");
  const advisorStatusBadge = document.getElementById("advisorStatusBadge");
  const advisorNotice = document.getElementById("advisorNotice");
  const advisorSuggestionsList = document.getElementById("advisorSuggestionsList");

  const ADVISOR_MODULE_ACTIONS = {
    cve_lookup: {
      label: "Re-run Scan with CVE Lookup",
      payload: { skip_cve: false },
    },
    takeover_check: {
      label: "Re-run Scan with Takeover Check",
      payload: { skip_takeover_check: false },
    },
    breach_leak: {
      label: "Re-run Scan with Breach/Leak Check",
      payload: { skip_breach_check: false },
    },
    dns_recon: {
      label: "Re-run Scan (Retry DNS & crt.sh)",
      payload: {},
    },
    http_tls: {
      label: "Re-run Scan (HTTP & TLS Check)",
      payload: {},
    },
    passive_checks: {
      label: "Re-run Scan (Passive Checks)",
      payload: {},
    },
    port_check: {
      label: "Re-run Scan (Common Ports Check)",
      payload: {},
    },
    whois_recon: {
      label: "Re-run Scan (WHOIS & DNSSEC)",
      payload: {},
    },
  };
  const historyList = document.getElementById("historyList");
  const refreshHistoryBtn = document.getElementById("refreshHistoryBtn");
  const exportJsonBtn = document.getElementById("exportJsonBtn");
  const exportMdBtn = document.getElementById("exportMdBtn");
  const subdomainSearch = document.getElementById("subdomainSearch");
  const assistantScanSelect = document.getElementById("assistantScanSelect");
  const assistantClearBtn = document.getElementById("assistantClearBtn");
  const assistantMessages = document.getElementById("assistantMessages");
  const assistantEmptyHint = document.getElementById("assistantEmptyHint");
  const assistantForm = document.getElementById("assistantForm");
  const assistantInput = document.getElementById("assistantInput");
  const assistantSendBtn = document.getElementById("assistantSendBtn");
  const assistantCharCount = document.getElementById("assistantCharCount");

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showBanner(message, kind = "info") {
    statusBanner.textContent = message;
    statusBanner.className = `status-banner ${kind}`;
  }

  function hideBanner() {
    statusBanner.className = "status-banner hidden";
    statusBanner.textContent = "";
  }

  function readSavedSidebarCollapsed() {
    try {
      return localStorage.getItem(SIDEBAR_STORAGE_KEY) === "true";
    } catch (_) {
      return false;
    }
  }

  function saveSidebarCollapsed(collapsed) {
    try {
      localStorage.setItem(SIDEBAR_STORAGE_KEY, String(Boolean(collapsed)));
    } catch (_) {
      // Ignore storage failures in restricted browsing contexts.
    }
  }

  function applySidebarState(collapsed, { persist = false, animate = true, restoreFocus = false } = {}) {
    const isCollapsed = Boolean(collapsed);
    if (!animate) {
      appShell.classList.add("no-transition");
    }

    appShell.classList.toggle("sidebar-collapsed", isCollapsed);
    sidebar.setAttribute("aria-hidden", String(isCollapsed));
    sidebar.inert = isCollapsed;
    sidebarCollapseBtn.setAttribute("aria-expanded", String(!isCollapsed));
    sidebarExpandBtn.setAttribute("aria-expanded", String(!isCollapsed));

    if (persist) {
      saveSidebarCollapsed(isCollapsed);
    }

    if (!animate) {
      // Force layout flush before re-enabling transitions so initial render does not animate.
      void appShell.offsetWidth;
      requestAnimationFrame(() => {
        appShell.classList.remove("no-transition");
      });
    }

    if (restoreFocus) {
      if (isCollapsed) {
        sidebarExpandBtn.focus();
      } else {
        sidebarCollapseBtn.focus();
      }
    }
  }

  function initSidebar() {
    const initialCollapsed = mobileMediaQuery.matches ? true : readSavedSidebarCollapsed();
    applySidebarState(initialCollapsed, { persist: false, animate: false });

    sidebarCollapseBtn.addEventListener("click", () => {
      applySidebarState(true, { persist: !mobileMediaQuery.matches, animate: true, restoreFocus: true });
    });

    sidebarExpandBtn.addEventListener("click", () => {
      applySidebarState(false, { persist: !mobileMediaQuery.matches, animate: true, restoreFocus: true });
    });

    const handleViewportChange = (event) => {
      if (event.matches) {
        applySidebarState(true, { persist: false, animate: true });
      } else {
        applySidebarState(readSavedSidebarCollapsed(), { persist: false, animate: true });
      }
    };

    if (typeof mobileMediaQuery.addEventListener === "function") {
      mobileMediaQuery.addEventListener("change", handleViewportChange);
    } else if (typeof mobileMediaQuery.addListener === "function") {
      mobileMediaQuery.addListener(handleViewportChange);
    }
  }

  function setLoading(isLoading) {
    runScanBtn.disabled = isLoading;
    scanSpinner.classList.toggle("hidden", !isLoading);
    runScanBtn.querySelector(".btn-label").textContent = isLoading ? "Scanning..." : "Run Scan";
  }

  function severityBadge(severity) {
    const rawKey = String(severity || "Info").trim().toLowerCase();
    const key = ALLOWED_SEVERITY_CLASSES.has(rawKey) ? rawKey : "info";
    return `<span class="badge badge-${key}">${escapeHtml(severity)}</span>`;
  }

  function scoreColor(score) {
    if (score >= 90) return "#3fb950";
    if (score >= 75) return "#58a6ff";
    if (score >= 60) return "#d29922";
    if (score >= 40) return "#f0883e";
    return "#f85149";
  }

  function renderScoreRing(score) {
    const circle = document.getElementById("scoreRingCircle");
    const radius = 50;
    const circumference = 2 * Math.PI * radius;
    const clamped = Math.max(0, Math.min(100, Number(score) || 0));
    const offset = circumference - (clamped / 100) * circumference;
    circle.style.strokeDasharray = `${circumference}`;
    circle.style.strokeDashoffset = `${offset}`;
    circle.style.stroke = scoreColor(clamped);
    document.getElementById("postureScoreValue").textContent = String(clamped);
  }

  function headerGradeBadgeClass(grade) {
    const g = String(grade || "").trim().toUpperCase();
    if (!g || g === "NOT_GRADED" || g === "NOT GRADED") return "badge-info";
    if (g.startsWith("A")) return "badge-ok";
    if (g.startsWith("B")) return "badge-low";
    if (g.startsWith("C")) return "badge-medium";
    if (g.startsWith("D")) return "badge-high";
    return "badge-critical";
  }

  function formatHeaderGradeChipText(hg) {
    if (!hg || typeof hg !== "object" || !hg.grade || hg.grade === "not_graded") {
      return "Headers: Not graded";
    }
    const scorePart = hg.score !== null && hg.score !== undefined ? ` (${Number(hg.score)})` : "";
    const partialPart = hg.partial ? " · partial" : "";
    return `Headers: ${String(hg.grade)}${scorePart}${partialPart}`;
  }

  function truncateHeaderEvidence(text, maxLen = 200) {
    const str = String(text ?? "");
    if (str.length <= maxLen) return str;
    return `${str.slice(0, maxLen - 3)}...`;
  }

  function renderOverview(scan) {
    const score = scan.score || {};
    const dns = scan.dns || {};
    const openPorts = scan.open_ports || [];
    const techStack = scan.tech_stack || [];
    const counts = score.severity_counts || {};

    document.getElementById("activeTargetTitle").textContent = scan.hostname || scan.target;
    document.getElementById("activeTargetMeta").textContent =
      `Target: ${scan.target} | Scan #${scan.scan_id ?? "local"} | ${scan.scanned_at}`;

    const gradeEl = document.getElementById("gradeBadge");
    gradeEl.textContent = score.grade || "—";
    gradeEl.style.color = scoreColor(score.posture_score ?? 0);

    renderScoreRing(score.posture_score ?? 0);
    document.getElementById("exposureScoreText").textContent =
      `Exposure Risk: ${score.exposure_risk_score ?? 0}/100`;

    if (headerGradeChip) {
      const hg = scan.header_grade;
      if (hg && typeof hg === "object" && Object.keys(hg).length > 0) {
        headerGradeChip.classList.remove("hidden");
        headerGradeChip.className = `badge header-grade-chip ${headerGradeBadgeClass(hg.grade)}`;
        headerGradeChip.textContent = formatHeaderGradeChipText(hg);
        headerGradeChip.title = String(hg.disclaimer || HEADER_GRADE_DISCLAIMER);
      } else {
        headerGradeChip.classList.remove("hidden");
        headerGradeChip.className = "badge badge-info header-grade-chip";
        headerGradeChip.textContent = "Headers: Not graded";
        headerGradeChip.title = HEADER_GRADE_DISCLAIMER;
      }
    }

    const riskEl = document.getElementById("riskLevelValue");
    riskEl.textContent = score.risk_level || "—";
    riskEl.style.color = scoreColor(score.posture_score ?? 0);

    document.getElementById("deductionsText").textContent = `${score.total_deductions ?? 0} pts deducted`;
    document.getElementById("subdomainsCountValue").textContent = String((dns.subdomains || []).length);

    const sensitiveCount = openPorts.filter((p) => p.is_sensitive).length;
    document.getElementById("openPortsCountValue").textContent = String(openPorts.length);
    document.getElementById("sensitivePortsHint").textContent =
      sensitiveCount > 0 ? `${sensitiveCount} sensitive port(s)` : "No sensitive ports";

    document.getElementById("techCountValue").textContent = String(techStack.length);
    document.getElementById("findingsCountValue").textContent = String(score.findings_count ?? 0);
    document.getElementById("criticalHighHint").textContent =
      `${counts.Critical || 0} Critical / ${counts.High || 0} High`;

    const httpTls = scan.http_tls || {};
    const wafSignals = Array.isArray(scan.waf_signals)
      ? scan.waf_signals
      : Array.isArray(httpTls.waf_signals)
        ? httpTls.waf_signals
        : [];
    const cleanSignals = wafSignals
      .map((sig) => String(sig ?? "").trim())
      .filter(Boolean);

    if (score.cdn_waf_detected === true) {
      if (scoreCard) scoreCard.classList.add("has-cdn-waf");
      cdnWafIndicator.classList.remove("hidden");
      cdnWafBadge.textContent = "CDN/WAF detected: results may reflect the edge, not the origin.";
      if (cleanSignals.length > 0) {
        cdnWafBadge.title = `WAF signals: ${cleanSignals.join(", ")}`;
        const signalNodes = cleanSignals.map((sig) => {
          const li = document.createElement("li");
          li.className = "waf-signal-pill";
          li.textContent = sig;
          return li;
        });
        wafSignalsList.replaceChildren(...signalNodes);
        wafSignalsList.classList.remove("hidden");
      } else {
        cdnWafBadge.title = "Detected via passive CDN/WAF technology fingerprint.";
        wafSignalsList.replaceChildren();
        wafSignalsList.classList.add("hidden");
      }
    } else {
      if (scoreCard) scoreCard.classList.remove("has-cdn-waf");
      cdnWafIndicator.classList.add("hidden");
      wafSignalsList.replaceChildren();
      wafSignalsList.classList.add("hidden");
    }
  }

  function renderFindingsTable(scan) {
    const tbody = document.getElementById("findingsTableBody");
    const findings = (scan.score && scan.score.findings) || [];
    const filtered = activeSeverityFilter === "All"
      ? findings
      : findings.filter((f) => f.severity === activeSeverityFilter);

    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-hint">No findings matching filter "${escapeHtml(activeSeverityFilter)}".</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .map(
        (f) => `
      <tr>
        <td>${severityBadge(f.severity)}</td>
        <td>
          <div class="mono">${escapeHtml(f.rule_id)}</div>
          <div class="muted">${escapeHtml(f.category)}</div>
        </td>
        <td>
          <strong>${escapeHtml(f.title)}</strong>
          <div class="muted">${escapeHtml(f.evidence)}</div>
        </td>
        <td class="mono">-${escapeHtml(f.points_deducted)}</td>
        <td>
          <details class="remediation-details">
            <summary>View remediation</summary>
            <p>${escapeHtml(f.remediation)}</p>
          </details>
        </td>
      </tr>`
      )
      .join("");
  }

  function renderSubdomainsAndDns(scan) {
    const dns = scan.dns || {};
    const subs = dns.subdomains || [];
    const query = (subdomainSearch.value || "").trim().toLowerCase();
    const filteredSubs = query ? subs.filter((s) => s.toLowerCase().includes(query)) : subs;

    const subContainer = document.getElementById("subdomainsContainer");
    if (!filteredSubs.length) {
      subContainer.innerHTML = `<p class="empty-hint">${subs.length ? "No matching subdomains." : "No subdomains discovered via crt.sh."}</p>`;
    } else {
      subContainer.innerHTML = filteredSubs
        .map((sub) => `<div class="subdomain-item">${escapeHtml(sub)}</div>`)
        .join("");
    }

    const recordsContainer = document.getElementById("dnsRecordsContainer");
    const records = dns.records || {};
    const types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"];
    recordsContainer.innerHTML = types
      .map((rtype) => {
        const vals = Array.isArray(records[rtype]) ? records[rtype] : [];
        const body = vals.length
          ? `<ul>${vals.map((v) => `<li>${escapeHtml(v)}</li>`).join("")}</ul>`
          : `<div class="muted">None recorded</div>`;
        return `<div class="dns-group"><strong>${escapeHtml(rtype)}</strong>${body}</div>`;
      })
      .join("");
  }

  function renderWhoisAndTech(scan) {
    const whois = scan.whois || {};
    const whoisEl = document.getElementById("whoisDetails");
    const nameservers = Array.isArray(whois.nameservers) ? whois.nameservers : [];
    const nsText = nameservers.length ? nameservers.join(", ") : "N/A";
    const rows = [
      ["Registrar", whois.registrar || "N/A"],
      ["Creation Date", whois.creation_date || "N/A"],
      ["Expiration Date", whois.expiration_date || "N/A"],
      [
        "Days Until Expiry",
        whois.days_until_expiration !== null && whois.days_until_expiration !== undefined
          ? `${whois.days_until_expiration} day(s)`
          : "N/A",
      ],
      [
        "Domain Age",
        whois.domain_age_days !== null && whois.domain_age_days !== undefined
          ? `${whois.domain_age_days} day(s)`
          : "N/A",
      ],
      ["DNSSEC Status", whois.dnssec_status || "unknown"],
      ["Nameservers", nsText],
      ["WHOIS Note", whois.error || "OK"],
    ];
    whoisEl.innerHTML = rows
      .map(([k, v]) => `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd>`)
      .join("");

    const techContainer = document.getElementById("techStackContainer");
    const techList = scan.tech_stack || [];
    if (!techList.length) {
      techContainer.innerHTML = `<p class="empty-hint">No technologies detected passively.</p>`;
      return;
    }

    const grouped = {};
    for (const item of techList) {
      if (!item || typeof item !== "object") continue;
      const cat = item.category || "Other";
      grouped[cat] = grouped[cat] || [];
      grouped[cat].push(item);
    }

    techContainer.innerHTML = Object.entries(grouped)
      .map(
        ([category, items]) => `
        <div>
          <div class="tech-category-title">${escapeHtml(category)}</div>
          <div class="tech-badges">
            ${items
              .map(
                (t) =>
                  `<span class="tech-badge" title="${escapeHtml(t.evidence || "")}">${escapeHtml(t.name)}${
                    t.version ? `<span class="ver">${escapeHtml(t.version)}</span>` : ""
                  }</span>`
              )
              .join("")}
          </div>
        </div>`
      )
      .join("");
  }

  function renderPorts(scan) {
    const tbody = document.getElementById("portsTableBody");
    const ports = scan.open_ports || [];
    if (!ports.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-hint">None of the 14 bounded common ports responded as open.</td></tr>`;
      return;
    }
    tbody.innerHTML = ports
      .map(
        (p) => `
      <tr>
        <td class="mono">${escapeHtml(p.port)}</td>
        <td>${escapeHtml(p.service)}</td>
        <td><span class="badge badge-info">${escapeHtml(p.state)}</span></td>
        <td>${
          p.is_sensitive
            ? `<span class="badge badge-high">Sensitive</span>`
            : `<span class="badge badge-ok">Standard</span>`
        }</td>
        <td class="mono">${escapeHtml(p.banner || "—")}</td>
      </tr>`
      )
      .join("");
  }

  function formatHstsPreloadLabel(listStatus) {
    const norm = String(listStatus || "").trim().toLowerCase();
    if (norm === "preloaded") return "preloaded";
    if (norm === "pending") return "pending";
    if (norm === "not_preloaded" || norm === "not preloaded") return "not preloaded";
    return "unknown";
  }

  function renderHstsPreloadRow(scan) {
    if (!hstsPreloadValue) return;
    hstsPreloadValue.replaceChildren();

    const preload = (scan && scan.hsts_preload) || {};
    const collectorStatus = String(
      (scan && scan.hsts_preload_status) || preload.hsts_preload_status || "unknown"
    ).trim().toLowerCase();
    const label = formatHstsPreloadLabel(preload.list_status);

    const summary = document.createElement("div");
    summary.className = "hsts-preload-summary";

    const statusBadge = document.createElement("span");
    statusBadge.className = label === "preloaded"
      ? "badge badge-ok"
      : label === "pending"
        ? "badge badge-info"
        : label === "not preloaded"
          ? (preload.meets_requirements ? "badge badge-low" : "badge badge-medium")
          : (collectorStatus === "unavailable" ? "badge badge-medium" : "badge badge-info");
    statusBadge.textContent = label;
    summary.appendChild(statusBadge);

    if (collectorStatus === "skipped" || collectorStatus === "skipped_ip") {
      const hint = document.createElement("span");
      hint.className = "muted";
      hint.textContent = collectorStatus === "skipped" ? "(skipped)" : "(IP literal skipped)";
      summary.appendChild(hint);
    } else if (preload.from_cache) {
      const hint = document.createElement("span");
      hint.className = "muted";
      hint.textContent = "(cached 24h)";
      summary.appendChild(hint);
    }

    const maxAge = preload.max_age !== null && preload.max_age !== undefined
      ? Number(preload.max_age)
      : null;
    if (preload.header_present && maxAge !== null && maxAge < 300) {
      const shortBadge = document.createElement("span");
      shortBadge.className = "badge badge-medium";
      shortBadge.textContent = `Short max-age (${maxAge}s < 300s)`;
      summary.appendChild(shortBadge);
    }

    hstsPreloadValue.appendChild(summary);

    const rawHeader = preload.header_value
      || (scan && scan.http_tls && scan.http_tls.security_headers && scan.http_tls.security_headers["Strict-Transport-Security"])
      || null;
    if (rawHeader) {
      const code = document.createElement("code");
      code.className = "record-code";
      code.textContent = String(rawHeader);
      hstsPreloadValue.appendChild(code);
    } else {
      const missingHeader = document.createElement("div");
      missingHeader.className = "muted";
      missingHeader.textContent = "Strict-Transport-Security header: missing";
      hstsPreloadValue.appendChild(missingHeader);
    }

    const directivesWrap = document.createElement("div");
    directivesWrap.className = "hsts-directives";
    const checks = [
      ["max-age >= 31536000", Boolean(preload.max_age_valid)],
      ["includeSubDomains", Boolean(preload.include_subdomains)],
      ["preload", Boolean(preload.preload)],
    ];
    for (const [name, present] of checks) {
      const pill = document.createElement("span");
      pill.className = present ? "badge badge-ok" : "badge badge-medium";
      pill.textContent = `${name}: ${present ? "present" : "missing"}`;
      directivesWrap.appendChild(pill);
    }
    hstsPreloadValue.appendChild(directivesWrap);
  }

  function buildSafeHttpsUrl(rawValue) {
    const clean = String(rawValue ?? "").trim();
    if (!clean || /[\s"'<>\\]/.test(clean) || !/^https:\/\//i.test(clean)) {
      return null;
    }
    try {
      const parsedUrl = new URL(clean);
      if (parsedUrl.protocol !== "https:" || !parsedUrl.hostname) {
        return null;
      }
      return parsedUrl.href;
    } catch (_) {
      return null;
    }
  }

  function createSecurityTxtValueNode(rawValue) {
    const text = String(rawValue ?? "");
    const safeHref = buildSafeHttpsUrl(text);
    if (safeHref) {
      const link = document.createElement("a");
      link.href = safeHref;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.className = "nvd-link mono";
      link.textContent = text.trim();
      return link;
    }
    const span = document.createElement("span");
    span.className = "mono";
    span.textContent = text;
    return span;
  }

  function appendSecurityTxtKvRow(dl, labelText, buildValueFn) {
    const dt = document.createElement("dt");
    dt.textContent = labelText;
    const dd = document.createElement("dd");
    buildValueFn(dd);
    dl.appendChild(dt);
    dl.appendChild(dd);
  }

  function appendSecurityTxtValuesList(dd, values, emptyLabel = "None") {
    const items = Array.isArray(values) ? values.filter((v) => v !== null && v !== undefined && String(v) !== "") : [];
    if (!items.length) {
      const empty = document.createElement("span");
      empty.className = "muted";
      empty.textContent = emptyLabel;
      dd.appendChild(empty);
      return;
    }
    const ul = document.createElement("ul");
    ul.className = "security-txt-values-list";
    for (const val of items) {
      const li = document.createElement("li");
      li.appendChild(createSecurityTxtValueNode(val));
      ul.appendChild(li);
    }
    dd.appendChild(ul);
  }

  function formatSecurityTxtIssue(issue) {
    if (issue && typeof issue === "object") {
      const code = issue.code ? `[${String(issue.code)}] ` : "";
      const msg = String(issue.message || "");
      const line = issue.line ? ` (${String(issue.line)})` : "";
      return `${code}${msg}${line}`.trim();
    }
    return String(issue ?? "");
  }

  function renderSecurityTxtCard(scan) {
    if (!securityTxtBody || !securityTxtStatusBadge) return;
    securityTxtBody.replaceChildren();

    const passive = (scan && scan.passive_checks) || {};
    const secTxt = passive.security_txt || {};
    const parsed = secTxt.parsed && typeof secTxt.parsed === "object" ? secTxt.parsed : null;
    const expires = parsed && parsed.expires && typeof parsed.expires === "object" ? parsed.expires : null;
    const fields = parsed && parsed.fields && typeof parsed.fields === "object" ? parsed.fields : {};

    const rawStatus = String(secTxt.status || "").trim().toLowerCase();
    const hasWafBlock = Boolean(
      rawStatus === "unknown"
      || secTxt.waf_blocked
      || (!secTxt.present && Array.isArray(secTxt.waf_signals) && secTxt.waf_signals.length > 0)
    );

    let statusLabel = "Missing";
    let statusBadgeClass = "badge-low";
    if (hasWafBlock) {
      statusLabel = "Unknown (blocked)";
      statusBadgeClass = "badge-medium";
    } else if (rawStatus === "unreachable") {
      statusLabel = "Unknown (blocked)";
      statusBadgeClass = "badge-info";
    } else if (!secTxt.present) {
      statusLabel = "Missing";
      statusBadgeClass = "badge-low";
    } else if (rawStatus === "too_large" || (parsed && parsed.status === "too_large")) {
      statusLabel = "Too large";
      statusBadgeClass = "badge-medium";
    } else if (rawStatus === "expired" || (expires && expires.status === "expired")) {
      statusLabel = "Expired";
      statusBadgeClass = "badge-medium";
    } else if (rawStatus === "invalid" || (parsed && parsed.status === "invalid")) {
      statusLabel = "Invalid";
      statusBadgeClass = "badge-high";
    } else {
      statusLabel = "Valid";
      statusBadgeClass = "badge-ok";
    }

    securityTxtStatusBadge.className = `badge ${statusBadgeClass}`;
    securityTxtStatusBadge.textContent = statusLabel;

    if (securityTxtSignedBadge) {
      if (secTxt.present && parsed && parsed.status !== "too_large" && rawStatus !== "too_large") {
        securityTxtSignedBadge.classList.remove("hidden");
        securityTxtSignedBadge.className = "badge badge-info";
        securityTxtSignedBadge.textContent = parsed.signed ? "Signed (unverified)" : "Unsigned (unverified)";
      } else {
        securityTxtSignedBadge.classList.add("hidden");
        securityTxtSignedBadge.textContent = "";
      }
    }

    const dl = document.createElement("dl");
    dl.className = "kv-list";

    appendSecurityTxtKvRow(dl, "Location", (dd) => {
      if (secTxt.present) {
        const loc = secTxt.location ? String(secTxt.location) : "";
        const path = secTxt.path ? String(secTxt.path) : "";
        const text = loc && path ? `${loc} (${path})` : (loc || path || "Present");
        const span = document.createElement("span");
        span.className = "mono";
        span.textContent = text;
        dd.appendChild(span);
      } else {
        const span = document.createElement("span");
        span.className = "muted";
        span.textContent = hasWafBlock ? "Blocked / unverified" : "Not found at /.well-known/security.txt or /security.txt";
        dd.appendChild(span);
      }
    });

    if (secTxt.final_url) {
      appendSecurityTxtKvRow(dl, "Final URL", (dd) => {
        dd.appendChild(createSecurityTxtValueNode(secTxt.final_url));
        const metaWrap = document.createElement("div");
        metaWrap.className = "security-txt-meta-badges";
        if (typeof secTxt.https === "boolean") {
          const httpsBadge = document.createElement("span");
          httpsBadge.className = secTxt.https && !secTxt.redirected_to_http ? "badge badge-ok" : "badge badge-high";
          httpsBadge.textContent = secTxt.https && !secTxt.redirected_to_http ? "HTTPS" : "HTTP / Redirected to HTTP";
          metaWrap.appendChild(httpsBadge);
        }
        if (typeof secTxt.content_type_ok === "boolean") {
          const ctBadge = document.createElement("span");
          ctBadge.className = secTxt.content_type_ok ? "badge badge-ok" : "badge badge-info";
          ctBadge.textContent = secTxt.content_type_ok ? "text/plain; charset=utf-8" : "Wrong/Missing Content-Type";
          metaWrap.appendChild(ctBadge);
        }
        if (metaWrap.children.length) {
          dd.appendChild(metaWrap);
        }
      });
    }

    if (parsed && (parsed.status === "too_large" || rawStatus === "too_large")) {
      appendSecurityTxtKvRow(dl, "Size Limit", (dd) => {
        dd.textContent = String(
          parsed.too_large_reason || "File exceeds RFC 9116 section 5.4 size limits (32 KB, 1,000 lines, or 2,048 chars/field)."
        );
      });
    } else if (parsed) {
      appendSecurityTxtKvRow(dl, "Expires", (dd) => {
        const expVal = expires && expires.value ? String(expires.value) : null;
        const expDays = expires && expires.days_remaining !== null && expires.days_remaining !== undefined
          ? Number(expires.days_remaining)
          : null;
        const expStatus = expires && expires.status ? String(expires.status) : "missing";
        if (expVal) {
          const daysPart = expDays !== null && !Number.isNaN(expDays) ? ` (${expDays} days remaining)` : "";
          dd.textContent = `${expVal}${daysPart} — ${expStatus}`;
        } else {
          dd.textContent = `Missing (${expStatus})`;
        }
      });

      appendSecurityTxtKvRow(dl, "Contacts", (dd) => appendSecurityTxtValuesList(dd, fields.contact));
      appendSecurityTxtKvRow(dl, "Policy", (dd) => appendSecurityTxtValuesList(dd, fields.policy));
      appendSecurityTxtKvRow(dl, "Acknowledgments", (dd) => appendSecurityTxtValuesList(dd, fields.acknowledgments));
      appendSecurityTxtKvRow(dl, "Hiring", (dd) => appendSecurityTxtValuesList(dd, fields.hiring));
      appendSecurityTxtKvRow(dl, "Encryption", (dd) => appendSecurityTxtValuesList(dd, fields.encryption));

      const canonicals = Array.isArray(fields.canonical) ? fields.canonical : [];
      if (canonicals.length) {
        appendSecurityTxtKvRow(dl, "Canonical", (dd) => {
          appendSecurityTxtValuesList(dd, canonicals);
          if (parsed.canonical_matches_url === false) {
            const note = document.createElement("div");
            note.className = "record-subnote";
            note.textContent = "Fetched URL is not listed in Canonical.";
            dd.appendChild(note);
          }
        });
      }

      const langs = Array.isArray(fields.preferred_languages) ? fields.preferred_languages : [];
      if (langs.length) {
        appendSecurityTxtKvRow(dl, "Preferred-Languages", (dd) => {
          dd.textContent = langs.join(", ");
        });
      }

      const unknownFields = Array.isArray(parsed.unknown_fields) ? parsed.unknown_fields : [];
      if (unknownFields.length) {
        appendSecurityTxtKvRow(dl, "Unknown Fields", (dd) => {
          dd.textContent = unknownFields.join(", ");
        });
      }

      const errorsList = Array.isArray(parsed.errors) ? parsed.errors.map(formatSecurityTxtIssue).filter(Boolean) : [];
      appendSecurityTxtKvRow(dl, "Errors", (dd) => {
        if (!errorsList.length) {
          const ok = document.createElement("span");
          ok.className = "muted";
          ok.textContent = "None";
          dd.appendChild(ok);
        } else {
          appendPlainMessagesList(dd, errorsList, "panel-errors-list");
        }
      });

      const warningsList = Array.isArray(parsed.warnings) ? parsed.warnings.map(formatSecurityTxtIssue).filter(Boolean) : [];
      appendSecurityTxtKvRow(dl, "Warnings", (dd) => {
        if (!warningsList.length) {
          const ok = document.createElement("span");
          ok.className = "muted";
          ok.textContent = "None";
          dd.appendChild(ok);
        } else {
          appendPlainMessagesList(dd, warningsList, "panel-notes-list");
        }
      });
    }

    securityTxtBody.appendChild(dl);
  }

  function renderHeaderGradeCard(scan) {
    if (!headerGradeTableBody || !headerGradeBadge) return;
    headerGradeTableBody.replaceChildren();

    const hg = (scan && scan.header_grade) || {};
    const disclaimer = String(hg.disclaimer || HEADER_GRADE_DISCLAIMER);
    if (headerGradeDisclaimer) {
      headerGradeDisclaimer.textContent = disclaimer;
    }

    if (!hg || typeof hg !== "object" || !hg.grade) {
      headerGradeBadge.className = "badge badge-info";
      headerGradeBadge.textContent = "Not graded";
      if (headerGradeSummary) {
        headerGradeSummary.textContent = "";
        headerGradeSummary.classList.add("hidden");
      }
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 4;
      td.className = "empty-hint";
      td.textContent = "No Observatory-style header grade recorded for this scan.";
      tr.appendChild(td);
      headerGradeTableBody.appendChild(tr);
      return;
    }

    const gradeStr = String(hg.grade);
    const tests = Array.isArray(hg.tests) ? hg.tests : [];
    const naCount = hg.not_assessed_count !== undefined && hg.not_assessed_count !== null
      ? Number(hg.not_assessed_count)
      : tests.filter((t) => t && t.status === "not_assessed").length;

    headerGradeBadge.className = `badge ${headerGradeBadgeClass(gradeStr)}`;
    if (gradeStr === "not_graded") {
      headerGradeBadge.textContent = "Not graded";
    } else {
      const scoreText = hg.score !== null && hg.score !== undefined ? ` (${Number(hg.score)})` : "";
      const partialText = hg.partial
        ? ` — partial (${naCount} ${naCount === 1 ? "test" : "tests"} not assessed)`
        : "";
      headerGradeBadge.textContent = `${gradeStr}${scoreText}${partialText}`;
    }

    if (headerGradeSummary) {
      if (gradeStr === "not_graded") {
        headerGradeSummary.textContent = String(hg.not_graded_reason || "Main-page response was not obtained or was blocked.");
      } else {
        const penScore = hg.score_after_penalties !== null && hg.score_after_penalties !== undefined
          ? `${Number(hg.score_after_penalties)}/100`
          : "N/A";
        const bonusStr = hg.bonus_applied ? "Yes" : "No";
        headerGradeSummary.textContent = `Score after penalties: ${penScore} | Bonuses applied: ${bonusStr}`;
      }
      headerGradeSummary.classList.remove("hidden");
    }

    if (!tests.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 4;
      td.className = "empty-hint";
      td.textContent = "No per-header tests recorded.";
      tr.appendChild(td);
      headerGradeTableBody.appendChild(tr);
      return;
    }

    for (const item of tests) {
      if (!item || typeof item !== "object") continue;
      const isNotAssessed = String(item.status || "").toLowerCase() === "not_assessed";
      const tr = document.createElement("tr");
      if (isNotAssessed) {
        tr.className = "row-not-assessed";
      }

      const nameTd = document.createElement("td");
      nameTd.textContent = String(item.name || "");
      tr.appendChild(nameTd);

      const resTd = document.createElement("td");
      const code = document.createElement("code");
      code.className = "record-code";
      code.textContent = String(item.result || "");
      resTd.appendChild(code);
      if (isNotAssessed && item.reason) {
        const reasonEl = document.createElement("div");
        reasonEl.className = "record-subnote";
        reasonEl.textContent = String(item.reason);
        resTd.appendChild(reasonEl);
      } else if (item.evidence) {
        const evEl = document.createElement("div");
        evEl.className = "record-subnote";
        evEl.textContent = truncateHeaderEvidence(item.evidence, 200);
        resTd.appendChild(evEl);
      }
      tr.appendChild(resTd);

      const modTd = document.createElement("td");
      const modBadge = document.createElement("span");
      const modVal = Number(item.modifier || 0);
      if (isNotAssessed) {
        modBadge.className = "badge badge-info";
        modBadge.textContent = "—";
      } else if (modVal > 0) {
        modBadge.className = "badge badge-ok";
        modBadge.textContent = `+${modVal}`;
      } else if (modVal === 0) {
        modBadge.className = "badge badge-info";
        modBadge.textContent = "0";
      } else if (modVal <= -20) {
        modBadge.className = "badge badge-critical";
        modBadge.textContent = String(modVal);
      } else {
        modBadge.className = "badge badge-medium";
        modBadge.textContent = String(modVal);
      }
      modTd.appendChild(modBadge);
      tr.appendChild(modTd);

      const statusTd = document.createElement("td");
      const statusBadge = document.createElement("span");
      statusBadge.className = isNotAssessed ? "badge badge-info" : "badge badge-ok";
      statusBadge.textContent = isNotAssessed ? "not_assessed" : "assessed";
      statusTd.appendChild(statusBadge);
      tr.appendChild(statusTd);

      headerGradeTableBody.appendChild(tr);
    }
  }

  function renderHttpAndTls(scan) {
    const tls = scan.http_tls || {};
    const tlsEl = document.getElementById("tlsDetails");
    const tlsRows = [
      ["Final URL", tls.final_url || "N/A"],
      ["HTTP Status", tls.status_code ?? "N/A"],
      ["HTTPS Supported", tls.https_supported ? "Yes" : "No"],
      ["TLS Version", tls.tls_version || "N/A"],
      ["Cipher Suite", tls.cipher_suite || "N/A"],
      ["Certificate Status", tls.cert_status || "unknown"],
      ["Issuer", tls.cert_issuer || "N/A"],
      ["Subject", tls.cert_subject || "N/A"],
      ["Valid Until", tls.cert_valid_until || "N/A"],
      [
        "Days Remaining",
        tls.cert_days_remaining !== null && tls.cert_days_remaining !== undefined
          ? `${tls.cert_days_remaining} day(s)`
          : "N/A",
      ],
      ["HTTP -> HTTPS Redirect", tls.http_redirects_to_https ? "Yes" : "No"],
    ];
    tlsEl.innerHTML = tlsRows
      .map(([k, v]) => `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd>`)
      .join("");
    renderHstsPreloadRow(scan);

    const headersList = document.getElementById("headersChecklist");
    const secHeaders = tls.security_headers || {};
    const banners = tls.server_banners || {};
    const headerRows = Object.entries(secHeaders).map(([name, val]) => {
      const badge = val
        ? `<span class="badge badge-ok">Present</span>`
        : `<span class="badge badge-medium">Missing</span>`;
      return `
        <div class="header-row">
          <div>
            <strong>${escapeHtml(name)}</strong>
            <div class="header-val">${escapeHtml(val || "Not set")}</div>
          </div>
          ${badge}
        </div>`;
    });
    const bannerRows = Object.entries(banners).map(
      ([name, val]) => `
        <div class="header-row">
          <div>
            <strong>${escapeHtml(name)} (Banner)</strong>
            <div class="header-val">${escapeHtml(val)}</div>
          </div>
          <span class="badge badge-info">Exposed</span>
        </div>`
    );
    headersList.innerHTML = [...headerRows, ...bannerRows].join("") || `<p class="empty-hint">No HTTP headers captured.</p>`;

    const passive = scan.passive_checks || {};
    const robots = passive.robots_txt || {};
    const exposed = (passive.exposed_paths || []).filter((p) => p.exposed);
    const mixed = passive.mixed_content || [];

    const passiveRows = [
      ["robots.txt", robots.present ? `Present (${robots.disallow_count} Disallow rules)` : "Not found"],
      [
        "Exposed Sensitive Paths",
        exposed.length ? exposed.map((e) => `${e.path} (HTTP ${e.status_code})`).join(", ") : "None exposed",
      ],
      ["Mixed Content Items", mixed.length ? `${mixed.length} insecure http:// subresource(s)` : "None detected"],
    ];
    document.getElementById("passiveSignals").innerHTML = passiveRows
      .map(([k, v]) => `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd>`)
      .join("");
    renderHeaderGradeCard(scan);
    renderSecurityTxtCard(scan);

    const cookiesBody = document.getElementById("cookiesTableBody");
    const cookies = passive.cookies || [];
    if (!cookies.length) {
      cookiesBody.innerHTML = `<tr><td colspan="5" class="empty-hint">No Set-Cookie headers observed on landing response.</td></tr>`;
    } else {
      cookiesBody.innerHTML = cookies
        .map(
          (c) => `
        <tr>
          <td class="mono">${escapeHtml(c.name)}</td>
          <td>${c.is_session_cookie ? `<span class="badge badge-medium">Session/Auth</span>` : `<span class="badge badge-info">General</span>`}</td>
          <td>${c.secure ? `<span class="badge badge-ok">Yes</span>` : `<span class="badge badge-high">No</span>`}</td>
          <td>${c.httponly ? `<span class="badge badge-ok">Yes</span>` : `<span class="badge badge-high">No</span>`}</td>
          <td class="mono">${escapeHtml(c.samesite || "Unset")}</td>
        </tr>`
        )
        .join("");
    }
  }

  function appendPlainMessagesList(container, items, className = "panel-notes-list") {
    const clean = (Array.isArray(items) ? items : [])
      .map((entry) => String(entry ?? "").trim())
      .filter(Boolean);
    if (!clean.length) return;
    const ul = document.createElement("ul");
    ul.className = className;
    for (const msg of clean) {
      const li = document.createElement("li");
      li.textContent = msg;
      ul.appendChild(li);
    }
    container.appendChild(ul);
  }

  function buildSafeNvdUrl(cveId) {
    const clean = String(cveId ?? "").trim();
    if (!clean || /^javascript:/i.test(clean) || !VALID_CVE_ID_RE.test(clean)) {
      return null;
    }
    return `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(clean.toUpperCase())}`;
  }

  function renderCveTable(container, matches) {
    const rows = [];
    for (const match of matches) {
      if (!match || typeof match !== "object") continue;
      const matchTech = String(match.tech_name || "").trim();
      const matchVersion = String(match.version || "").trim();
      const matchProduct = String(match.product || "").trim();
      const cves = Array.isArray(match.cves) ? match.cves : [];

      for (const cve of cves) {
        if (!cve || typeof cve !== "object") continue;
        const cveId = String(cve.cve_id || "").trim();
        if (!cveId) continue;
        const techName = String(cve.tech_name || matchTech || "Unknown").trim();
        const techVer = String(cve.tech_version || matchVersion || "").trim();
        const productName = String(cve.product || matchProduct || "").trim();
        const cvssRaw = cve.cvss_score;
        const cvssNum = typeof cvssRaw === "number"
          ? cvssRaw
          : (cvssRaw !== null && cvssRaw !== undefined && cvssRaw !== "" && !Number.isNaN(Number(cvssRaw))
            ? Number(cvssRaw)
            : null);
        const cvssSeverity = String(cve.cvss_severity || "").trim();
        const description = String(cve.description || "").trim();
        rows.push({
          cveId,
          cvssNum,
          cvssSeverity,
          techName,
          techVer,
          productName,
          description,
        });
      }
    }

    if (!rows.length) {
      return false;
    }

    const tableWrap = document.createElement("div");
    tableWrap.className = "table-wrap";
    const table = document.createElement("table");
    table.className = "data-table";

    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");
    for (const label of ["CVE ID", "CVSS Score", "Product & Version", "Details"]) {
      const th = document.createElement("th");
      th.textContent = label;
      headRow.appendChild(th);
    }
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    for (const row of rows) {
      const tr = document.createElement("tr");

      const idTd = document.createElement("td");
      idTd.className = "mono";
      const safeNvdUrl = buildSafeNvdUrl(row.cveId);
      if (safeNvdUrl) {
        const link = document.createElement("a");
        link.href = safeNvdUrl;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.className = "nvd-link";
        link.textContent = row.cveId;
        idTd.appendChild(link);
      } else {
        const span = document.createElement("span");
        span.className = "cve-id-text";
        span.textContent = row.cveId;
        idTd.appendChild(span);
      }
      tr.appendChild(idTd);

      const cvssTd = document.createElement("td");
      const cvssBadge = document.createElement("span");
      const scoreClass = row.cvssNum === null
        ? "badge-info"
        : row.cvssNum >= 9.0
          ? "badge-critical"
          : row.cvssNum >= 7.0
            ? "badge-high"
            : row.cvssNum >= 4.0
              ? "badge-medium"
              : "badge-low";
      cvssBadge.className = `badge ${scoreClass}`;
      const scoreLabel = row.cvssNum !== null ? row.cvssNum.toFixed(1) : "Unscored";
      cvssBadge.textContent = row.cvssSeverity ? `${scoreLabel} (${row.cvssSeverity})` : scoreLabel;
      cvssTd.appendChild(cvssBadge);
      tr.appendChild(cvssTd);

      const prodTd = document.createElement("td");
      const prodLabel = row.techVer ? `${row.techName} ${row.techVer}` : row.techName;
      const prodTitle = document.createElement("strong");
      prodTitle.textContent = prodLabel;
      prodTd.appendChild(prodTitle);
      if (row.productName && row.productName.toLowerCase() !== row.techName.toLowerCase()) {
        const cpeProd = document.createElement("div");
        cpeProd.className = "muted mono";
        cpeProd.textContent = row.productName;
        prodTd.appendChild(cpeProd);
      }
      tr.appendChild(prodTd);

      const descTd = document.createElement("td");
      descTd.className = "muted";
      descTd.textContent = row.description || "See NVD detail page for full advisory.";
      tr.appendChild(descTd);

      tbody.appendChild(tr);
    }

    table.appendChild(tbody);
    tableWrap.appendChild(table);
    container.appendChild(tableWrap);
    return true;
  }

  function renderCvePanel(scan) {
    const cveResults = (scan && scan.cve_results) || {};
    const rawStatus = scan.cve_lookup_status || cveResults.cve_lookup_status || "unknown";
    const status = String(rawStatus).trim().toLowerCase();
    const matches = Array.isArray(cveResults.matches) ? cveResults.matches : [];
    const notes = Array.isArray(cveResults.notes) ? cveResults.notes : [];
    const errors = Array.isArray(cveResults.errors) ? cveResults.errors : [];

    cveStatusBadge.className = status === "ok"
      ? "badge badge-ok"
      : status === "skipped"
        ? "badge badge-info"
        : "badge badge-medium";
    cveStatusBadge.textContent = String(rawStatus);

    cveCaveat.classList.add("hidden");
    cveCaveat.textContent = "";
    cveResultsBody.replaceChildren();

    if (status === "ok") {
      const renderedMatches = renderCveTable(cveResultsBody, matches);
      if (renderedMatches) {
        cveCaveat.textContent =
          "Heuristic match based on passive version-string matching; banners and assets may reflect vendor-backported patches or custom builds. Verify manually against the linked NVD CVE before treating as confirmed.";
        cveCaveat.classList.remove("hidden");
      } else {
        const msg = document.createElement("p");
        msg.className = "empty-hint";
        msg.textContent = "No known CVEs matched the detected versions.";
        cveResultsBody.appendChild(msg);
      }
      appendPlainMessagesList(cveResultsBody, notes);
      return;
    }

    if (status === "unavailable" || status === "skipped") {
      const msg = document.createElement("p");
      msg.className = "empty-hint";
      msg.textContent = status === "skipped"
        ? "Status: skipped — CVE lookup was skipped for this scan."
        : "Status: unavailable — NVD API could not be reached.";
      cveResultsBody.appendChild(msg);
      appendPlainMessagesList(cveResultsBody, notes);
      appendPlainMessagesList(cveResultsBody, errors, "panel-errors-list");
      return;
    }

    const fallbackMsg = document.createElement("p");
    fallbackMsg.className = "empty-hint";
    fallbackMsg.textContent = `CVE lookup status: ${String(rawStatus)}`;
    cveResultsBody.appendChild(fallbackMsg);
    if (matches.length > 0 && renderCveTable(cveResultsBody, matches)) {
      cveCaveat.textContent =
        "Heuristic match based on passive version-string matching; verify manually against the linked NVD CVE before treating as confirmed.";
      cveCaveat.classList.remove("hidden");
    }
    appendPlainMessagesList(cveResultsBody, notes);
    appendPlainMessagesList(cveResultsBody, errors, "panel-errors-list");
  }

  function formatTakeoverSignal(cand) {
    const rawSignal = String(cand.signal || "").trim().toLowerCase();
    if (rawSignal === "nxdomain" || cand.nxdomain === true) {
      return "NXDOMAIN";
    }
    if (rawSignal === "http_fingerprint") {
      return cand.http_status !== null && cand.http_status !== undefined
        ? `HTTP fingerprint (HTTP ${cand.http_status})`
        : "HTTP fingerprint";
    }
    return rawSignal || "unknown";
  }

  function renderTakeoverPanel(scan) {
    const takeover = (scan && scan.takeover_results) || {};
    const rawStatus = scan.takeover_check_status || takeover.takeover_check_status || "unknown";
    const status = String(rawStatus).trim().toLowerCase();
    const candidates = Array.isArray(takeover.candidates) ? takeover.candidates : [];
    const checkedCount = typeof takeover.checked_count === "number" ? takeover.checked_count : 0;
    const notes = Array.isArray(takeover.notes) ? takeover.notes : [];
    const errors = Array.isArray(takeover.errors) ? takeover.errors : [];

    takeoverCaveat.classList.add("hidden");
    takeoverCaveat.textContent = "";
    takeoverResultsBody.replaceChildren();

    if (status === "skipped_enumeration_failed") {
      takeoverStatusBadge.className = "badge badge-medium";
      takeoverStatusBadge.textContent = "not checked";
      const msg = document.createElement("p");
      msg.className = "empty-hint";
      msg.textContent =
        "Not checked — crt.sh subdomain enumeration failed, so subdomains could not be evaluated.";
      takeoverResultsBody.appendChild(msg);
      appendPlainMessagesList(takeoverResultsBody, notes);
      appendPlainMessagesList(takeoverResultsBody, errors, "panel-errors-list");
      return;
    }

    if (status === "skipped" || status === "skipped_no_subdomains" || status === "unavailable") {
      takeoverStatusBadge.className = status === "unavailable" ? "badge badge-medium" : "badge badge-info";
      takeoverStatusBadge.textContent = status === "unavailable" ? "not checked (unavailable)" : "not checked";
      const msg = document.createElement("p");
      msg.className = "empty-hint";
      if (status === "skipped") {
        msg.textContent = "Not checked: subdomain takeover check was skipped for this scan.";
      } else if (status === "skipped_no_subdomains") {
        msg.textContent = "Not checked: no subdomains were discovered to evaluate.";
      } else {
        msg.textContent = "Not checked: subdomain takeover probes were unavailable or timed out.";
      }
      takeoverResultsBody.appendChild(msg);
      appendPlainMessagesList(takeoverResultsBody, notes);
      appendPlainMessagesList(takeoverResultsBody, errors, "panel-errors-list");
      return;
    }

    takeoverCaveat.textContent =
      "This is a fingerprint-based heuristic; manually verify before acting.";
    takeoverCaveat.classList.remove("hidden");

    if (candidates.length > 0) {
      takeoverStatusBadge.className = status === "partial" ? "badge badge-medium" : "badge badge-high";
      takeoverStatusBadge.textContent = String(rawStatus);

      const tableWrap = document.createElement("div");
      tableWrap.className = "table-wrap";
      const table = document.createElement("table");
      table.className = "data-table";

      const thead = document.createElement("thead");
      const headRow = document.createElement("tr");
      for (const label of ["Subdomain", "CNAME Target", "Matched Service", "Signal"]) {
        const th = document.createElement("th");
        th.textContent = label;
        headRow.appendChild(th);
      }
      thead.appendChild(headRow);
      table.appendChild(thead);

      const tbody = document.createElement("tbody");
      for (const cand of candidates) {
        if (!cand || typeof cand !== "object") continue;
        const tr = document.createElement("tr");

        const subTd = document.createElement("td");
        subTd.className = "mono";
        subTd.textContent = String(cand.subdomain || "—");
        tr.appendChild(subTd);

        const cnameTd = document.createElement("td");
        cnameTd.className = "mono";
        cnameTd.textContent = String(cand.cname || "—");
        tr.appendChild(cnameTd);

        const serviceTd = document.createElement("td");
        serviceTd.textContent = String(cand.service || "—");
        tr.appendChild(serviceTd);

        const signalTd = document.createElement("td");
        const sigBadge = document.createElement("span");
        sigBadge.className = "badge badge-high";
        sigBadge.textContent = formatTakeoverSignal(cand);
        signalTd.appendChild(sigBadge);
        tr.appendChild(signalTd);

        tbody.appendChild(tr);
      }

      table.appendChild(tbody);
      tableWrap.appendChild(table);
      takeoverResultsBody.appendChild(tableWrap);
      appendPlainMessagesList(takeoverResultsBody, notes);
      appendPlainMessagesList(takeoverResultsBody, errors, "panel-errors-list");
      return;
    }

    if (status === "ok" || status === "partial") {
      takeoverStatusBadge.className = status === "partial" ? "badge badge-medium" : "badge badge-ok";
      takeoverStatusBadge.textContent = String(rawStatus);
      const msg = document.createElement("p");
      msg.className = "empty-hint";
      msg.textContent = `No takeover candidates detected across ${checkedCount} checked subdomain(s).`;
      takeoverResultsBody.appendChild(msg);
      appendPlainMessagesList(takeoverResultsBody, notes);
      appendPlainMessagesList(takeoverResultsBody, errors, "panel-errors-list");
      return;
    }

    takeoverStatusBadge.className = "badge badge-info";
    takeoverStatusBadge.textContent = String(rawStatus);
    const msg = document.createElement("p");
    msg.className = "empty-hint";
    msg.textContent = `Subdomain takeover status: ${String(rawStatus)}`;
    takeoverResultsBody.appendChild(msg);
    appendPlainMessagesList(takeoverResultsBody, notes);
    appendPlainMessagesList(takeoverResultsBody, errors, "panel-errors-list");
  }

  function appendRecordCodeList(container, records, emptyText) {
    const clean = (Array.isArray(records) ? records : [])
      .map((item) => String(item ?? "").trim())
      .filter(Boolean);
    if (!clean.length) {
      const span = document.createElement("span");
      span.className = "muted";
      span.textContent = emptyText;
      container.appendChild(span);
      return;
    }
    const ul = document.createElement("ul");
    ul.className = "caa-list";
    for (const rec of clean) {
      const li = document.createElement("li");
      const code = document.createElement("code");
      code.className = "record-code";
      code.textContent = rec;
      li.appendChild(code);
      ul.appendChild(li);
    }
    container.appendChild(ul);
  }

  function buildEmailAuthRow(protocol, rowMeta) {
    const tr = document.createElement("tr");
    if (rowMeta.rowClass) {
      tr.className = rowMeta.rowClass;
    }

    const protoTd = document.createElement("td");
    const protoStrong = document.createElement("strong");
    protoStrong.textContent = protocol;
    protoTd.appendChild(protoStrong);
    tr.appendChild(protoTd);

    const statusTd = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = `badge ${rowMeta.badgeClass}`;
    badge.textContent = rowMeta.statusLabel;
    statusTd.appendChild(badge);
    tr.appendChild(statusTd);

    const recordTd = document.createElement("td");
    if (typeof rowMeta.renderRecordCell === "function") {
      rowMeta.renderRecordCell(recordTd);
    } else {
      appendRecordCodeList(recordTd, rowMeta.records, rowMeta.emptyRecordText || "—");
    }
    tr.appendChild(recordTd);

    const detailsTd = document.createElement("td");
    detailsTd.className = "muted";
    detailsTd.textContent = rowMeta.details || "—";
    tr.appendChild(detailsTd);

    return tr;
  }

  function evaluateSpfRow(emailAuth, overallStatus, doesNotSendMail) {
    const spf = (emailAuth && emailAuth.spf) || {};
    const spfStatus = String(spf.status || "").trim().toLowerCase();
    const spfRecords = Array.isArray(spf.records) && spf.records.length
      ? spf.records
      : (spf.record ? [spf.record] : []);

    if (
      overallStatus === "skipped"
      || overallStatus === "skipped_ip"
      || overallStatus === "unavailable"
      || overallStatus === "unknown"
      || !spfStatus
      || spfStatus === "skipped"
      || spfStatus === "unavailable"
    ) {
      return {
        statusLabel: "not checked",
        badgeClass: "badge-info",
        rowClass: "",
        records: [],
        emptyRecordText: "—",
        details: spf.error || "SPF check was not performed or timed out.",
      };
    }

    if (spfStatus === "missing") {
      if (doesNotSendMail) {
        return {
          statusLabel: "missing",
          badgeClass: "badge-info",
          rowClass: "",
          records: [],
          emptyRecordText: "No v=spf1 TXT record",
          details: "Domain does not send mail; missing SPF is not treated as a failure.",
        };
      }
      return {
        statusLabel: "missing",
        badgeClass: "badge-critical",
        rowClass: "row-status-fail",
        records: [],
        emptyRecordText: "No v=spf1 TXT record",
        details: "No v=spf1 TXT record published for mail-sending domain.",
      };
    }

    if (spfStatus === "invalid_multiple" || spfRecords.length > 1) {
      return {
        statusLabel: "weak",
        badgeClass: "badge-critical",
        rowClass: "row-status-fail",
        records: spfRecords,
        emptyRecordText: "—",
        details: "Multiple v=spf1 TXT records published (RFC 7208 PermError).",
      };
    }

    const qualifier = String(spf.all_qualifier || "").trim();
    const lookups = Number(spf.dns_lookup_count || 0);
    if (qualifier === "+") {
      return {
        statusLabel: "weak",
        badgeClass: "badge-critical",
        rowClass: "row-status-fail",
        records: spfRecords,
        emptyRecordText: "—",
        details: "Permissive +all policy allows any host to send mail for this domain.",
      };
    }

    if (qualifier === "~" || qualifier === "?" || !qualifier || lookups > 10) {
      const reasons = [];
      if (qualifier === "~" || qualifier === "?") {
        reasons.push(`non-enforcing ${qualifier}all qualifier`);
      } else if (!qualifier) {
        reasons.push("missing terminal all mechanism");
      }
      if (lookups > 10) {
        reasons.push(`${lookups} DNS lookups exceed the RFC 7208 limit of 10`);
      }
      return {
        statusLabel: "weak",
        badgeClass: "badge-medium",
        rowClass: "row-status-weak",
        records: spfRecords,
        emptyRecordText: "—",
        details: reasons.length ? reasons.join("; ") : "Weak SPF policy.",
      };
    }

    return {
      statusLabel: "pass",
      badgeClass: "badge-ok",
      rowClass: "row-status-pass",
      records: spfRecords,
      emptyRecordText: "—",
      details: `Strict -all enforcement (${lookups}/10 DNS lookups).`,
    };
  }

  function evaluateDkimRow(emailAuth, overallStatus, doesNotSendMail) {
    const dkim = (emailAuth && emailAuth.dkim) || {};
    const dkimStatus = String(dkim.status || "").trim().toLowerCase();
    const selectors = Array.isArray(dkim.selectors_found) ? dkim.selectors_found : [];
    const checkedCount = Array.isArray(dkim.checked_selectors) ? dkim.checked_selectors.length : 0;

    if (
      overallStatus === "skipped"
      || overallStatus === "skipped_ip"
      || overallStatus === "unavailable"
      || overallStatus === "unknown"
      || !dkimStatus
      || dkimStatus === "skipped"
      || dkimStatus === "unavailable"
    ) {
      return {
        statusLabel: "not checked",
        badgeClass: "badge-info",
        rowClass: "",
        records: [],
        emptyRecordText: "—",
        details: dkim.note || "DKIM check was not performed or timed out.",
      };
    }

    if (selectors.length > 0) {
      const normalized = selectors.map((item) => (
        item && typeof item === "object"
          ? {
              selector: String(item.selector || "unknown"),
              keyType: item.key_type ? String(item.key_type) : "",
              record: String(item.record || ""),
              revoked: Boolean(item.revoked),
            }
          : { selector: String(item || ""), keyType: "", record: "", revoked: false }
      ));
      const allRevoked = normalized.every((s) => s.revoked);
      const selectorNames = normalized.map((s) => (
        s.keyType ? `${s.selector} (${s.keyType})` : s.selector
      ));
      return {
        statusLabel: allRevoked ? "weak" : "pass",
        badgeClass: allRevoked ? "badge-medium" : "badge-ok",
        rowClass: allRevoked ? "row-status-weak" : "row-status-pass",
        renderRecordCell(cell) {
          const ul = document.createElement("ul");
          ul.className = "caa-list";
          for (const sel of normalized) {
            const li = document.createElement("li");
            const label = document.createElement("div");
            const selStrong = document.createElement("strong");
            selStrong.className = "mono";
            selStrong.textContent = sel.keyType ? `${sel.selector} (${sel.keyType})` : sel.selector;
            label.appendChild(selStrong);
            li.appendChild(label);
            if (sel.record) {
              const code = document.createElement("code");
              code.className = "record-code";
              code.textContent = sel.record;
              li.appendChild(code);
            }
            ul.appendChild(li);
          }
          cell.appendChild(ul);
        },
        details: allRevoked
          ? `Found revoked DKIM key(s): ${selectorNames.join(", ")}.`
          : `Selector(s) found: ${selectorNames.join(", ")}.`,
      };
    }

    return {
      statusLabel: "missing",
      badgeClass: "badge-info",
      rowClass: "",
      renderRecordCell(cell) {
        const main = document.createElement("div");
        main.textContent = "no DKIM selector among common names";
        cell.appendChild(main);
        const note = document.createElement("div");
        note.className = "record-subnote";
        note.textContent = checkedCount > 0
          ? `Limit of check: DNS has no discoverable DKIM index, so only ${checkedCount} common selector name(s) were queried.`
          : "Limit of check: DNS has no discoverable DKIM index, so only common selector names were queried.";
        cell.appendChild(note);
      },
      details: doesNotSendMail
        ? "Domain does not send mail; custom DKIM selectors (if any) are not enumerable via DNS."
        : "A custom selector may still exist; this check only queries common selector names.",
    };
  }

  function evaluateDmarcRow(emailAuth, overallStatus, doesNotSendMail) {
    const dmarc = (emailAuth && emailAuth.dmarc) || {};
    const dmarcStatus = String(dmarc.status || "").trim().toLowerCase();
    const dmarcRecords = Array.isArray(dmarc.records) && dmarc.records.length
      ? dmarc.records
      : (dmarc.record ? [dmarc.record] : []);

    if (
      overallStatus === "skipped"
      || overallStatus === "skipped_ip"
      || overallStatus === "unavailable"
      || overallStatus === "unknown"
      || !dmarcStatus
      || dmarcStatus === "skipped"
      || dmarcStatus === "unavailable"
    ) {
      return {
        statusLabel: "not checked",
        badgeClass: "badge-info",
        rowClass: "",
        records: [],
        emptyRecordText: "—",
        details: dmarc.error || "DMARC check was not performed or timed out.",
      };
    }

    if (dmarcStatus === "missing") {
      if (doesNotSendMail) {
        return {
          statusLabel: "missing",
          badgeClass: "badge-info",
          rowClass: "",
          records: [],
          emptyRecordText: "No v=DMARC1 TXT record",
          details: "Domain does not send mail; missing DMARC is not treated as a failure.",
        };
      }
      return {
        statusLabel: "missing",
        badgeClass: "badge-critical",
        rowClass: "row-status-fail",
        records: [],
        emptyRecordText: "No v=DMARC1 TXT record",
        details: "No v=DMARC1 TXT record published at _dmarc.",
      };
    }

    const policy = String(dmarc.policy || "").trim().toLowerCase();
    const pct = dmarc.pct !== null && dmarc.pct !== undefined ? Number(dmarc.pct) : 100;
    const rua = Array.isArray(dmarc.rua) ? dmarc.rua : [];
    const ruaNote = rua.length ? `rua=${rua.join(", ")}` : "no aggregate reporting (rua=) configured";

    if (policy === "none" || !policy) {
      return {
        statusLabel: "weak",
        badgeClass: "badge-medium",
        rowClass: "row-status-weak",
        records: dmarcRecords,
        emptyRecordText: "—",
        details: `Monitor-only policy (p=${policy || "unset"}); ${ruaNote}.`,
      };
    }

    if (policy === "quarantine" && pct < 100) {
      return {
        statusLabel: "weak",
        badgeClass: "badge-medium",
        rowClass: "row-status-weak",
        records: dmarcRecords,
        emptyRecordText: "—",
        details: `Partial enforcement (p=quarantine, pct=${pct}%); ${ruaNote}.`,
      };
    }

    return {
      statusLabel: "pass",
      badgeClass: "badge-ok",
      rowClass: "row-status-pass",
      records: dmarcRecords,
      emptyRecordText: "—",
      details: `Enforcing policy (p=${policy}, pct=${pct}%); ${ruaNote}.`,
    };
  }

  function renderEmailAuthPanel(scan) {
    const emailAuth = (scan && scan.email_auth) || {};
    const rawStatus = (scan && scan.email_auth_status) || emailAuth.email_auth_status || "unknown";
    const status = String(rawStatus).trim().toLowerCase();
    const doesNotSendMail = Boolean(emailAuth.does_not_send_mail);
    const notes = Array.isArray(emailAuth.notes) ? emailAuth.notes : [];
    const errors = Array.isArray(emailAuth.errors) ? emailAuth.errors : [];

    emailAuthMailPolicyBadge.classList.add("hidden");
    emailAuthMailPolicyBadge.textContent = "";
    emailAuthCaveat.classList.add("hidden");
    emailAuthCaveat.textContent = "";
    emailAuthResultsBody.replaceChildren();

    if (status === "skipped" || status === "skipped_ip" || status === "unknown") {
      emailAuthStatusBadge.className = "badge badge-info";
      emailAuthStatusBadge.textContent = "not checked";
      emailAuthCaveat.textContent = status === "skipped"
        ? "Not checked: email authentication check was skipped for this scan."
        : status === "skipped_ip"
          ? "Not checked: target is an IP literal; email authentication DNS checks skipped."
          : "Not checked: no email authentication data recorded for this scan.";
      emailAuthCaveat.classList.remove("hidden");
    } else if (status === "unavailable") {
      emailAuthStatusBadge.className = "badge badge-medium";
      emailAuthStatusBadge.textContent = "not checked (unavailable)";
      emailAuthCaveat.textContent =
        "Not checked: DNS lookups for SPF, DKIM, and DMARC failed or timed out.";
      emailAuthCaveat.classList.remove("hidden");
    } else {
      emailAuthStatusBadge.className = status === "partial" ? "badge badge-medium" : "badge badge-ok";
      emailAuthStatusBadge.textContent = String(rawStatus);
      if (doesNotSendMail) {
        emailAuthMailPolicyBadge.className = "badge badge-info";
        emailAuthMailPolicyBadge.textContent = "does not send mail";
        emailAuthCaveat.textContent = emailAuth.null_mx
          ? "Domain publishes a Null MX (0 .) and has no SPF/DMARC — does not send mail; missing SPF/DMARC records are not treated as failures."
          : "Domain has no MX, SPF, or DMARC records — does not send mail; missing SPF/DMARC records are not treated as failures.";
        emailAuthCaveat.classList.remove("hidden");
      }
    }

    const tableWrap = document.createElement("div");
    tableWrap.className = "table-wrap";
    const table = document.createElement("table");
    table.className = "data-table";

    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");
    for (const label of ["Check", "Status", "TXT Record / Selectors", "Details"]) {
      const th = document.createElement("th");
      th.textContent = label;
      headRow.appendChild(th);
    }
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    tbody.appendChild(buildEmailAuthRow("SPF", evaluateSpfRow(emailAuth, status, doesNotSendMail)));
    tbody.appendChild(buildEmailAuthRow("DKIM", evaluateDkimRow(emailAuth, status, doesNotSendMail)));
    tbody.appendChild(buildEmailAuthRow("DMARC", evaluateDmarcRow(emailAuth, status, doesNotSendMail)));
    table.appendChild(tbody);
    tableWrap.appendChild(table);
    emailAuthResultsBody.appendChild(tableWrap);

    appendPlainMessagesList(emailAuthResultsBody, notes);
    appendPlainMessagesList(emailAuthResultsBody, errors, "panel-errors-list");
  }

  function formatCaaEntries(entries, { emptyLabel = "None", denyAllLabel = "deny all" } = {}) {
    const items = Array.isArray(entries) ? entries : [];
    const ul = document.createElement("ul");
    ul.className = "caa-list";
    for (const entry of items) {
      const li = document.createElement("li");
      if (entry && typeof entry === "object") {
        const raw = String(entry.raw || "").trim();
        const val = String(entry.value || "").trim();
        const issuer = String(entry.issuer || "").trim();
        const isDeny = Boolean(entry.deny_all) || val === ";";
        const label = document.createElement("div");
        if (isDeny) {
          const badge = document.createElement("span");
          badge.className = "badge badge-info";
          badge.textContent = denyAllLabel;
          label.appendChild(badge);
        } else {
          const strong = document.createElement("strong");
          strong.textContent = issuer || val || raw;
          label.appendChild(strong);
        }
        li.appendChild(label);
        if (raw) {
          const code = document.createElement("code");
          code.className = "record-code";
          code.textContent = raw;
          li.appendChild(code);
        }
      } else {
        const text = String(entry ?? "").trim();
        const span = document.createElement("span");
        span.className = text === ";" ? "badge badge-info" : "mono";
        span.textContent = text === ";" ? denyAllLabel : (text || emptyLabel);
        li.appendChild(span);
      }
      ul.appendChild(li);
    }
    return ul;
  }

  function appendCaaFieldRow(tbody, fieldLabel, renderValueFn) {
    const tr = document.createElement("tr");
    const keyTd = document.createElement("td");
    const strong = document.createElement("strong");
    strong.textContent = fieldLabel;
    keyTd.appendChild(strong);
    tr.appendChild(keyTd);

    const valTd = document.createElement("td");
    renderValueFn(valTd);
    tr.appendChild(valTd);
    tbody.appendChild(tr);
  }

  function renderCaaPanel(scan) {
    const caa = (scan && (scan.caa || scan.caa_results)) || {};
    const rawStatus = (scan && scan.caa_status) || caa.caa_status || "unknown";
    const status = String(rawStatus).trim().toLowerCase();
    const notes = Array.isArray(caa.notes) ? caa.notes : [];
    const errors = Array.isArray(caa.errors) ? caa.errors : [];

    caaPolicyBadge.classList.add("hidden");
    caaPolicyBadge.textContent = "";
    caaCaveat.classList.add("hidden");
    caaCaveat.textContent = "";
    caaResultsBody.replaceChildren();

    if (status === "skipped" || status === "skipped_ip" || status === "unavailable" || status === "unknown") {
      caaStatusBadge.className = status === "unavailable" ? "badge badge-medium" : "badge badge-info";
      caaStatusBadge.textContent = status === "unavailable" ? "not checked (unavailable)" : "not checked";
      const msg = document.createElement("p");
      msg.className = "empty-hint";
      if (status === "skipped") {
        msg.textContent = "Not checked: CAA check was skipped for this scan.";
      } else if (status === "skipped_ip") {
        msg.textContent = "Not checked: target is an IP literal; CAA DNS checks skipped.";
      } else if (status === "unavailable") {
        msg.textContent = "Not checked: CAA DNS lookup timed out or failed.";
      } else {
        msg.textContent = "Not checked: no CAA data recorded for this scan.";
      }
      caaResultsBody.appendChild(msg);
      appendPlainMessagesList(caaResultsBody, notes);
      appendPlainMessagesList(caaResultsBody, errors, "panel-errors-list");
      return;
    }

    const resolvedDomain = caa.resolved_domain ? String(caa.resolved_domain).trim() : "";
    if (!resolvedDomain) {
      caaStatusBadge.className = "badge badge-low";
      caaStatusBadge.textContent = "missing";
      caaPolicyBadge.className = "badge badge-low";
      caaPolicyBadge.textContent = "No CAA record";

      const msg = document.createElement("p");
      msg.className = "empty-hint";
      const checked = Array.isArray(caa.checked_domains) ? caa.checked_domains.filter(Boolean) : [];
      msg.textContent = checked.length
        ? `No CAA record found (checked: ${checked.join(", ")}). Any trusted CA can issue certificates for this domain.`
        : "No CAA record found at the apex or any parent domain.";
      caaResultsBody.appendChild(msg);
      appendPlainMessagesList(caaResultsBody, notes);
      appendPlainMessagesList(caaResultsBody, errors, "panel-errors-list");
      return;
    }

    const issueEntries = Array.isArray(caa.issue) ? caa.issue : [];
    const issuewildEntries = Array.isArray(caa.issuewild) ? caa.issuewild : [];
    const iodefEntries = Array.isArray(caa.iodef) ? caa.iodef : [];
    const unknownCritical = Array.isArray(caa.unknown_critical_tags) ? caa.unknown_critical_tags : [];
    const malformedRecords = Array.isArray(caa.malformed_records) ? caa.malformed_records : [];

    const allowedIssue = issueEntries.filter((e) => (
      e && typeof e === "object" ? !e.deny_all && e.value !== ";" : String(e || "").trim() !== ";"
    ));
    const allowedIssuewild = issuewildEntries.filter((e) => (
      e && typeof e === "object" ? !e.deny_all && e.value !== ";" : String(e || "").trim() !== ";"
    ));
    const isDenyAll = Boolean(caa.deny_all)
      || (issueEntries.length > 0 && allowedIssue.length === 0 && allowedIssuewild.length === 0);

    if (malformedRecords.length > 0 || unknownCritical.length > 0) {
      caaStatusBadge.className = "badge badge-medium";
      caaStatusBadge.textContent = "issues detected";
    } else if (allowedIssue.length > 0 && issuewildEntries.length === 0 && caa.wildcard_certs_in_use === true) {
      caaStatusBadge.className = "badge badge-low";
      caaStatusBadge.textContent = "ok";
    } else {
      caaStatusBadge.className = "badge badge-ok";
      caaStatusBadge.textContent = "ok";
    }

    if (isDenyAll) {
      caaPolicyBadge.className = "badge badge-info";
      caaPolicyBadge.textContent = "deny all";
    }

    const tableWrap = document.createElement("div");
    tableWrap.className = "table-wrap";
    const table = document.createElement("table");
    table.className = "data-table";
    const tbody = document.createElement("tbody");

    appendCaaFieldRow(tbody, "Record Source", (cell) => {
      const code = document.createElement("code");
      code.className = "record-code";
      code.textContent = resolvedDomain;
      cell.appendChild(code);

      const srcBadge = document.createElement("span");
      srcBadge.className = "badge badge-info";
      srcBadge.textContent = caa.inherited
        ? "inherited from parent"
        : (caa.apex_domain && resolvedDomain === caa.apex_domain ? "apex" : "direct");
      cell.appendChild(srcBadge);
    });

    appendCaaFieldRow(tbody, "Permitted CAs (issue)", (cell) => {
      if (isDenyAll) {
        const denyBadge = document.createElement("span");
        denyBadge.className = "badge badge-info";
        denyBadge.textContent = "deny all";
        cell.appendChild(denyBadge);
        const raws = issueEntries
          .map((e) => (e && typeof e === "object" ? e.raw : String(e ?? "")))
          .filter(Boolean);
        if (raws.length) {
          appendRecordCodeList(cell, raws, "");
        }
      } else if (issueEntries.length > 0) {
        cell.appendChild(formatCaaEntries(issueEntries, { emptyLabel: "None", denyAllLabel: "deny all" }));
      } else {
        const span = document.createElement("span");
        span.className = "muted";
        span.textContent = "None set (no issue record)";
        cell.appendChild(span);
      }
    });

    appendCaaFieldRow(tbody, "Wildcard Rule (issuewild)", (cell) => {
      if (issuewildEntries.length > 0) {
        cell.appendChild(formatCaaEntries(issuewildEntries, { emptyLabel: "None", denyAllLabel: "deny all" }));
      } else if (isDenyAll) {
        const span = document.createElement("span");
        span.className = "muted";
        span.textContent = "Inherited from issue (deny all)";
        cell.appendChild(span);
      } else if (caa.wildcard_certs_in_use === true) {
        const warnBadge = document.createElement("span");
        warnBadge.className = "badge badge-low";
        warnBadge.textContent = "missing issuewild";
        cell.appendChild(warnBadge);
        const sub = document.createElement("div");
        sub.className = "record-subnote";
        const wcs = Array.isArray(caa.wildcard_certs) ? caa.wildcard_certs.filter(Boolean) : [];
        sub.textContent = wcs.length
          ? `Wildcard certs in use (${wcs.join(", ")}); falls back to issue rules.`
          : "Wildcard certs detected in crt.sh; falls back to issue rules.";
        cell.appendChild(sub);
      } else if (caa.wildcard_certs_in_use === false) {
        const span = document.createElement("span");
        span.className = "muted";
        span.textContent = "None set (falls back to issue; no wildcard certs in crt.sh)";
        cell.appendChild(span);
      } else {
        const span = document.createElement("span");
        span.className = "muted";
        span.textContent = "None set (falls back to issue; crt.sh wildcard data unavailable)";
        cell.appendChild(span);
      }
    });

    appendCaaFieldRow(tbody, "Reporting Address (iodef)", (cell) => {
      if (iodefEntries.length > 0) {
        cell.appendChild(formatCaaEntries(iodefEntries, { emptyLabel: "None configured" }));
      } else {
        const span = document.createElement("span");
        span.className = "muted";
        span.textContent = "None configured";
        cell.appendChild(span);
      }
    });

    if (unknownCritical.length > 0) {
      appendCaaFieldRow(tbody, "Unknown Critical Tags", (cell) => {
        const critBadge = document.createElement("span");
        critBadge.className = "badge badge-medium";
        critBadge.textContent = "critical flag (128)";
        cell.appendChild(critBadge);
        appendRecordCodeList(
          cell,
          unknownCritical.map((item) => (item && typeof item === "object" ? item.raw : String(item ?? ""))),
          "—"
        );
      });
    }

    if (malformedRecords.length > 0) {
      appendCaaFieldRow(tbody, "Malformed Records", (cell) => {
        const badBadge = document.createElement("span");
        badBadge.className = "badge badge-medium";
        badBadge.textContent = "malformed";
        cell.appendChild(badBadge);
        appendRecordCodeList(
          cell,
          malformedRecords.map((item) => (item && typeof item === "object" ? item.raw : String(item ?? ""))),
          "—"
        );
      });
    }

    table.appendChild(tbody);
    tableWrap.appendChild(table);
    caaResultsBody.appendChild(tableWrap);
    appendPlainMessagesList(caaResultsBody, notes);
    appendPlainMessagesList(caaResultsBody, errors, "panel-errors-list");
  }

  function buildSafeGithubUrl(rawUrl) {
    const clean = String(rawUrl ?? "").trim();
    if (!clean || !clean.startsWith("https://github.com/")) {
      return null;
    }
    try {
      const parsed = new URL(clean);
      if (parsed.protocol !== "https:" || parsed.hostname !== "github.com") {
        return null;
      }
      return parsed.href;
    } catch (_) {
      return null;
    }
  }

  function formatBreachStatusMeta(rawStatus) {
    const norm = String(rawStatus || "unknown").trim().toLowerCase();
    if (norm === "ok") return { label: "ok", badgeClass: "badge-ok" };
    if (norm === "skipped_no_key") return { label: "skipped (no key)", badgeClass: "badge-info" };
    if (norm === "skipped_no_token") return { label: "skipped (no token)", badgeClass: "badge-info" };
    if (norm === "not_verified") return { label: "not verified", badgeClass: "badge-medium" };
    if (norm === "rate_limited") return { label: "rate limited", badgeClass: "badge-medium" };
    if (norm === "unavailable") return { label: "unavailable", badgeClass: "badge-medium" };
    if (norm === "skipped_ip") return { label: "skipped (IP literal)", badgeClass: "badge-info" };
    if (norm === "skipped") return { label: "skipped", badgeClass: "badge-info" };
    if (norm === "partial") return { label: "partial", badgeClass: "badge-medium" };
    return { label: norm || "unknown", badgeClass: "badge-info" };
  }

  function createBreachSubsection(titleText, rawStatus) {
    const box = document.createElement("div");
    box.className = "breach-subsection";

    const head = document.createElement("div");
    head.className = "breach-subhead";

    const h4 = document.createElement("h4");
    h4.textContent = titleText;
    head.appendChild(h4);

    const statusMeta = formatBreachStatusMeta(rawStatus);
    const badge = document.createElement("span");
    badge.className = `badge ${statusMeta.badgeClass}`;
    badge.textContent = statusMeta.label;
    head.appendChild(badge);

    box.appendChild(head);
    return box;
  }

  function renderBreachLeakPanel(scan) {
    if (!breachLeakResultsBody || !breachLeakStatusBadge) return;

    const breach = (scan && (scan.breach_leak || scan.breach_leak_results)) || {};
    const rawOverall = (scan && scan.breach_leak_status) || breach.breach_leak_status || "unknown";
    const overallMeta = formatBreachStatusMeta(rawOverall);

    breachLeakStatusBadge.className = `badge ${overallMeta.badgeClass}`;
    breachLeakStatusBadge.textContent = overallMeta.label;

    breachLeakResultsBody.replaceChildren();

    breachLeakCaveat.textContent =
      "Possible exposure only — third-party breach and code-search results are heuristics and must be verified by a human.";
    breachLeakCaveat.classList.remove("hidden");

    breachLeakAttribution.textContent = String(
      breach.attribution || "Source: Have I Been Pwned (CC BY 4.0)"
    );
    breachLeakAttribution.classList.remove("hidden");

    const grid = document.createElement("div");
    grid.className = "breach-sections-grid";

    // A. HIBP Breach Catalogue
    const hibpCat = breach.hibp_catalogue || {};
    const catStatus = String(hibpCat.status || (rawOverall === "skipped" || rawOverall === "skipped_ip" ? rawOverall : "unknown")).trim().toLowerCase();
    const secA = createBreachSubsection("A. HIBP Breach Catalogue", catStatus);
    const breaches = Array.isArray(hibpCat.breaches) ? hibpCat.breaches : [];
    if (catStatus === "ok" && breaches.length > 0) {
      const wrap = document.createElement("div");
      wrap.className = "table-wrap";
      const table = document.createElement("table");
      table.className = "data-table";
      const thead = document.createElement("thead");
      const hr = document.createElement("tr");
      for (const col of ["Breach", "Date", "PwnCount", "Data Classes", "Verified"]) {
        const th = document.createElement("th");
        th.textContent = col;
        hr.appendChild(th);
      }
      thead.appendChild(hr);
      table.appendChild(thead);

      const tbody = document.createElement("tbody");
      for (const item of breaches) {
        if (!item || typeof item !== "object") continue;
        const tr = document.createElement("tr");

        const nameTd = document.createElement("td");
        nameTd.textContent = String(item.Name || "Unknown");
        tr.appendChild(nameTd);

        const dateTd = document.createElement("td");
        dateTd.className = "mono";
        dateTd.textContent = String(item.BreachDate || "—");
        tr.appendChild(dateTd);

        const pwnTd = document.createElement("td");
        pwnTd.className = "mono";
        pwnTd.textContent = String(item.PwnCount ?? 0);
        tr.appendChild(pwnTd);

        const dcTd = document.createElement("td");
        const dclasses = Array.isArray(item.DataClasses) ? item.DataClasses : [];
        dcTd.textContent = dclasses.length ? dclasses.map((d) => String(d ?? "")).join(", ") : "—";
        tr.appendChild(dcTd);

        const verTd = document.createElement("td");
        verTd.textContent = item.IsVerified ? "Yes" : "No";
        tr.appendChild(verTd);

        tbody.appendChild(tr);
      }
      table.appendChild(tbody);
      wrap.appendChild(table);
      secA.appendChild(wrap);
    } else {
      const p = document.createElement("p");
      p.className = "empty-hint";
      if (catStatus === "ok") {
        p.textContent = "No domain breaches listed in the HIBP breach catalogue.";
      } else if (catStatus === "rate_limited") {
        p.textContent = "Rate limited by HIBP breach catalogue (HTTP 429).";
      } else if (catStatus === "unavailable") {
        p.textContent = "HIBP breach catalogue unavailable.";
      } else if (catStatus === "skipped_ip") {
        p.textContent = "Skipped: target is an IP literal.";
      } else {
        p.textContent = "Skipped: HIBP breach catalogue check was not run.";
      }
      secA.appendChild(p);
    }
    grid.appendChild(secA);

    // B. HIBP Domain Search
    const hibpDom = breach.hibp_domain || {};
    const domStatus = String(hibpDom.status || (rawOverall === "skipped" || rawOverall === "skipped_ip" ? rawOverall : "unknown")).trim().toLowerCase();
    const secB = createBreachSubsection("B. HIBP Domain Search", domStatus);
    const aliasCount = Number(hibpDom.alias_count || 0);
    const domBreaches = Array.isArray(hibpDom.breach_names) ? hibpDom.breach_names : [];
    const domP = document.createElement("p");
    domP.className = "empty-hint";
    if (domStatus === "ok") {
      if (aliasCount > 0) {
        const breachListText = domBreaches.length ? ` across: ${domBreaches.map((b) => String(b ?? "")).join(", ")}` : "";
        domP.textContent = `Possible exposure: ${aliasCount} affected alias(es)${breachListText}. (Email aliases are never stored or shown.)`;
      } else {
        domP.textContent = "No affected domain aliases found in HIBP domain search.";
      }
    } else if (domStatus === "skipped_no_key") {
      domP.textContent = "Skipped (no key): HIBP_API_KEY is not configured.";
    } else if (domStatus === "not_verified") {
      domP.textContent = "Not verified: domain is not verified for this HIBP API key (HTTP 403).";
    } else if (domStatus === "rate_limited") {
      domP.textContent = "Rate limited by HIBP domain search (HTTP 429).";
    } else if (domStatus === "unavailable") {
      domP.textContent = "HIBP domain search unavailable.";
    } else if (domStatus === "skipped_ip") {
      domP.textContent = "Skipped: target is an IP literal.";
    } else {
      domP.textContent = "Skipped: HIBP domain search was not run.";
    }
    secB.appendChild(domP);
    grid.appendChild(secB);

    // C. GitHub Code Search
    const ghCode = breach.github_code || {};
    const ghStatus = String(ghCode.status || (rawOverall === "skipped" || rawOverall === "skipped_ip" ? rawOverall : "unknown")).trim().toLowerCase();
    const secC = createBreachSubsection("C. GitHub Code Search", ghStatus);
    const candidates = Array.isArray(ghCode.candidates) ? ghCode.candidates : [];
    if (candidates.length > 0) {
      const wrap = document.createElement("div");
      wrap.className = "table-wrap";
      const table = document.createElement("table");
      table.className = "data-table";
      const thead = document.createElement("thead");
      const hr = document.createElement("tr");
      for (const col of ["Repository", "Path", "Link"]) {
        const th = document.createElement("th");
        th.textContent = col;
        hr.appendChild(th);
      }
      thead.appendChild(hr);
      table.appendChild(thead);

      const tbody = document.createElement("tbody");
      for (const cand of candidates) {
        if (!cand || typeof cand !== "object") continue;
        const tr = document.createElement("tr");

        const repoTd = document.createElement("td");
        repoTd.className = "mono";
        repoTd.textContent = String(cand.repository || "—");
        tr.appendChild(repoTd);

        const pathTd = document.createElement("td");
        pathTd.className = "mono";
        pathTd.textContent = String(cand.path || "—");
        tr.appendChild(pathTd);

        const linkTd = document.createElement("td");
        linkTd.className = "mono";
        const safeUrl = buildSafeGithubUrl(cand.html_url);
        if (safeUrl) {
          const a = document.createElement("a");
          a.href = safeUrl;
          a.target = "_blank";
          a.rel = "noopener noreferrer";
          a.className = "nvd-link";
          a.textContent = safeUrl;
          linkTd.appendChild(a);
        } else {
          const span = document.createElement("span");
          span.textContent = String(cand.html_url || "—");
          linkTd.appendChild(span);
        }
        tr.appendChild(linkTd);

        tbody.appendChild(tr);
      }
      table.appendChild(tbody);
      wrap.appendChild(table);
      secC.appendChild(wrap);
    } else {
      const ghP = document.createElement("p");
      ghP.className = "empty-hint";
      if (ghStatus === "ok") {
        ghP.textContent = "No matching credential keyword hits found in public GitHub code search.";
      } else if (ghStatus === "skipped_no_token") {
        ghP.textContent = "Skipped (no token): GITHUB_TOKEN is not configured.";
      } else if (ghStatus === "rate_limited") {
        ghP.textContent = "Rate limited by GitHub code search (HTTP 403/429).";
      } else if (ghStatus === "unavailable") {
        ghP.textContent = "GitHub code search unavailable.";
      } else if (ghStatus === "skipped_ip") {
        ghP.textContent = "Skipped: target is an IP literal.";
      } else {
        ghP.textContent = "Skipped: GitHub code search was not run.";
      }
      secC.appendChild(ghP);
    }
    grid.appendChild(secC);

    breachLeakResultsBody.appendChild(grid);

    const notes = Array.isArray(breach.notes) ? breach.notes : [];
    const errors = Array.isArray(breach.errors) ? breach.errors : [];
    appendPlainMessagesList(breachLeakResultsBody, notes);
    appendPlainMessagesList(breachLeakResultsBody, errors, "panel-errors-list");
  }

  function formatOriginStatusMeta(rawStatus) {
    const norm = String(rawStatus || "not_run").trim().toLowerCase();
    if (norm === "ok") return { label: "ok", badgeClass: "badge-ok" };
    if (norm === "partial") return { label: "partial", badgeClass: "badge-medium" };
    if (norm === "not_run") return { label: "not run (opt-in)", badgeClass: "badge-info" };
    if (norm === "not_applicable") return { label: "not applicable", badgeClass: "badge-info" };
    if (norm === "skipped_ip") return { label: "skipped (IP literal)", badgeClass: "badge-info" };
    if (norm === "skipped_no_key") return { label: "skipped (no key)", badgeClass: "badge-info" };
    if (norm === "cdn_ranges_unavailable") return { label: "cdn ranges unavailable", badgeClass: "badge-medium" };
    if (norm === "fallback_snapshot") return { label: "snapshot fallback", badgeClass: "badge-medium" };
    if (norm === "rate_limited") return { label: "rate limited", badgeClass: "badge-medium" };
    if (norm === "unavailable") return { label: "unavailable", badgeClass: "badge-medium" };
    return { label: norm || "unknown", badgeClass: "badge-info" };
  }

  function renderOriginDiscoveryPanel(scan) {
    if (!originDiscoveryResultsBody || !originDiscoveryStatusBadge) return;

    const origin = (scan && scan.origin_discovery) || {};
    const rawOverall = (scan && scan.origin_discovery_status) || origin.origin_discovery_status || "not_run";
    const statusNorm = String(rawOverall).trim().toLowerCase();
    const overallMeta = formatOriginStatusMeta(rawOverall);

    originDiscoveryStatusBadge.className = `badge ${overallMeta.badgeClass}`;
    originDiscoveryStatusBadge.textContent = overallMeta.label;

    originDiscoveryCaveat.classList.add("hidden");
    originDiscoveryCaveat.textContent = "";
    originDiscoveryResultsBody.replaceChildren();

    if (statusNorm === "not_run") {
      const msg = document.createElement("p");
      msg.className = "empty-hint";
      msg.textContent =
        "Not run (opt-in). Enable 'Origin exposure discovery (opt-in, passive)' to check unproxied DNS, mail infrastructure, and historical DNS clues.";
      originDiscoveryResultsBody.appendChild(msg);
      return;
    }

    if (statusNorm === "not_applicable" || statusNorm === "skipped_ip") {
      const msg = document.createElement("p");
      msg.className = "empty-hint";
      msg.textContent = statusNorm === "skipped_ip"
        ? "Skipped: target is an IP literal."
        : "Not applicable: no CDN or WAF was detected on this target.";
      originDiscoveryResultsBody.appendChild(msg);
      appendPlainMessagesList(originDiscoveryResultsBody, Array.isArray(origin.notes) ? origin.notes : []);
      return;
    }

    const sources = origin.sources || {};
    const sourcesBar = document.createElement("div");
    sourcesBar.className = "origin-sources-bar";
    const sourceDefs = [
      ["unproxied_dns", "A. Unproxied Names"],
      ["mail_infra", "B. Mail Infra"],
      ["cdn_ranges", "C. CDN Ranges"],
      ["historical_dns", "D. Historical DNS"],
    ];
    for (const [key, label] of sourceDefs) {
      const srcObj = (sources && sources[key]) || {};
      const meta = formatOriginStatusMeta(srcObj.status || "unknown");
      const pill = document.createElement("div");
      pill.className = "origin-source-pill";
      const nameSpan = document.createElement("span");
      nameSpan.textContent = label;
      const badge = document.createElement("span");
      badge.className = `badge ${meta.badgeClass}`;
      badge.textContent = meta.label;
      pill.appendChild(nameSpan);
      pill.appendChild(badge);
      sourcesBar.appendChild(pill);
    }
    originDiscoveryResultsBody.appendChild(sourcesBar);

    if (statusNorm === "cdn_ranges_unavailable") {
      const msg = document.createElement("p");
      msg.className = "empty-hint";
      const provider = origin.cdn_provider ? String(origin.cdn_provider) : "Detected CDN";
      msg.textContent =
        `${provider} IP ranges are unavailable (only Cloudflare range filtering is supported); no origin exposure claims made.`;
      originDiscoveryResultsBody.appendChild(msg);
      appendPlainMessagesList(originDiscoveryResultsBody, Array.isArray(origin.notes) ? origin.notes : []);
      return;
    }

    originDiscoveryCaveat.textContent =
      "Unverified candidates — shared hosting and reused IPs can produce false matches. PostureGuard never connects to or probes candidate IPs.";
    originDiscoveryCaveat.classList.remove("hidden");

    const candidates = Array.isArray(origin.candidates) ? origin.candidates : [];
    if (candidates.length > 0) {
      const wrap = document.createElement("div");
      wrap.className = "table-wrap";
      const table = document.createElement("table");
      table.className = "data-table";

      const thead = document.createElement("thead");
      const hr = document.createElement("tr");
      for (const col of ["IP", "Confidence", "Sources", "Hostnames", "First / Last Seen", "PTR"]) {
        const th = document.createElement("th");
        th.textContent = col;
        hr.appendChild(th);
      }
      thead.appendChild(hr);
      table.appendChild(thead);

      const tbody = document.createElement("tbody");
      for (const cand of candidates) {
        if (!cand || typeof cand !== "object") continue;
        const tr = document.createElement("tr");

        // Render IP strictly as plain text (no link, no scan button)
        const ipTd = document.createElement("td");
        ipTd.className = "mono";
        ipTd.textContent = String(cand.ip || "—");
        tr.appendChild(ipTd);

        const confTd = document.createElement("td");
        const confBadge = document.createElement("span");
        const confStr = String(cand.confidence || "single_source").trim().toLowerCase();
        confBadge.className = confStr === "corroborated" ? "badge badge-medium" : "badge badge-low";
        confBadge.textContent = confStr;
        confTd.appendChild(confBadge);
        tr.appendChild(confTd);

        const srcTd = document.createElement("td");
        srcTd.className = "mono";
        const srcList = Array.isArray(cand.sources) ? cand.sources : [];
        srcTd.textContent = srcList.length ? srcList.map((s) => String(s ?? "")).join(", ") : "—";
        tr.appendChild(srcTd);

        const hostTd = document.createElement("td");
        hostTd.className = "mono";
        const hostList = Array.isArray(cand.hostnames) ? cand.hostnames : [];
        hostTd.textContent = hostList.length ? hostList.map((h) => String(h ?? "")).join(", ") : "—";
        tr.appendChild(hostTd);

        const seenTd = document.createElement("td");
        seenTd.className = "mono";
        const firstSeen = cand.first_seen ? String(cand.first_seen) : null;
        const lastSeen = cand.last_seen ? String(cand.last_seen) : null;
        seenTd.textContent = (firstSeen || lastSeen)
          ? `${firstSeen || "unknown"} -> ${lastSeen || "present"}`
          : "—";
        tr.appendChild(seenTd);

        const ptrTd = document.createElement("td");
        ptrTd.className = "mono";
        ptrTd.textContent = cand.ptr ? String(cand.ptr) : "—";
        tr.appendChild(ptrTd);

        tbody.appendChild(tr);
      }
      table.appendChild(tbody);
      wrap.appendChild(table);
      originDiscoveryResultsBody.appendChild(wrap);
    } else {
      const msg = document.createElement("p");
      msg.className = "empty-hint";
      msg.textContent = "No non-CDN origin IP candidates identified.";
      originDiscoveryResultsBody.appendChild(msg);
    }

    const droppedPriv = Number(origin.dropped_private_count || 0);
    if (droppedPriv > 0) {
      const privNote = document.createElement("p");
      privNote.className = "muted record-subnote";
      privNote.textContent = `Dropped ${droppedPriv} private/reserved IP address(es) (not listed).`;
      originDiscoveryResultsBody.appendChild(privNote);
    }

    appendPlainMessagesList(originDiscoveryResultsBody, Array.isArray(origin.notes) ? origin.notes : []);
    appendPlainMessagesList(originDiscoveryResultsBody, Array.isArray(origin.errors) ? origin.errors : [], "panel-errors-list");
  }

  function renderAdvisorPanel(scan) {
    const status = scan.advisor_status || (scan.advisor_results && scan.advisor_results.advisor_status) || "skipped_no_key";
    const advisor = scan.advisor_results || {};
    const suggestions = Array.isArray(advisor.suggestions) ? advisor.suggestions : [];

    advisorPanel.classList.remove("hidden");
    const badgeClass = status === "ok"
      ? "badge-ok"
      : status === "unavailable"
        ? "badge-medium"
        : "badge-info";
    advisorStatusBadge.className = `badge ${badgeClass}`;
    advisorStatusBadge.textContent = status;

    if (status === "skipped_no_key") {
      advisorNotice.textContent =
        "AI advisor disabled (no GEMINI_API_KEY configured). Core posture scanning runs identically without it.";
      advisorSuggestionsList.textContent = "";
      return;
    }

    if (status === "skipped") {
      advisorNotice.textContent = "AI advisor was skipped for this scan.";
      advisorSuggestionsList.textContent = "";
      return;
    }

    if (status === "unavailable") {
      advisorNotice.textContent =
        "AI advisor was unavailable (timeout, rate limit, or invalid response). Posture results above are unaffected.";
      advisorSuggestionsList.textContent = "";
      return;
    }

    const privacyHint = advisor.minimal_mode
      ? "Minimal privacy mode was active (raw headers/banners redacted)."
      : "Advisory only — suggestions never execute automatically.";
    advisorNotice.textContent = privacyHint;

    const validSuggestions = suggestions.filter((item) => item && typeof item === "object");
    if (!validSuggestions.length) {
      advisorSuggestionsList.innerHTML = `<p class="empty-hint">No additional follow-up steps suggested.</p>`;
      return;
    }

    advisorSuggestionsList.innerHTML = validSuggestions
      .map((item) => {
        const mod = typeof item.maps_to_module === "string" ? item.maps_to_module.trim() : null;
        const actionMeta = mod && Object.prototype.hasOwnProperty.call(ADVISOR_MODULE_ACTIONS, mod)
          ? ADVISOR_MODULE_ACTIONS[mod]
          : null;
        const tier = String(item.risk_tier || "passive").toLowerCase() === "active" ? "active" : "passive";
        const tierBadge = tier === "active"
          ? `<span class="badge badge-medium">active</span>`
          : `<span class="badge badge-info">passive</span>`;
        const modBadge = mod ? `<span class="badge badge-low mono">${escapeHtml(mod)}</span>` : `<span class="badge badge-info">manual</span>`;
        const actionButton = actionMeta
          ? `<button type="button" class="secondary-btn advisor-action-btn" data-advisor-module="${escapeHtml(mod)}">${escapeHtml(actionMeta.label)}</button>`
          : "";

        return `
          <article class="advisor-item">
            <div class="advisor-item-head">
              <div class="advisor-badges">${tierBadge} ${modBadge}</div>
            </div>
            <div class="advisor-suggestion">${escapeHtml(item.suggestion)}</div>
            <div class="muted advisor-rationale">${escapeHtml(item.rationale)}</div>
            ${actionButton ? `<div class="advisor-actions">${actionButton}</div>` : ""}
          </article>`;
      })
      .join("");
  }

  function renderScan(scan) {
    activeScan = scan;
    emptyState.classList.add("hidden");
    dashboardBody.classList.remove("hidden");
    exportJsonBtn.disabled = false;
    exportMdBtn.disabled = false;

    renderOverview(scan);
    renderCvePanel(scan);
    renderTakeoverPanel(scan);
    renderEmailAuthPanel(scan);
    renderCaaPanel(scan);
    renderBreachLeakPanel(scan);
    renderOriginDiscoveryPanel(scan);
    renderAdvisorPanel(scan);
    renderFindingsTable(scan);
    renderSubdomainsAndDns(scan);
    renderWhoisAndTech(scan);
    renderPorts(scan);
    renderHttpAndTls(scan);
    highlightActiveHistoryItem(scan.scan_id);
    if (scan.scan_id) {
      syncAssistantScanSelect(scan.scan_id);
    }

    if (scan.errors && scan.errors.length) {
      showBanner(`Completed with collector notes: ${scan.errors.join(" | ")}`, "info");
    } else {
      hideBanner();
    }
  }

  function switchWorkspaceTab(tabId) {
    document.querySelectorAll(".workspace-tab-btn").forEach((btn) => {
      const isActive = btn.dataset.workspaceTab === tabId;
      btn.classList.toggle("active", isActive);
      btn.setAttribute("aria-selected", String(isActive));
    });
    document.querySelectorAll(".workspace-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === tabId);
    });
  }

  function populateAssistantScanSelect(scans, preferredScanId = null) {
    const previousValue = preferredScanId !== null && preferredScanId !== undefined
      ? String(preferredScanId)
      : assistantScanSelect.value;

    const fragment = document.createDocumentFragment();
    const noneOption = document.createElement("option");
    noneOption.value = "";
    noneOption.textContent = "No scan selected";
    fragment.appendChild(noneOption);

    for (const item of scans) {
      const opt = document.createElement("option");
      opt.value = String(item.scan_id);
      const dateStr = String(item.scanned_at || "").slice(0, 10);
      opt.textContent = `#${item.scan_id} - ${item.hostname} (Score ${item.posture_score}${dateStr ? `, ${dateStr}` : ""})`;
      fragment.appendChild(opt);
    }

    assistantScanSelect.replaceChildren(fragment);
    if (previousValue && Array.from(assistantScanSelect.options).some((o) => o.value === previousValue)) {
      assistantScanSelect.value = previousValue;
    } else {
      assistantScanSelect.value = "";
    }
  }

  function syncAssistantScanSelect(scanId) {
    const targetVal = scanId ? String(scanId) : "";
    if (!targetVal) return;
    if (Array.from(assistantScanSelect.options).some((o) => o.value === targetVal)) {
      assistantScanSelect.value = targetVal;
    }
  }

  function findScanSummary(scanId) {
    if (!scanId) return null;
    const numericId = Number(scanId);
    return recentScans.find((item) => Number(item.scan_id) === numericId) || null;
  }

  function promptAuthorizationFirst() {
    const authLabel = authorizedCheck.closest(".auth-checkbox");
    if (authLabel) {
      authLabel.classList.remove("auth-highlight");
      void authLabel.offsetWidth;
      authLabel.classList.add("auth-highlight");
      setTimeout(() => authLabel.classList.remove("auth-highlight"), 2000);
    }
    authorizedCheck.scrollIntoView({ behavior: "smooth", block: "center" });
    authorizedCheck.focus();
    showBanner(
      "Authorization confirmation is required. Check the confirmation box before running a scan.",
      "error"
    );
  }

  function appendAssistantMessage(role, text, { proposedActions = [], scanId = null, isError = false } = {}) {
    if (assistantEmptyHint) {
      assistantEmptyHint.classList.add("hidden");
    }

    const wrapper = document.createElement("div");
    wrapper.className = isError
      ? "assistant-msg assistant-msg-error"
      : role === "user"
        ? "assistant-msg assistant-msg-user"
        : "assistant-msg assistant-msg-bot";

    const roleEl = document.createElement("div");
    roleEl.className = "assistant-msg-role";
    roleEl.textContent = isError ? "Assistant Error" : role === "user" ? "You" : "Assistant";
    wrapper.appendChild(roleEl);

    const bodyEl = document.createElement("div");
    bodyEl.className = "assistant-msg-body";
    bodyEl.textContent = String(text ?? "");
    wrapper.appendChild(bodyEl);

    if (Array.isArray(proposedActions) && proposedActions.length > 0) {
      const actionsWrap = document.createElement("div");
      actionsWrap.className = "assistant-proposed-actions";

      for (const item of proposedActions) {
        if (!item || typeof item !== "object") continue;
        const actionType = String(item.action || "").trim().toLowerCase();
        if (!ALLOWED_ASSISTANT_ACTIONS.has(actionType)) continue;
        const fixedLabel = Object.prototype.hasOwnProperty.call(ASSISTANT_ACTION_LABELS, actionType)
          ? ASSISTANT_ACTION_LABELS[actionType]
          : null;
        if (!fixedLabel) continue;

        const card = document.createElement("div");
        card.className = "assistant-action-card";

        const head = document.createElement("div");
        head.className = "assistant-action-head";

        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "secondary-btn assistant-action-btn";
        btn.textContent = fixedLabel;
        btn.dataset.assistantAction = actionType;
        if (item.rationale) {
          btn.dataset.rationale = String(item.rationale);
        }
        const numericScanId = scanId !== null && scanId !== undefined ? Number(scanId) : null;
        if (Number.isInteger(numericScanId) && numericScanId > 0) {
          btn.dataset.scanId = String(numericScanId);
        }

        const badge = document.createElement("span");
        badge.className = "badge badge-info mono";
        badge.textContent = actionType;

        head.appendChild(btn);
        head.appendChild(badge);
        card.appendChild(head);

        if (item.rationale) {
          const rationaleEl = document.createElement("div");
          rationaleEl.className = "muted assistant-action-rationale";
          rationaleEl.textContent = String(item.rationale);
          card.appendChild(rationaleEl);
        }

        actionsWrap.appendChild(card);
      }

      if (actionsWrap.children.length > 0) {
        wrapper.appendChild(actionsWrap);
      }
    }

    assistantMessages.appendChild(wrapper);
    assistantMessages.scrollTop = assistantMessages.scrollHeight;
    return wrapper;
  }

  function appendThinkingIndicator() {
    if (assistantEmptyHint) {
      assistantEmptyHint.classList.add("hidden");
    }
    const thinkingEl = document.createElement("div");
    thinkingEl.className = "assistant-msg assistant-msg-thinking";
    thinkingEl.textContent = "thinking...";
    assistantMessages.appendChild(thinkingEl);
    assistantMessages.scrollTop = assistantMessages.scrollHeight;
    return thinkingEl;
  }

  function setAssistantBusy(isBusy) {
    assistantPending = isBusy;
    assistantSendBtn.disabled = isBusy;
    assistantInput.disabled = isBusy;
    assistantSendBtn.textContent = isBusy ? "Sending..." : "Send";
  }

  function clearAssistantChat() {
    assistantHistory = [];
    assistantMessages.replaceChildren();
    if (assistantEmptyHint) {
      assistantEmptyHint.classList.remove("hidden");
      assistantMessages.appendChild(assistantEmptyHint);
    }
  }

  function highlightActiveHistoryItem(scanId) {
    document.querySelectorAll(".history-item").forEach((el) => {
      el.classList.toggle("active", Number(el.dataset.scanId) === Number(scanId));
    });
  }

  async function loadHistory({ selectScanId = null } = {}) {
    try {
      const resp = await fetch("/api/scans");
      const data = await resp.json();
      const scans = data.scans || [];
      recentScans = scans;
      populateAssistantScanSelect(scans, selectScanId);
      if (!scans.length) {
        historyList.innerHTML = `<p class="empty-hint">No scans recorded yet.</p>`;
        return;
      }

      historyList.innerHTML = scans
        .map((item) => {
          const safeId = Number.isInteger(Number(item.scan_id)) ? String(Number(item.scan_id)) : "";
          return `
        <div class="history-item" data-scan-id="${escapeHtml(safeId)}">
          <div class="history-meta">
            <div class="history-host">${escapeHtml(item.hostname)}</div>
            <div class="history-date">${escapeHtml(String(item.scanned_at).slice(0, 19).replace("T", " "))}</div>
          </div>
          <div class="history-right">
            <span class="history-score">${escapeHtml(item.posture_score)}</span>
            <button class="history-del" data-delete-id="${escapeHtml(safeId)}" title="Delete scan">&times;</button>
          </div>
        </div>`;
        })
        .join("");

      if (activeScan) {
        highlightActiveHistoryItem(activeScan.scan_id);
      }
    } catch (err) {
      historyList.innerHTML = `<p class="empty-hint">Failed to load history.</p>`;
    }
  }

  async function loadScanById(scanId) {
    const numericId = Number(scanId);
    if (!Number.isInteger(numericId) || numericId <= 0) {
      showBanner("Invalid scan ID.", "error");
      return;
    }
    try {
      const resp = await fetch(`/api/scans/${encodeURIComponent(String(numericId))}`);
      const data = await resp.json();
      if (!resp.ok) {
        showBanner(data.error || "Failed to load scan.", "error");
        return;
      }
      renderScan(data);
    } catch (err) {
      showBanner(`Failed to fetch scan #${scanId}: ${err.message}`, "error");
    }
  }

  async function executeScan(target, extraOptions = {}) {
    hideBanner();

    if (!authorizedCheck.checked) {
      showBanner(
        "Authorization confirmation is required. Check the confirmation box before running a scan.",
        "error"
      );
      return;
    }
    if (!target) {
      showBanner("Please enter a target domain or URL.", "error");
      return;
    }

    setLoading(true);
    try {
      const resp = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target,
          authorized: true,
          skip_cve: Boolean(skipCveCheck && skipCveCheck.checked),
          skip_takeover_check: Boolean(skipTakeoverCheck && skipTakeoverCheck.checked),
          skip_email_auth: Boolean(skipEmailAuthCheck && skipEmailAuthCheck.checked),
          skip_caa: Boolean(skipCaaCheck && skipCaaCheck.checked),
          skip_hsts_preload: Boolean(skipHstsPreloadCheck && skipHstsPreloadCheck.checked),
          skip_breach_check: Boolean(skipBreachCheck && skipBreachCheck.checked),
          origin_discovery: Boolean(originDiscoveryCheck && originDiscoveryCheck.checked),
          skip_advisor: Boolean(skipAdvisorCheck && skipAdvisorCheck.checked),
          advisor_minimal: Boolean(advisorMinimalCheck && advisorMinimalCheck.checked),
          ...extraOptions,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        showBanner(data.error || "Scan failed.", "error");
        return;
      }
      renderScan(data);
      await loadHistory({ selectScanId: data.scan_id });
    } catch (err) {
      showBanner(`Network or API error: ${err.message}`, "error");
    } finally {
      setLoading(false);
    }
  }

  scanForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    await executeScan(targetInput.value.trim());
  });

  advisorSuggestionsList.addEventListener("click", async (event) => {
    const btn = event.target.closest("[data-advisor-module]");
    if (!btn || !activeScan) return;
    const mod = btn.dataset.advisorModule;
    if (!Object.prototype.hasOwnProperty.call(ADVISOR_MODULE_ACTIONS, mod)) return;
    const target = targetInput.value.trim() || activeScan.target || activeScan.hostname;
    await executeScan(target, ADVISOR_MODULE_ACTIONS[mod].payload);
  });

  historyList.addEventListener("click", async (event) => {
    const delBtn = event.target.closest("[data-delete-id]");
    if (delBtn) {
      event.stopPropagation();
      const id = Number(delBtn.dataset.deleteId);
      if (!Number.isInteger(id) || id <= 0) return;
      await fetch(`/api/scans/${encodeURIComponent(String(id))}`, { method: "DELETE" });
      if (activeScan && Number(activeScan.scan_id) === id) {
        activeScan = null;
        dashboardBody.classList.add("hidden");
        emptyState.classList.remove("hidden");
        exportJsonBtn.disabled = true;
        exportMdBtn.disabled = true;
      }
      await loadHistory();
      return;
    }

    const item = event.target.closest(".history-item");
    if (item) {
      switchWorkspaceTab("scanWorkspace");
      await loadScanById(Number(item.dataset.scanId));
    }
  });

  refreshHistoryBtn.addEventListener("click", () => loadHistory());

  document.querySelectorAll(".workspace-tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      switchWorkspaceTab(btn.dataset.workspaceTab);
    });
  });

  assistantInput.addEventListener("input", () => {
    assistantCharCount.textContent = `${assistantInput.value.length} / ${MAX_ASSISTANT_MESSAGE_LENGTH}`;
  });

  assistantInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      assistantForm.requestSubmit();
    }
  });

  assistantClearBtn.addEventListener("click", () => {
    clearAssistantChat();
  });

  assistantForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (assistantPending) return;

    const rawValue = assistantInput.value;
    const message = rawValue.trim();
    if (!message) return;
    if (rawValue.length > MAX_ASSISTANT_MESSAGE_LENGTH) {
      appendAssistantMessage(
        "assistant",
        `Message exceeds maximum length of ${MAX_ASSISTANT_MESSAGE_LENGTH} characters.`,
        { isError: true }
      );
      return;
    }

    const scanId = assistantScanSelect.value ? Number(assistantScanSelect.value) : null;
    const historyToSend = assistantHistory.slice(-MAX_ASSISTANT_HISTORY_TURNS);

    appendAssistantMessage("user", message);
    assistantInput.value = "";
    assistantCharCount.textContent = `0 / ${MAX_ASSISTANT_MESSAGE_LENGTH}`;

    setAssistantBusy(true);
    const thinkingEl = appendThinkingIndicator();

    try {
      const resp = await fetch("/api/assistant/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          scan_id: scanId,
          message,
          history: historyToSend,
        }),
      });
      let data = {};
      try {
        data = await resp.json();
      } catch (_) {
        data = {};
      }
      thinkingEl.remove();

      if (!resp.ok) {
        appendAssistantMessage(
          "assistant",
          data.error || "Assistant request failed. Please try again.",
          { isError: true }
        );
        return;
      }

      const replyText = String(data.reply || "");
      const proposedActions = Array.isArray(data.proposed_actions) ? data.proposed_actions : [];

      assistantHistory.push({ role: "user", content: message });
      assistantHistory.push({ role: "assistant", content: replyText });
      if (assistantHistory.length > MAX_ASSISTANT_HISTORY_TURNS) {
        assistantHistory = assistantHistory.slice(-MAX_ASSISTANT_HISTORY_TURNS);
      }

      appendAssistantMessage("assistant", replyText, {
        proposedActions,
        scanId: data.scan_id ?? scanId,
      });
    } catch (err) {
      thinkingEl.remove();
      appendAssistantMessage(
        "assistant",
        `Network or API error: ${err.message}`,
        { isError: true }
      );
    } finally {
      setAssistantBusy(false);
      assistantInput.focus();
    }
  });

  assistantMessages.addEventListener("click", async (event) => {
    const btn = event.target.closest("[data-assistant-action]");
    if (!btn) return;

    const action = btn.dataset.assistantAction;
    if (!ALLOWED_ASSISTANT_ACTIONS.has(action)) return;

    const btnScanId = btn.dataset.scanId ? Number(btn.dataset.scanId) : null;
    const selectedScanId = assistantScanSelect.value ? Number(assistantScanSelect.value) : null;
    const resolvedScanId = btnScanId || selectedScanId || (activeScan && activeScan.scan_id) || null;

    if (action === "run_scan") {
      const matchedSummary = findScanSummary(resolvedScanId);
      const fallbackTarget =
        (matchedSummary && (matchedSummary.target || matchedSummary.hostname)) ||
        (activeScan && (activeScan.target || activeScan.hostname)) ||
        "";
      if (!targetInput.value.trim() && fallbackTarget) {
        targetInput.value = fallbackTarget;
      }
      const target = targetInput.value.trim();

      if (!authorizedCheck.checked) {
        promptAuthorizationFirst();
        return;
      }
      if (!target) {
        targetInput.focus();
        showBanner("Please enter an authorized target domain or URL before running a scan.", "error");
        return;
      }

      switchWorkspaceTab("scanWorkspace");
      await executeScan(target);
      return;
    }

    if (action === "view_scan") {
      if (!resolvedScanId) {
        showBanner("Select a scan in the Assistant or History sidebar first.", "error");
        return;
      }
      switchWorkspaceTab("scanWorkspace");
      await loadScanById(resolvedScanId);
      return;
    }

    if (action === "export_json") {
      const numericId = Number(resolvedScanId);
      if (!Number.isInteger(numericId) || numericId <= 0) {
        showBanner("Select a scan first to export JSON.", "error");
        return;
      }
      window.location.href = `/api/scans/${encodeURIComponent(String(numericId))}/export?format=json`;
      return;
    }

    if (action === "none") {
      const rationale = btn.dataset.rationale || "Advisory note only — no automated action.";
      showBanner(rationale, "info");
    }
  });

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(btn.dataset.tab).classList.add("active");
    });
  });

  document.getElementById("severityFilters").addEventListener("click", (event) => {
    const chip = event.target.closest(".filter-chip");
    if (!chip) return;
    document.querySelectorAll(".filter-chip").forEach((c) => c.classList.remove("active"));
    chip.classList.add("active");
    activeSeverityFilter = chip.dataset.severity;
    if (activeScan) {
      renderFindingsTable(activeScan);
    }
  });

  subdomainSearch.addEventListener("input", () => {
    if (activeScan) {
      renderSubdomainsAndDns(activeScan);
    }
  });

  exportJsonBtn.addEventListener("click", () => {
    const numericId = activeScan && Number(activeScan.scan_id);
    if (!Number.isInteger(numericId) || numericId <= 0) return;
    window.location.href = `/api/scans/${encodeURIComponent(String(numericId))}/export?format=json`;
  });

  exportMdBtn.addEventListener("click", () => {
    const numericId = activeScan && Number(activeScan.scan_id);
    if (!Number.isInteger(numericId) || numericId <= 0) return;
    window.location.href = `/api/scans/${encodeURIComponent(String(numericId))}/export?format=markdown`;
  });

  initSidebar();
  loadHistory();
})();
