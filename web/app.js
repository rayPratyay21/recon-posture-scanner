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
  const ALLOWED_ASSISTANT_ACTIONS = new Set(["run_scan", "view_scan", "export_json", "none"]);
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
    const key = String(severity || "Info").toLowerCase();
    return `<span class="badge badge-${escapeHtml(key)}">${escapeHtml(severity)}</span>`;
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
        const vals = records[rtype] || [];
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
    const nsText = (whois.nameservers || []).length ? whois.nameservers.join(", ") : "N/A";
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
    const secTxt = passive.security_txt || {};
    const exposed = (passive.exposed_paths || []).filter((p) => p.exposed);
    const mixed = passive.mixed_content || [];

    const passiveRows = [
      ["robots.txt", robots.present ? `Present (${robots.disallow_count} Disallow rules)` : "Not found"],
      ["security.txt", secTxt.present ? `Present (${secTxt.path})` : "Not found"],
      [
        "Exposed Sensitive Paths",
        exposed.length ? exposed.map((e) => `${e.path} (HTTP ${e.status_code})`).join(", ") : "None exposed",
      ],
      ["Mixed Content Items", mixed.length ? `${mixed.length} insecure http:// subresource(s)` : "None detected"],
    ];
    document.getElementById("passiveSignals").innerHTML = passiveRows
      .map(([k, v]) => `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd>`)
      .join("");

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
      const link = document.createElement("a");
      link.href = `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(row.cveId)}`;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.className = "nvd-link";
      link.textContent = row.cveId;
      idTd.appendChild(link);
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
      advisorSuggestionsList.innerHTML = "";
      return;
    }

    if (status === "skipped") {
      advisorNotice.textContent = "AI advisor was skipped for this scan.";
      advisorSuggestionsList.innerHTML = "";
      return;
    }

    if (status === "unavailable") {
      advisorNotice.textContent =
        "AI advisor was unavailable (timeout, rate limit, or invalid response). Posture results above are unaffected.";
      advisorSuggestionsList.innerHTML = "";
      return;
    }

    const privacyHint = advisor.minimal_mode
      ? "Minimal privacy mode was active (raw headers/banners redacted)."
      : "Advisory only — suggestions never execute automatically.";
    advisorNotice.textContent = privacyHint;

    if (!suggestions.length) {
      advisorSuggestionsList.innerHTML = `<p class="empty-hint">No additional follow-up steps suggested.</p>`;
      return;
    }

    advisorSuggestionsList.innerHTML = suggestions
      .map((item) => {
        const mod = typeof item.maps_to_module === "string" ? item.maps_to_module : null;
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

        const card = document.createElement("div");
        card.className = "assistant-action-card";

        const head = document.createElement("div");
        head.className = "assistant-action-head";

        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "secondary-btn assistant-action-btn";
        btn.textContent = String(item.label || actionType);
        btn.dataset.assistantAction = actionType;
        if (item.rationale) {
          btn.dataset.rationale = String(item.rationale);
        }
        if (scanId !== null && scanId !== undefined) {
          btn.dataset.scanId = String(scanId);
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
        .map(
          (item) => `
        <div class="history-item" data-scan-id="${escapeHtml(item.scan_id)}">
          <div class="history-meta">
            <div class="history-host">${escapeHtml(item.hostname)}</div>
            <div class="history-date">${escapeHtml(String(item.scanned_at).slice(0, 19).replace("T", " "))}</div>
          </div>
          <div class="history-right">
            <span class="history-score">${escapeHtml(item.posture_score)}</span>
            <button class="history-del" data-delete-id="${escapeHtml(item.scan_id)}" title="Delete scan">&times;</button>
          </div>
        </div>`
        )
        .join("");

      if (activeScan) {
        highlightActiveHistoryItem(activeScan.scan_id);
      }
    } catch (err) {
      historyList.innerHTML = `<p class="empty-hint">Failed to load history.</p>`;
    }
  }

  async function loadScanById(scanId) {
    try {
      const resp = await fetch(`/api/scans/${scanId}`);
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
      await fetch(`/api/scans/${id}`, { method: "DELETE" });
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
      if (!resolvedScanId) {
        showBanner("Select a scan first to export JSON.", "error");
        return;
      }
      window.location.href = `/api/scans/${encodeURIComponent(resolvedScanId)}/export?format=json`;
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
    if (!activeScan || !activeScan.scan_id) return;
    window.location.href = `/api/scans/${activeScan.scan_id}/export?format=json`;
  });

  exportMdBtn.addEventListener("click", () => {
    if (!activeScan || !activeScan.scan_id) return;
    window.location.href = `/api/scans/${activeScan.scan_id}/export?format=markdown`;
  });

  initSidebar();
  loadHistory();
})();
