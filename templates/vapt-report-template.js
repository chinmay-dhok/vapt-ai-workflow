/* Strict-CSP Interactive VAPT Report Template v3.0 (Zero innerHTML · Zero inline handlers) */
(function () {
  "use strict";

  const THEME_KEY = "vapt_template_theme_v3";

  const SAMPLE_DATA = {
    versionHistory: [
      {
        version: "v2.0",
        date: "2026-01-15",
        current: true,
        score: "4 / 5 Fixed · 0 Critical Open",
        title: "Cycle 2 Re-Pentest & Plain-English Edition",
        summary: "Re-tested live production endpoints after Wave 1 fixes; caught a URL-encoded middleware bypass (/%73erver.js), pinned CI workflows to 40-char commit SHAs, and added plain-English summaries for non-technical leadership.",
      },
      {
        version: "v1.0",
        date: "2026-01-10",
        current: false,
        score: "5 Findings Logged",
        title: "Cycle 1 Baseline Assessment",
        summary: "Initial perimeter verification, Zero Trust SSO review, serverless API review, multi-tenant isolation audit, and CI/CD supply-chain review against app.example.com.",
      },
    ],
    findings: [
      {
        id: "F-01",
        cycle: "Cycle 1",
        severity: "critical",
        status: "Fixed",
        cvss: "9.1",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        title: "Overbroad Consumer Email Domain Rule on Zero Trust Portal",
        asset: "portal.example.com (Zero Trust Access Policy)",
        plainSummary: "A private internal portal accidentally let anyone with a free consumer email account sign in.",
        plainWhat: "The access policy allowed an entire public email domain instead of naming only the specific authorized team members.",
        plainExploit: "Any stranger with an account on that public email provider could request a one-time login code and read private internal documents.",
        plainFix: "Replaced the wildcard domain rule with exact individual email addresses and disabled preview deployment links.",
        evidence: "GET /access/apps/<id> returned include: [{ email_domain: 'example-mail.test' }] with OTP IdP enabled.",
        snippet: "# Restrict strictly to exact named principals\ninclude:\n  - email: security-lead@example.com",
      },
      {
        id: "F-02",
        cycle: "Cycle 2",
        severity: "medium",
        status: "Fixed",
        cvss: "5.3",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        title: "URL-Encoded & Double-Slash Middleware Blocklist Bypass",
        asset: "app.example.com/functions/_middleware.js",
        plainSummary: "Disguised URLs (like /%73erver.js) slipped past the rule blocking internal helper files.",
        plainWhat: "Middleware blocked /server.js (404), but checked the raw URL without decoding percent-encoding or collapsing duplicate slashes.",
        plainExploit: "An attacker could request /%73erver.js or //server.js to bypass the filter and download internal scripts for reconnaissance.",
        plainFix: "Normalized paths (decodeURIComponent, backslash-to-slash, collapse /+, lowercase) before matching blocklists.",
        evidence: "GET /server.js -> 404 | GET /%73erver.js -> 200 | GET //server.js -> 200 (prior to fix).",
        snippet: "const norm = decodeURIComponent(url.pathname).replace(/\\\\/g, '/').replace(/\\/+/g, '/').toLowerCase();",
      },
      {
        id: "F-03",
        cycle: "Cycle 1",
        severity: "high",
        status: "Fixed",
        cvss: "8.2",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:L",
        title: "Unauthenticated Serverless Webhook & Plaintext Env Secret",
        asset: "collector-svc (acme-prod-01)",
        plainSummary: "A cloud automation API accepted requests without checking a secret and stored its config password in plain text.",
        plainWhat: "The public serverless endpoint had no token check, exposed /docs publicly, and kept its token as a plaintext environment variable.",
        plainExploit: "Anyone discovering the URL could trigger repeated expensive backend jobs, hijack downstream actions, or abuse cloud quotas.",
        plainFix: "Added Secret Manager token validation using constant-time SHA-256 comparison, disabled /docs, capped max-instances, and added a 1 MB body cap.",
        evidence: "POST /collect without Authorization returned 200 prior to fix; returns 401 and 413 (>1 MB) after fix.",
        snippet: "if not hmac.compare_digest(supplied_digest, expected_digest):\n    return json_response(401, {'error': 'Unauthorized'})",
      },
      {
        id: "F-04",
        cycle: "Cycle 2",
        severity: "high",
        status: "In Progress",
        cvss: "7.6",
        vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:L/A:N",
        title: "Same-Origin User-Uploaded HTML Without Opaque Sandbox",
        asset: "portal.example.com/uploads/*",
        plainSummary: "Uploaded custom HTML pages ran on the same website address as the admin portal.",
        plainWhat: "Uploaded dashboards were served from the main portal domain without a browser sandbox header separating them from admin APIs.",
        plainExploit: "A malicious uploaded file could run JavaScript that reads the logged-in user’s session or submits admin actions silently.",
        plainFix: "Serve uploaded HTML with an opaque-origin CSP sandbox (omitting allow-same-origin) or move uploads to a dedicated sandbox domain.",
        evidence: "Response header lacked `sandbox allow-scripts allow-forms` directive on uploaded text/html objects.",
        snippet: "Content-Security-Policy: default-src 'self'; script-src 'self'; sandbox allow-scripts allow-forms allow-downloads allow-popups",
      },
      {
        id: "F-05",
        cycle: "Cycle 2",
        severity: "low",
        status: "Fixed",
        cvss: "3.7",
        vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
        title: "Mutable Branch-Tag GitHub Actions Without Least-Privilege Permissions",
        asset: ".github/workflows/ci.yml",
        plainSummary: "Automated build workflows referenced movable version tags instead of immutable commit hashes.",
        plainWhat: "CI jobs pulled third-party Actions using mutable `@v4` tags and omitted explicit `permissions: contents: read`.",
        plainExploit: "If an upstream Action tag were compromised or re-pointed, CI runners could execute malicious code during routine builds.",
        plainFix: "Pinned every Action to its full 40-character commit SHA and declared explicit `permissions: contents: read` at workflow scope.",
        evidence: "Workflow YAML used `actions/checkout@v4` prior to fix; pinned to full 40-char SHA + read-only token permissions after fix.",
        snippet: "permissions:\n  contents: read\nsteps:\n  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1",
      },
    ],
  };

  let mode = "both";
  let sev = "all";
  let query = "";
  let searchTimer = null;

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === "text") node.textContent = String(v);
        else if (k === "class") node.className = String(v);
        else node.setAttribute(k, String(v));
      }
    }
    for (const c of children.flat()) {
      if (c) node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    }
    return node;
  }

  function applyTheme(next) {
    const theme = next === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", theme);
    const btn = document.getElementById("btn-theme");
    if (btn) {
      btn.textContent = theme === "light" ? "Dark Mode" : "Light Mode";
      btn.setAttribute("aria-label", theme === "light" ? "Switch to dark theme" : "Switch to light theme");
    }
    try { localStorage.setItem(THEME_KEY, theme); } catch {}
  }

  function renderSummary() {
    const total = SAMPLE_DATA.findings.length;
    const fixed = SAMPLE_DATA.findings.filter((f) => f.status === "Fixed").length;
    const openBySev = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of SAMPLE_DATA.findings) {
      if (f.status !== "Fixed") openBySev[f.severity] = (openBySev[f.severity] || 0) + 1;
    }

    const scorePill = document.getElementById("score-pill");
    if (scorePill) {
      scorePill.textContent = `${fixed} / ${total} Fixed · ${openBySev.critical} Critical Open`;
    }
    for (const level of ["critical", "high", "medium", "low"]) {
      const cell = document.getElementById(`fact-${level}`);
      if (cell) {
        const count = openBySev[level];
        cell.textContent = count === 0 ? "0 open ✓" : `${count} open`;
      }
    }
  }

  function setSeverity(nextSev) {
    sev = nextSev;
    document.querySelectorAll("[data-sev]").forEach((b) => {
      const active = b.getAttribute("data-sev") === sev;
      b.classList.toggle("active", active);
      b.setAttribute("aria-pressed", String(active));
    });
    renderFindings();
  }

  function renderFindings() {
    const host = document.getElementById("findings-host");
    if (!host) return;
    host.classList.toggle("mode-plain", mode === "plain");
    host.classList.toggle("mode-tech", mode === "tech");

    const q = query.trim().toLowerCase();
    const filtered = SAMPLE_DATA.findings.filter((f) => {
      if (sev !== "all" && f.severity !== sev) return false;
      if (!q) return true;
      const hay = [
        f.id, f.cycle, f.severity, f.status, f.title, f.asset,
        f.plainSummary, f.plainWhat, f.plainExploit, f.plainFix, f.evidence, f.snippet,
      ].join(" ").toLowerCase();
      return hay.includes(q);
    });

    const countEl = document.getElementById("visible-count");
    if (countEl) {
      countEl.textContent = `Showing ${filtered.length} of ${SAMPLE_DATA.findings.length}`;
    }

    if (filtered.length === 0) {
      host.replaceChildren(
        el("div", { class: "empty-state" },
          el("p", { text: "No findings match the active severity and search filters." })
        )
      );
      return;
    }

    host.replaceChildren(
      ...filtered.map((f) =>
        el("article", { class: "finding-card" },
          el("div", { class: "badges" },
            el("span", { class: "badge b-neutral", text: f.id }),
            el("span", { class: `badge b-${f.severity}`, text: `${f.severity} · CVSS ${f.cvss}` }),
            el("span", { class: "badge b-neutral", text: f.cycle }),
            el("span", { class: `badge ${f.status === "Fixed" ? "b-ok" : "b-medium"}`, text: f.status })
          ),
          el("h3", { class: "finding-title", text: f.title }),
          el("p", { class: "finding-summary", text: f.plainSummary }),
          el("div", { class: "plain-grid" },
            el("div", { class: "plain-box is-what" }, el("h4", { text: "What Was Found" }), el("p", { text: f.plainWhat })),
            el("div", { class: "plain-box is-exploit" }, el("h4", { text: "How Someone Could Exploit It" }), el("p", { text: f.plainExploit })),
            el("div", { class: "plain-box is-fix" }, el("h4", { text: "How We Fixed It" }), el("p", { text: f.plainFix }))
          ),
          el("div", { class: "tech-box" },
            el("div", {}, el("strong", { text: "Asset: " }), el("code", { text: f.asset })),
            el("div", {}, el("strong", { text: "CVSS Vector: " }), el("code", { text: f.vector })),
            el("div", {}, el("strong", { text: "Evidence: " }), f.evidence),
            el("pre", { text: f.snippet })
          )
        )
      )
    );
  }

  function renderHistory() {
    const host = document.getElementById("history-host");
    if (!host) return;
    host.replaceChildren(
      ...SAMPLE_DATA.versionHistory.map((h) =>
        el("article", { class: `history-card${h.current ? " is-current" : ""}` },
          el("div", {},
            el("span", { class: "history-tag", text: h.version }),
            el("span", { class: "history-date", text: h.date })
          ),
          el("div", {},
            el("h3", { text: `${h.title} (${h.score})` }),
            el("p", { text: h.summary })
          )
        )
      )
    );
  }

  function exportCsv() {
    const rows = [["ID", "Cycle", "Severity", "CVSS", "Status", "Title", "Plain Summary", "How Exploited", "How Fixed"]];
    for (const f of SAMPLE_DATA.findings) {
      rows.push([f.id, f.cycle, f.severity, f.cvss, f.status, f.title, f.plainSummary, f.plainExploit, f.plainFix]);
    }
    const csv = rows.map((r) => r.map((v) => `"${String(v).replace(/"/g, '""')}"`).join(",")).join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "vapt-report-sample.csv";
    a.click();
    URL.revokeObjectURL(url);
  }

  document.getElementById("btn-theme")?.addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
    applyTheme(cur);
  });
  document.getElementById("btn-print")?.addEventListener("click", () => window.print());
  document.getElementById("btn-csv")?.addEventListener("click", exportCsv);

  document.querySelectorAll("[data-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      mode = btn.getAttribute("data-mode");
      document.querySelectorAll("[data-mode]").forEach((b) => {
        const active = b === btn;
        b.classList.toggle("active", active);
        b.setAttribute("aria-pressed", String(active));
      });
      renderFindings();
    });
  });

  document.querySelectorAll("[data-sev]").forEach((btn) => {
    btn.addEventListener("click", () => setSeverity(btn.getAttribute("data-sev") || "all"));
  });

  document.querySelectorAll("[data-quick-sev]").forEach((btn) => {
    btn.addEventListener("click", () => {
      setSeverity(btn.getAttribute("data-quick-sev") || "all");
      document.getElementById("findings")?.scrollIntoView({ behavior: "smooth" });
    });
  });

  document.getElementById("search-input")?.addEventListener("input", (event) => {
    clearTimeout(searchTimer);
    const val = event.target.value;
    searchTimer = setTimeout(() => {
      query = val;
      renderFindings();
    }, 180);
  });

  try {
    const savedTheme = localStorage.getItem(THEME_KEY);
    if (savedTheme === "light" || savedTheme === "dark") applyTheme(savedTheme);
  } catch {}

  renderSummary();
  renderFindings();
  renderHistory();
})();
