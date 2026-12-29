# Internal VAPT AI Workflow

A repeatable, AI-assisted workflow for performing **Internal Vulnerability Assessment & Penetration Testing (VAPT)** — verifying real deployment perimeters, catching modern edge/cloud/Zero-Trust/serverless bypasses, re-rating severity with context, and delivering **dual-audience (Plain English + Technical) reports with multi-cycle version history**.

> **Scope & Sanitization Note:** This public repository documents *generic methodology, reusable checklists, CLI helpers, and sanitized templates only*. It contains **zero real domains, zero cloud project IDs, zero credentials, and zero client or personal findings**. All sample hosts (`app.example.com`, `portal.example.com`) and findings are purely illustrative.

---

## Repository Contents

| Path | Purpose |
|---|---|
| [`checklists/owasp-web-api-sdk-cmp-checklist.md`](checklists/owasp-web-api-sdk-cmp-checklist.md) | 7-domain field checklist covering DNS/Edge perimeter verification, URL-encoding & path-normalization bypasses, Zero Trust / Cloud SSO, Serverless & API hardening, Multi-Tenant opaque-origin CSP sandboxes, Cloud IAM / Storage / CI-CD supply chain, and CMP/Privacy audits. |
| [`scripts/cvss_contextual_rater.py`](scripts/cvss_contextual_rater.py) | Zero-dependency Python CLI that computes CVSS v3.1 base scores alongside verified deployment perimeter notes (`external-lb`, `zero-trust-gated`, `vpn-or-iap-only`, `staging-only`), compensating controls, and plain-English SLA priority guidance. |
| [`templates/vapt-report-template.html`](templates/vapt-report-template.html) (+ `.css` / `.js`) | Interactive **v3.0 Material 3** dual-audience HTML report template with **Plain-English (What / How Exploited / How Fixed)** cards, **Reading Mode toggle** (`Plain English + Technical`, `Plain English Only`, `Technical Deep-Dive`), **Multi-Cycle Version History** timeline, severity & search filtering, light/dark toggle, CSV export, print-to-PDF support, and **strict CSP** (`script-src 'self'`, zero inline scripts/styles, zero `.innerHTML`). |
| [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | SHA-pinned, least-privilege (`permissions: contents: read`) OSS CI running `py_compile`, Ruff, Bandit, `node --check`, strict-CSP & safe-DOM assertions, workflow SHA-pinning verification, and checksum-verified Gitleaks secret scanning. |

---

## What This Workflow Achieves

| Capability | Outcome |
|---|---|
| **Perimeter verification** | Confirm the *live deployed* CDN, load balancer, and alternate preview origins (`*.pages.dev`, `*.workers.dev`, `*.run.app`) before rating exposure. |
| **Edge & middleware bypass testing** | Catch `%xx` percent-encoding (`/%73erver.js`), double slashes (`//server.js`), backslash traversal, and SPA HTML fallthrough on `/api/*`. |
| **Zero Trust & Cloud SSO auditing** | Detect overbroad email-domain rules, spoofable identity headers without RS256 JWKS verification, missing `HttpOnly` on SSO cookies, query-string invite leaks, and missing `session_version` revocation. |
| **Serverless & storage hardening** | Audit `allUsers` invokers, exposed `/docs`, plaintext env secrets vs. Secret Manager refs, `max-instances` & body-size caps (`413`), constant-time SHA-256 secret checks, opaque-origin CSP sandboxes, and UBLA/PAP/Soft-Delete storage policies. |
| **Contextual severity re-rating** | Correct inflated or understated severities using CVSS v3.1 + verified perimeter & compensating controls. |
| **Dual-audience & multi-cycle reporting** | Present findings so leadership reads plain-English risk & fixes while engineers get vectors, evidence, code snippets, and a chronological Cycle 1 → Cycle 2 audit trail. |

---

## Quickstart

### 1. Contextual CVSS v3.1 Re-Rating CLI

```bash
python3 scripts/cvss_contextual_rater.py \
  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N" \
  --perimeter zero-trust-gated \
  --controls exact-email-allowlist rs256-jwks-verify
```

Outputs structured JSON with `base_score`, `severity`, `deployed_perimeter`, `perimeter_note`, `compensating_controls`, and `plain_english_priority`.

### 2. Interactive v3.0 Report Template

Open `templates/vapt-report-template.html` in any modern browser (or serve locally with `python3 -m http.server` from `templates/`), and replace `SAMPLE_DATA` inside `templates/vapt-report-template.js` with your engagement's sanitized findings and `versionHistory` entries.

Key built-in features:
- **Reading Mode Toggle:** Switch live between *Plain English + Technical*, *Plain English Only*, and *Technical Deep-Dive*.
- **Plain-English Triad per Finding:** *What Was Found* · *How Someone Could Exploit It* · *How We Fixed It*.
- **Version History Timeline:** Track every baseline scan, remediation wave, and live re-pentest (`v1.0` → `v2.0` → …).
- **Strict CSP & Safe DOM:** Zero inline `<script>`, zero inline `<style>`, zero `on*=` handlers, and zero `.innerHTML` — enforced in CI.
- **Export & Print:** One-click CSV export and high-contrast light-mode `@media print` styling for clean PDF deliverables.

---

## Methodology (Multi-Cycle Lifecycle)

### 1. Scoping & Written Authorization
- Confirm in-scope domains, APIs, cloud accounts, and testing windows in writing before sending any requests.
- Enumerate real production entrypoints *and* legacy/preview origins (`*.pages.dev`, `*.workers.dev`, `*.github.io`, `*.run.app`).

### 2. Reconnaissance & Edge Verification
- Verify DNS (`dig +short`), TLS SANs, HSTS, DNSSEC, SPF/DMARC, and WAF rate-limiting rules.
- Probe edge middleware with encoded/normalized paths (`/%73erver.js`, `//server.js`, `/\server.js`) and unmatched `/api/*` routes.

### 3. Finding Revalidation, Cloud & Source Review
- Reproduce each reported or discovered issue safely against the live perimeter and record exact request/response evidence.
- Cross-check source code, Zero Trust policies, serverless IAM/secrets, multi-tenant sandboxing headers, and CI/CD workflow hygiene using [`checklists/owasp-web-api-sdk-cmp-checklist.md`](checklists/owasp-web-api-sdk-cmp-checklist.md).

### 4. Contextual Severity Assessment
- Score confirmed findings with `scripts/cvss_contextual_rater.py`.
- Adjust narrative priority for real-world exposure, verified Zero Trust controls, data sensitivity, and blast radius.

### 5. Remediation Waves & Cycle 2 Re-Pentest
- Verify every fix directly against live production endpoints after deployment (not just in code review).
- Log each verification wave in the report's **Version History** timeline so regressions or edge-case bypasses discovered in Cycle 2 are tracked transparently.

### 6. Dual-Audience Reporting
- Deliver both plain-English impact summaries (for executives/non-technical owners) and reproducible technical evidence + remediation snippets (for engineering) via the strict-CSP HTML template, PDF export, or Markdown.

---

## Finding Status Definitions

| Status | Meaning |
|---|---|
| **Confirmed** | Reproduced against the live perimeter; exploitable as described |
| **Confirmed (Re-rated)** | Reproduced, but real-world severity differs from original vendor score |
| **Fixed (Verified Live)** | Remediation deployed and independently re-tested in a follow-up cycle |
| **Not Reproducible** | Could not reproduce against the verified production perimeter |
| **Wrong Perimeter** | Original test targeted an orphaned staging host or non-production alias |
| **Informational** | Real observation with no direct exploitable security impact |

---

## Recommended Open-Source & Security Tooling

- **Proxy & Web Testing:** [Burp Suite](https://portswigger.net/burp), [OWASP ZAP](https://www.zaproxy.org/)
- **Recon & HTTP Probing:** `dig`, `curl`, [httpx](https://github.com/projectdiscovery/httpx), [subfinder](https://github.com/projectdiscovery/subfinder), [ffuf](https://github.com/ffuf/ffuf), [Nuclei](https://github.com/projectdiscovery/nuclei)
- **SAST, Supply Chain & Secrets:** [CodeQL](https://codeql.github.com/), [Semgrep](https://semgrep.dev/), [Ruff](https://docs.astral.sh/ruff/), [Bandit](https://bandit.readthedocs.io/), [Trivy](https://github.com/aquasecurity/trivy), [Gitleaks](https://github.com/gitleaks/gitleaks)

---

## Principles & Ethics

- **Verify before you trust.** Every finding — and every fix — is a hypothesis until verified live.
- **Test only with explicit authorization.** Stay strictly inside agreed scope and testing windows.
- **Minimize and protect evidence.** Never exfiltrate unnecessary data or commit real targets/secrets to public repos.
- **Follow responsible disclosure.** Handle all assessment artifacts confidentially.

---

## License

MIT — see [`LICENSE`](LICENSE).

*This repository is a generic methodology and template resource. It does not contain, and must never contain, client-specific, proprietary, or confidential data.*
