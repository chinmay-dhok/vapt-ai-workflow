# Internal VAPT Revalidation Checklist (Web, API, Serverless, Zero Trust & CMP)

A reusable, defense-first field checklist covering perimeter verification, edge middleware bypasses, Zero Trust / SSO, serverless & API hardening, multi-tenant sandboxing, cloud IAM & CI/CD supply chain, and privacy/CMP audits.

> **Sanitization notice:** All example hosts, headers, and paths (`app.example.com`, `portal.example.com`) are generic placeholders. Confirm written authorization and scope before testing any live system.

---

## 1. Perimeter, Edge & DNS Verification (Before Scoring!)
- [ ] Resolve `dig +short <host>` and inspect the TLS SAN chain to confirm you are testing the **live production load balancer / CDN**, not an orphaned staging pod or retired IP.
- [ ] Check for **alternate/legacy origins** (`*.github.io`, `*.pages.dev`, `*.workers.dev`, `*.run.app` preview URLs) that bypass WAF/Access rules or omit security headers.
- [ ] If retiring a legacy `<user>.github.io` / branch-deployed Pages site, verify its build mode is switched to **workflow-only** (otherwise future pushes to `main` silently re-publish it!).
- [ ] Verify edge TLS minimum (`>= 1.2`), TLS 1.3, Always-Use-HTTPS, and Zone HSTS (`max-age=31536000; includeSubDomains; preload; nosniff`).
- [ ] Verify DNSSEC (`dig +short DS <domain> @1.1.1.1` and `@8.8.8.8`), SPF alignment, and DMARC enforcement (`p=quarantine` or `p=reject`).
- [ ] Confirm edge WAF rate-limiting rules cover `POST` authentication, access-request, and public telemetry ingest endpoints.

## 2. Edge Middleware & Routing Bypass Checks (OWASP WSTG-CONF / A01)
- [ ] **URL-encoding & path normalization bypasses:** When middleware blocks internal paths (`/server.js`, `/package.json`, `/scripts/`, `/.env`, `/.git/`), test:
  - Single & double percent-encoding (`/%73erver.js`, `/%2573erver.js`, `/%70ackage.json`)
  - Duplicate slashes (`//server.js`, `//scripts/worker.py`) and backslashes (`/\server.js`)
  - Case variations (`/Server.js`, `/Package.json`)
  - Confirm middleware **decodes percent-encoding, replaces backslashes, collapses `/+` → `/`, and lowercases *before* matching blocklists** (returning `400` on malformed `%` sequences).
- [ ] **SPA HTML fallthrough on `/api/*`:** Request `/api/nonexistent` and wrong-method API routes — confirm the edge returns `404 application/json` (`Cache-Control: private, no-store`, `X-Content-Type-Options: nosniff`), never a `200 text/html` SPA shell.
- [ ] **Non-public build artifact exposure:** Check `/server.js`, `/package.json`, `/Dockerfile`, `/wrangler.toml`, `/_headers`, `/.env`, `/.git/HEAD`, `/scripts/*`, and archived PDFs/exports.
- [ ] **Wildcard CORS on gated apps:** Check whether hosting platforms inject `Access-Control-Allow-Origin: *` by default on private/authenticated portals; strip it via Transform Rules or middleware where cross-origin reads are unneeded.

## 3. Zero Trust, Cloud SSO & Session Management (OWASP WSTG-ATHN / A07)
- [ ] **Overbroad IdP / domain rules:** Flag wildcard consumer email domains (e.g. `email_domain: gmail.com`) or retired partner domains on Zero Trust Access / IAP policies — require exact allowlisted addresses.
- [ ] **Spoofable identity headers:** Send forged `Cf-Access-Authenticated-User-Email`, `X-Forwarded-User`, or `X-Goog-Authenticated-User-Email` headers directly; verify the backend fails closed and verifies cryptographic RS256 JWKS JWTs (`alg`, `aud`, `iss`, `exp`, `nbf` + JWKS refetch cooldown).
- [ ] **Invite & magic-link hygiene:** Verify invite/reset codes use >=80-bit CSPRNG entropy, single-use consumption, <=72h expiry, IP/account rate limiting, and URL `#fragment` delivery (`#invite=...`) instead of query strings (preventing leakage via `Referer` headers and access logs).
- [ ] **Session cookies & instant revocation:** Confirm `HttpOnly` (including on Zero Trust Access SSO cookies!), `Secure`, `SameSite=Lax/Strict`, bounded TTL (`<= 7d`), and server-side `session_version` / hash-bound grant cookies so password changes or revocations kill active sessions immediately.
- [ ] **Anti-enumeration & minimal health:** Confirm `/api/access/status`, `/forgot-password`, and `/health` return identical uniform responses (rate-limited) and minimal `{"ok": true}` metadata without exposing config flags or user existence.
- [ ] **Open redirect checks:** Probe `?next=//evil.example`, `?next=/\evil.example`, and CRLF sequences across login screens, SSO callbacks, and client-side `location.href` redirects.

## 4. Web, API, Serverless & Microservice High-Signal Checks (OWASP API Top 10)
- [ ] **Public serverless invokers (`allUsers`):** Audit Cloud Run / Lambda endpoints for unauthenticated state-changing `POST` routes, exposed Swagger/OpenAPI (`/docs`, `/openapi.json`, `/redoc`), plaintext secret env vars (prefer Secret Manager `secretKeyRef`), non-root container UID, `max-instances` cap, and `HEAD /health` support.
- [ ] **SSRF & Open Proxy:** Test URL-fetching/webhook/preview parameters against internal metadata (`169.254.169.254` with `Metadata-Flavor: Google`) and RFC1918 cluster services.
- [ ] **CORS Misconfiguration:** Send `Origin: https://evil.example` and `Origin: null`; flag highest risk when paired with `Access-Control-Allow-Credentials: true` on authenticated endpoints.
- [ ] **OTP / Auth Rate Limiting:** Test `/send-otp` and `/verify-otp` across IP rotation, phone-number normalization (`+91` vs `091` vs whitespace), and response status leakage.
- [ ] **Body-size, Content-Type & Origin gates:** Enforce `Content-Type: application/json` (`415`), strict `Origin` allowlists (`403`), pre-read `Content-Length` + streaming byte caps (`413`) before JSON parsing, and cooldowns (`429` + `Retry-After`) on expensive upstream warehouse/collector triggers.
- [ ] **Constant-time secret comparison & split credentials:** Compare bearer/webhook/cron tokens using fixed-length SHA-256 digests + `hmac.compare_digest` / `crypto.subtle.timingSafeEqual` (avoid early-return `a.length !== b.length` leaks). Separate scheduler cron secrets from downstream service-to-service tokens.
- [ ] **Prototype pollution, error sanitization & IP minimization:** Reject `__proto__`, `constructor`, `prototype` keys using `Object.create(null)` + bounded types/lengths; log detailed exceptions server-side while returning generic 5xx messages; hash visitor IPs with daily-rotating secret salts (DPDPA/GDPR hygiene).
- [ ] **URL Token Leakage:** Inspect `Referer` headers, OAuth redirect flows, and browser history for bearer/session tokens passed in query strings.

## 5. Multi-Tenant / Uploaded Content Isolation & Strict CSP (`script-src 'self'`)
- [ ] **Same-origin uploaded HTML trap:** Isolate user-uploaded HTML/dashboards on a separate sandbox domain OR serve them with HTTP `Content-Security-Policy: ...; sandbox allow-scripts allow-forms allow-downloads allow-popups` (**without** `allow-same-origin`) so uploaded JS executes in an opaque `null` origin and cannot access host cookies, `localStorage`, or authenticated `/api/*`.
- [ ] **Zero inline JS & strict CSP everywhere:** Eliminate `'unsafe-inline'` in `script-src` across *all* routes (including legacy pages/catch-all header rules).
- [ ] **Delegated event handler allowlists:** When replacing inline `on*=` handlers with `data-on*` delegation, restrict invocation to an explicit `Set` of approved handler names + `Object.prototype.hasOwnProperty.call(window, name)` (never call arbitrary `window[name]`).
- [ ] **Allowlist-based DOM sanitization:** Avoid `.innerHTML`; when parsing trusted HTML templates, use `DOMParser` with an explicit **tag allowlist** (blocking `script`, `svg`, `math`, `object`, `embed`, `base`, `meta`, `style`, `form`), strict `iframe` origin allowlist (e.g. `https://www.youtube-nocookie.com/embed/`), and safe URL-scheme filtering (blocking `javascript:`, `data:`, `vbscript:`, `//`).

## 6. Cloud IAM, Storage & CI/CD Supply Chain (OWASP A01 / A08)
- [ ] **Cloud IAM least privilege:** Audit external personal accounts holding `Owner`, `Editor`, or `projectIamAdmin`; remove default Compute SA usage on workloads; check for user-managed static SA keys; scope Secret Manager `secretAccessor` per secret (not project-wide).
- [ ] **Network & API key hygiene:** Remove unused `0.0.0.0/0` SSH/RDP/ICMP default VPC firewall rules; delete stale cloud services; restrict API keys by API target, IP, or HTTP referrer; enforce query byte caps (`maximumBytesBilled`) on analytics queries.
- [ ] **Object storage recovery:** Verify GCS / S3 enforces Uniform Bucket-Level Access, Public Access Prevention, scoped CORS, and >=7-day Soft Delete / Versioning recovery.
- [ ] **CI/CD pinning & SAST coverage:** Pin every GitHub Actions `uses:` reference to a full 40-char commit SHA, set `permissions: contents: read`, enable CodeQL + Dependabot + secret-scanning push protection, and scan **all** Python/JS entrypoints (including container subpaths like `cloud-run/server.py`) with Ruff, Bandit, Gitleaks, and safe XML parsers (`<!DOCTYPE`/`<!ENTITY` rejection + byte cap).
- [ ] **Manual account verification:** Confirm 2FA (passkey/TOTP) on GitHub & cloud admin accounts and prune expired/unused API tokens.

## 7. Privacy & Consent Management Platform (CMP) Technical Audit
- [ ] **Stage 1 (Pre-Consent Load):** Clear storage, load page, capture HAR — confirm zero analytics/ad-pixel network calls or non-essential cookies fire before user interaction.
- [ ] **Stage 2 (Reject-All Parity):** Click Reject All — confirm non-essential trackers stay silent and dark-pattern button symmetry is respected.
- [ ] **Stage 3 (DOM Sanitizer Review):** Test custom banner labels/notice fields for stored DOM XSS / sanitizer bypasses.
