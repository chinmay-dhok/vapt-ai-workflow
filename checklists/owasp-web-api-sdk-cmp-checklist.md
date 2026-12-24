# Internal VAPT Revalidation Checklist (Web, API, Mobile SDK & Cookie CMP)

## 1. Perimeter & Host Verification (Before Scoring!)
- [ ] Resolve `dig +short <host>` and TLS SAN chain to confirm you are testing the **live production load balancer / CDN**, not an orphaned staging pod or retired IP.
- [ ] Check whether WAF / Cloud Armor / IAP sits in front of the service and document exact bypass vs blocked behavior.

## 2. Web, API & Microservice High-Signal Checks
- [ ] **SSRF & Open Proxy:** Test URL-fetching/webhook/preview parameters against internal metadata (`169.254.169.254` with `Metadata-Flavor: Google`) and internal RFC1918 cluster services.
- [ ] **CORS Misconfiguration:** Send `Origin: https://evil.example` and `Origin: null`; flag only when paired with `Access-Control-Allow-Credentials: true` on authenticated endpoints.
- [ ] **OTP / Auth Rate Limiting:** Test `/send-otp` and `/verify-otp` across IP rotation, phone-number normalization (`+91` vs `091` vs whitespace), and response status leakage.
- [ ] **URL Token Leakage:** Inspect `Referer` headers, OAuth redirect flows, and browser history for bearer/session tokens passed in query strings.

## 3. Privacy & Consent Management Platform (CMP) Technical Audit
- [ ] **Stage 1 (Pre-Consent Load):** Clear storage, load page, capture HAR — confirm zero analytics/ad-pixel network calls or non-essential cookies fire before user interaction.
- [ ] **Stage 2 (Reject-All Parity):** Click Reject All — confirm non-essential trackers stay silent and dark-pattern button symmetry is respected.
- [ ] **Stage 3 (DOM Sanitizer Review):** Test custom banner labels/notice fields for stored DOM XSS / sanitizer bypasses.
