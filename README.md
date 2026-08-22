# Internal VAPT Skill

A repeatable, AI-assisted workflow for performing **Internal Vulnerability Assessment & Penetration Testing (VAPT)** — validating security findings, replicating reported vulnerabilities, and producing professional, reproducible security reports.

> **Scope note:** This repository documents *methodology, tooling, and reporting standards only*. It contains **no client data, no real target hosts, no credentials, and no proprietary information**. All examples are generic and illustrative.

---

## What This Skill Does

This skill packages a security engineer's day-to-day VAPT process into a structured, tool-assisted workflow. It is designed for **internal security teams** who need to:

- **Revalidate third-party findings** — take a report from an external security vendor and independently confirm (or refute) each finding.
- **Replicate vulnerabilities** — reproduce reported issues in a controlled way to confirm exploitability and impact.
- **Assess severity accurately** — re-rate findings using CVSS and real-world context (network perimeter, authentication, data sensitivity).
- **Produce professional reports** — deliver clean, branded, reproducible findings reports (Markdown → PDF).

This is **assessment and replication work**, not adversarial red-teaming. The goal is verification, accurate risk rating, and clear communication.

---

## What You Can Achieve

| Capability | Outcome |
|---|---|
| Finding revalidation | Independently confirm or dismiss vendor-reported vulnerabilities |
| Vulnerability replication | Reproduce issues (SSRF, IDOR, injection, auth bypass, etc.) safely |
| Perimeter verification | Confirm whether the *actually deployed* host/service matches what was tested |
| Severity re-rating | Correct mis-rated findings using CVSS + deployment context |
| Source-aware review | Combine dynamic testing with code review where source is available |
| Reproducible reporting | Deliver findings reports with clear repro steps, evidence, and remediation |

---

## Requirements

### Skills & Knowledge
- Working knowledge of the **OWASP Top 10** and **OWASP Testing Guide**
- Understanding of **CVSS v3.1 / v4.0** scoring
- HTTP/S fundamentals, TLS, authentication & session management
- Familiarity with cloud/container deployment (load balancers, ingress, pods) for accurate perimeter analysis
- Basic source code review skills (multiple languages)

### Tools

**Intercepting Proxy / Web Testing**
- [Burp Suite](https://portswigger.net/burp) — primary intercepting proxy, repeater, intruder
- [OWASP ZAP](https://www.zaproxy.org/) — open-source alternative

**Reconnaissance & Enumeration**
- [nmap](https://nmap.org/) — port/service discovery
- [ffuf](https://github.com/ffuf/ffuf) / [gobuster](https://github.com/OJ/gobuster) — content & directory discovery
- [subfinder](https://github.com/projectdiscovery/subfinder) / [amass](https://github.com/owasp-amass/amass) — subdomain enumeration
- [httpx](https://github.com/projectdiscovery/httpx) — HTTP probing
- `dig` / `nslookup` — DNS resolution and perimeter verification

**Vulnerability Scanning**
- [Nuclei](https://github.com/projectdiscovery/nuclei) — template-based scanning
- [Nikto](https://github.com/sullo/nikto) — web server scanning

**Code & Dependency Review**
- [Semgrep](https://semgrep.dev/) — static analysis
- [Trivy](https://github.com/aquasecurity/trivy) / [Grype](https://github.com/anchore/grype) — dependency & container scanning
- [git-secrets](https://github.com/awslabs/git-secrets) / [gitleaks](https://github.com/gitleaks/gitleaks) — secret detection

**Reporting**
- Markdown for source-of-truth findings documents
- PDF generation (e.g. Pandoc, or a branded template) for deliverables

### Environment & Authorization
- **Written authorization** and defined scope before any testing begins
- Isolated test environment or agreed staging/production windows
- Least-privilege access to targets and, where applicable, source code
- Secure handling and storage of any evidence collected

---

## Methodology

The workflow follows a consistent lifecycle for each engagement:

### 1. Scoping & Authorization
- Confirm targets, in-scope hosts/services, and testing windows in writing.
- Identify what deployment perimeter is *actually* live (external LB vs. internal service, staging vs. prod).

### 2. Reconnaissance
- Verify DNS and the real reachable host(s).
- Enumerate services, endpoints, and technologies.
- Map authentication and trust boundaries.

### 3. Finding Revalidation & Replication
For each reported finding:
1. Read the original finding and its claimed impact.
2. Attempt to reproduce it against the correct perimeter.
3. Record the exact request/response evidence.
4. Classify: **Confirmed**, **Not Reproducible**, or **Mis-rated**.

### 4. Code Review (when source is available)
- Trace the vulnerable code path.
- Confirm whether the reported issue is exploitable in the deployed configuration.
- Identify related issues in the same component.

### 5. Severity Assessment
- Score each confirmed finding with CVSS.
- Adjust for real-world context: exposure, authentication, data sensitivity, and blast radius.
- Flag findings that vendors over- or under-rated.

### 6. Reporting
- One finding per section: description, affected component, reproduction steps, evidence, CVSS, remediation.
- Deliver as Markdown (source of truth) and PDF (stakeholder deliverable).

---

## Report Structure (Template)

```
# VAPT Findings Report — <Application Name>

## Executive Summary
## Scope & Methodology
## Findings
  ### F1 — <Title>          [Severity: High | CVSS 7.5]
    - Description
    - Affected Component
    - Reproduction Steps
    - Evidence
    - Impact
    - Remediation
    - Status: Confirmed / Not Reproducible / Mis-rated
  ### F2 — ...
## Summary Table
## Appendix (tools, versions, references)
```

---

## Finding Status Definitions

| Status | Meaning |
|---|---|
| **Confirmed** | Reproduced; exploitable as described |
| **Confirmed (re-rated)** | Reproduced, but severity differs from original |
| **Not Reproducible** | Could not reproduce against the correct perimeter |
| **Wrong Perimeter** | Original test targeted a host/service that is not the live deployment |
| **Informational** | Real but low/no security impact |

---

## Principles

- **Verify before you trust.** A reported finding is a hypothesis until reproduced.
- **Test the real perimeter.** Confirm the actually-deployed host before rating exposure.
- **Rate honestly.** Correct both inflated and understated severities.
- **Document reproducibly.** Anyone should be able to follow the steps and see the same result.
- **Handle evidence securely.** Treat all collected data as sensitive.

---

## Ethics & Legal

- Only test systems you are **explicitly authorized** to test.
- Stay within the agreed scope and testing windows.
- Do not exfiltrate, retain, or expose real data beyond what is needed to prove a finding.
- Follow responsible disclosure practices.

---

## License

MIT (or your preferred license) — see `LICENSE`.

*This repository is a methodology and reference resource. It does not contain, and must never contain, client-specific, proprietary, or confidential data.*
