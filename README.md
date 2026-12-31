# Web Testing | Burp Suite & OWASP ZAP

A web application security testing portfolio resource covering manual HTTP inspection, passive security review, reporting, and remediation verification.

> **Evidence notice:** Every image below is an original, illustrative demonstration created for this repository. It is not a screenshot of a running Burp Suite or ZAP session, and it does not demonstrate completed testing or verified vulnerabilities. All hosts, requests and findings are fictional examples. Replace with sanitized captures from actual authorized lab work when available.

## Skills and workflow

- HTTP request and response inspection
- Proxy history review and manual baseline comparison
- Passive security alert triage
- Security header and cookie configuration review
- OWASP-aligned reporting, remediation and retesting

## 1. Burp Suite — HTTP history

![Illustrative HTTP history review](screenshots/01-burp-http-history.svg)

Review requests, endpoints, status codes and response headers. Exclude credentials and personal data from retained evidence.

## 2. Burp Suite — manual request review

![Illustrative request and response comparison](screenshots/02-burp-repeater.svg)

Compare a baseline request and response in an authorized target environment; document observations accurately.

## 3. OWASP ZAP — passive alert review

![Illustrative passive alert triage](screenshots/03-zap-passive-review.svg)

Assess candidate findings in context. A scanner alert alone is not proof of a vulnerability.

## 4. Remediation and retesting

![Illustrative remediation and verification](screenshots/04-remediation-retest.svg)

Review remediation with developers, verify effectiveness, and record actual retest outcomes.

## Lab methodology

1. Establish written authorization and scope. Use an isolated, intentionally vulnerable training environment.
2. Record the application, tool versions, scope, and test date.
3. Collect harmless baseline HTTP traffic and review security controls.
4. Validate candidate observations manually; distinguish confirmed findings from unverified alerts.
5. Prepare a concise report with risk, evidence, remediation and retest status.
6. Sanitize every capture before sharing.

See the [lab evidence template](docs/lab-evidence-template.md).

## Learning resources

- [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- [ZAP documentation](https://www.zaproxy.org/docs/)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)

## Responsible use

For education and authorized security assessments only. Do not test systems outside an explicitly approved scope. No exploit scripts, real targets, credentials, or client data are included.

*Portfolio maintained by Muhammad Nauman (GitHub: naumanbakhar).*
