# Web Testing | Evidence-based HTTP Security Lab

Reproducible web application security assessment using a self-contained local training server. This repository contains **actual recorded HTTP responses and control-check results** from an assessment executed on 31 December 2026 (UTC), plus report images rendered from those results.

> **Evidence scope:** The target is an isolated, deliberately configured Python HTTP training server bound to `127.0.0.1`. The recorded run used Python 3.12.16 `http.client`, not Burp Suite or OWASP ZAP. The images are rendered evidence reports, not screenshots of either scanner. No real client, production website, or other external system was tested.

## Actual test results

![Actual baseline versus retest control checks](evidence/images/01-assessment-results.png)

| Configuration control | Baseline | Hardened retest |
|---|---|---|
| Content-Security-Policy present | Fail | Pass |
| X-Frame-Options DENY | Fail | Pass |
| X-Content-Type-Options nosniff | Fail | Pass |
| Referrer-Policy no-referrer | Fail | Pass |
| Demo cookie HttpOnly | Fail | Pass |
| Demo cookie SameSite=Lax | Fail | Pass |
| HTTP response status | 200 OK | 200 OK |

Six deliberately omitted configuration controls were added and observed on retest. These are observations from a controlled lab, **not six independently exploited vulnerabilities**. The CSP is intentionally restrictive for the minimal training page; production policy must be tailored to the application.

## Recorded HTTP evidence

### Baseline request and response

![Actual baseline response headers rendered as a report](evidence/images/02-baseline-http.png)

### Hardened response and verification

![Actual hardened response headers rendered as a report](evidence/images/03-retest-http.png)

- [Raw baseline HTTP capture](evidence/baseline-http.txt)
- [Raw hardened HTTP capture](evidence/retest-http.txt)
- [Recorded results JSON](evidence/results.json)
- [Text assessment output](evidence/assessment.txt)
- [Full visual evidence report (PDF)](evidence/actual-http-evidence.pdf)

## Reproduce the assessment

Python 3 is sufficient; there are no additional dependencies and no external requests.

```bash
python lab/run_assessment.py --output my-evidence
```

The test starts two temporary loopback servers, collects HTTP responses, evaluates the six controls, saves evidence and exits. It verifies both HTTP responses return 200 and all hardened controls pass. Use a separate output directory to preserve the published run.

## Burp Suite and OWASP ZAP practice

The same training server can be started for authorized manual inspection in your own local environment:

```bash
python lab/run_assessment.py --serve baseline --port 8765
```

Visit `http://127.0.0.1:8765/` in a locally configured proxy browser, inspect its HTTP history and response headers, and capture your own screenshots. Stop the server with Ctrl+C, then run the same command with `--serve retest` to inspect the hardened response. Use Burp Suite's HTTP history or ZAP's passive review feature. Only include genuine, sanitized captures and the associated tool version and timestamp.

Burp and ZAP are not installed in the execution workspace used for the recorded test, so no completed Burp or ZAP session is claimed. See the [lab evidence template](docs/lab-evidence-template.md) for documenting future scanner runs.

## Limitations

- HTTP-only local lab: TLS, HSTS and Secure cookie behavior were not tested.
- No active exploitation, authentication assessment, or full vulnerability audit was performed.
- A header alone does not guarantee comprehensive protection; validate each control in application context.
- Report images are generated from the recorded JSON using [the rendering script](lab/render_evidence.py), not simulated software interfaces.

## Responsible use

Use only systems you own or have permission to assess. This example is designed to remain on loopback, with no credentials or client data.

*Portfolio maintained by Muhammad Nauman (GitHub: naumanbakhar).*
