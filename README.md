\# SecOps Tracker



!\[CI](https://github.com/RayaRohith/secops-tracker/actions/workflows/ci.yml/badge.svg)

!\[SecOps automation](https://github.com/RayaRohith/secops-tracker/actions/workflows/secops.yml/badge.svg)



\*\*Risk-based vulnerability remediation, from scan to boardroom, fully automated.\*\*



Security teams don't struggle to \*find\* vulnerabilities. They struggle to decide which ones matter, get the right people to fix them on time, and show leadership that risk is going down. SecOps Tracker automates that whole loop using the same tools and data that real security teams use.



\## Results (simulated fintech, "NorthBridge Pay")



| | |

|---|---|

| Raw scanner findings | \*\*18,394\*\* |

| After risk-based prioritisation | \*\*11 P1\*\* (7-day SLA) and \*\*86 P2\*\* (14-day SLA) |

| Confirmed exploited in the wild (CISA KEV) | 30, 1 ransomware-linked |

| False positives suppressed with approval and expiry | Kernel CVEs in containers |

| Duplicate tickets created on re-runs | \*\*0\*\* (fingerprint-based idempotency) |



\## Architecture



```mermaid

flowchart LR

&#x20;   A\[assets.yaml<br/>asset inventory] --> B\[Trivy scan]

&#x20;   B --> C\[Ingest and dedupe]

&#x20;   K\[CISA KEV] --> D

&#x20;   E\[FIRST EPSS] --> D

&#x20;   C --> D\[Prioritise<br/>policy.yaml]

&#x20;   S\[suppressions.yaml] --> F

&#x20;   D --> F\[Fix actions]

&#x20;   F --> J\[(Jira)]

&#x20;   J <--> T\[SLA engine<br/>reminders and escalation]

&#x20;   R\[risk\_register.yaml] --> RS\[Risk scoring<br/>epics in Jira]

&#x20;   J --> RS

&#x20;   J --> M\[KRIs and DuckDB history]

&#x20;   M --> CF\[Confluence weekly report]

&#x20;   M --> DB\[Streamlit dashboard]

&#x20;   GA\[GitHub Actions<br/>daily and weekly] -.-> B

```



\## What it does



1\. \*\*Inventory and scanning:\*\* every service in `assets.yaml` (owner, criticality, internet exposure) is scanned with Trivy.

2\. \*\*Risk-based prioritisation:\*\* each CVE is enriched with \*\*CISA KEV\*\* (known exploited) and \*\*FIRST EPSS\*\* (exploit probability), then scored against a written remediation policy, with a plain-English reason for every decision.

3\. \*\*Suppression register:\*\* false positives are suppressed only with a reason, an approver and an expiry date.

4\. \*\*Jira ticketing:\*\* findings are grouped into one fix action per service and CVE, and created as Jira tasks with owners and policy deadlines. Re-runs never create duplicates.

5\. \*\*SLA engine:\*\* on track, at risk, breached, met or missed, with an escalation ladder (reminder, then escalation, then risk acceptance required). The clock only stops at verified closure.

6\. \*\*Risk register:\*\* every fix rolls up to a business risk (Jira epic) with inherent, current and target scores, a risk appetite threshold, and mappings to \*\*ISO 27001 Annex A\*\* and \*\*NIST CSF 2.0\*\*.

7\. \*\*Leadership reporting:\*\* KRIs (SLA compliance, MTTR, KEV exposure, risks above appetite) with week-on-week trends, published to Confluence every Monday and shown on a live dashboard.



\## Design decisions



\- \*\*Threat over severity:\*\* CVSS says how bad a flaw could be. KEV and EPSS say whether attackers are actually using it.

\- \*\*Idempotent by design:\*\* fingerprints and labels make every job safe to re-run.

\- \*\*Dry run by default:\*\* nothing changes in Jira or Confluence without `--apply` or `--publish`.

\- \*\*Policy as code, tested:\*\* priority, SLA and risk rules are covered by pytest and enforced in CI.

\- \*\*Least privilege and secrets hygiene:\*\* tokens live in `.env` locally and GitHub Secrets in CI, are never in code or images, and workflows run with read-only permissions.



\## Automation



| Schedule | Jobs |

|---|---|

| Every push | Ruff, pytest, Docker build |

| Daily 07:17 UTC | Scan, create tickets, SLA escalation |

| Monday 07:37 UTC | Risk register update and weekly Confluence report |



Each run keeps its report and risk register CSV as audit evidence for 30 days.



\## Screenshots



!\[Jira board](docs/jira-board.png)

!\[Confluence weekly report](docs/confluence-report.png)



\## Run it yourself



```bash

pip install -r requirements.txt

cp .env.example .env            # add your Atlassian URL, email, API token and keys

export PYTHONPATH=src

python -m secops\_tracker.pipeline            # daily: scan, ticket, escalate (add --weekly for reports)

streamlit run src/secops\_tracker/dashboard.py

```

Or with Docker: `docker build -t secops-tracker . \&\& docker run --env-file .env secops-tracker --weekly`



\## Limitations and next steps



\- Owners are stored as labels, because the demo owners aren't real Jira users. In production, map them to Jira account IDs.

\- Container images are public and outdated on purpose, to generate realistic findings.

\- Next: re-scan to auto-verify fixes, SSVC-based prioritisation, and a Microsoft Teams or Slack notifier.



\## Stack



Python, pydantic, pandas, DuckDB, Streamlit, Trivy, Jira Cloud REST API v3, Confluence REST API v2, CISA KEV, FIRST EPSS, pytest, Ruff, GitHub Actions, Docker.

