# Enterprise SIEM Security Operations

Hands-on SOC operations portfolio focused on security monitoring, detection validation, threat hunting and incident response in an isolated enterprise-style lab.

## Featured Investigations — 60-Second Review

| Investigation | Focus | Outcome |
|---|---|---|
| [IR021 — SIEM deployment, recovery and process detection](reports/Enterprise-SIEM-Investigation-Report.md#ir021--local-siem-deployment-recovery-and-process-detection) | Wazuh, Windows Security, Sysmon, endpoint enrollment, infrastructure troubleshooting | Local and centralized process visibility demonstrated; exact execution correlation unverified |

**For technical reviewers:** [Open the illustrated investigation](reports/Enterprise-SIEM-Investigation-Report.md) to review the timeline, validation matrix, evidence and limitations.

![Platform](https://img.shields.io/badge/Platform-Wazuh-2874A6?style=flat-square)
![Endpoint](https://img.shields.io/badge/Endpoint-Windows-4B5563?style=flat-square)
![Telemetry](https://img.shields.io/badge/Telemetry-Sysmon_and_Security-2874A6?style=flat-square)
![Scope](https://img.shields.io/badge/Scope-Authorized_Lab-218838?style=flat-square)

**Quick navigation:** [Results](#investigation-results) · [Environment](#lab-architecture) · [Hiring-manager review](#hiring-manager-review--evidence-mapped-to-security-roles) · [Evidence](#featured-evidence) · [Full report](reports/Enterprise-SIEM-Investigation-Report.md)

## About this repository — recruiter and technical reviewer guide

**Purpose:** Demonstrate the path from SIEM deployment and recovery to endpoint onboarding, alert retrieval and defensible incident interpretation.

**How to review:** Start with the validation matrix and illustrated findings in the shared report; the featured evidence below provides direct access to the decisive artifacts.

## Executive summary

A local Wazuh deployment was recovered from service and resource constraints, and a Windows endpoint was enrolled. A controlled identity-discovery exercise established local Sysmon process visibility and centralized native Windows process-creation detection. The records are not proven to represent the same execution.

## Investigation results

| Finding | Result | Security significance |
|---|---|---|
| SIEM recovery | Dashboard and telemetry restored | Operational readiness within lab scope |
| Endpoint onboarding | Agent 001 connected | Centralized endpoint visibility |
| Local Sysmon | Event 1 | Process creation observed locally |
| Wazuh detection | Rule 67027, level 3; Windows Event 4688 | Native process creation observed centrally |
| Correlation | Exact execution not established | Avoids unsupported incident attribution |

## Lab architecture

```mermaid
flowchart LR
    W[Windows endpoint CLIENT01] --> A[Wazuh agent 001]
    A --> M[Wazuh manager]
    M --> I[Wazuh indexer]
    I --> D[Dashboard and threat hunting]
    W --> S[Local Sysmon event review]
```

The environment uses VirtualBox, a local Windows endpoint and a Wazuh server. Local Sysmon review is distinct from validated centralized Windows Security collection.

## Demonstrated capabilities

- SIEM deployment, service health validation and recovery
- Endpoint enrollment and connectivity troubleshooting
- Resource-constrained virtualization and indexer optimization
- Windows Security Event 4688 and local Sysmon Event 1 analysis
- Process lineage, user attribution and privilege-context review
- Alert filtering, evidence export and evidence-based incident assessment

## Hiring-manager review — evidence mapped to security roles

| Role / competency | Evidence-backed capability |
|---|---|
| SOC analyst | [Alert retrieval and triage](screenshots/IR021-17-Centralized-Process-Detection.png) |
| Cybersecurity analyst | [Process lineage and attribution](screenshots/IR021-18-Process-Lineage-and-User-Attribution.png) |
| SIEM / security operations | [Manager recovery and port validation](screenshots/IR021-11-Manager-Recovery-and-Port-Validation.png) |
| Detection validation | [Local Sysmon](screenshots/IR021-16-Sysmon-Process-Execution-Verification.png) and [centralized Windows event source](screenshots/IR021-19-Windows-Security-Event-Validation.png) |

These are hands-on lab competencies, not claims of production SOC tenure.

## Featured evidence

| Evidence | Purpose |
|---|---|
| [Operational dashboard](screenshots/IR021-14-Wazuh-Operational-Dashboard.png) | SIEM interface recovery |
| [Endpoint telemetry](screenshots/IR021-15-Endpoint-Telemetry-Verification.png) | Centralized collection validation |
| [Local Sysmon execution](screenshots/IR021-16-Sysmon-Process-Execution-Verification.png) | Endpoint process visibility |
| [Centralized detection](screenshots/IR021-17-Centralized-Process-Detection.png) | Wazuh alert retrieval |
| [Process attribution](screenshots/IR021-18-Process-Lineage-and-User-Attribution.png) | Event detail review |
| [Windows Security source](screenshots/IR021-19-Windows-Security-Event-Validation.png) | Event source verification |
| [CSV alert summary](evidence/IR021-Process-Detection-Evidence.csv.csv) | Machine-readable alert summary |

## Repository organization

- [Reports](reports/Enterprise-SIEM-Investigation-Report.md): consolidated investigation documentation, organized by case.
- [Screenshots](screenshots/): visual technical evidence.
- [Evidence](evidence/): exported investigation data.

## Scope and limitations

All activity was performed in an authorized lab. The project demonstrates local SIEM operation and process detection, not a production deployment or a confirmed real-world compromise. Centralized Sysmon ingestion and exact same-execution correlation remain unverified. Future investigations will be added to the shared report as they are completed.

[License](LICENSE)
