# Enterprise SIEM Security Operations

Hands-on SOC portfolio covering SIEM deployment, endpoint monitoring, threat hunting, incident investigation and identity and access management (IAM) in an authorized lab.

## Investigations

### [IR023 — AWS CloudTrail identity threat detection and investigation](reports/Enterprise-SIEM-Investigation-Report.md#ir023--aws-cloudtrail-identity-threat-detection-and-investigation)

**Tools:** Windows PowerShell, AWS CloudTrail JSON, IAM/STS telemetry, SHA-256, CSV evidence export.

**Outcome:** Deduplicated two records into one successful root console login without MFA; validated the detection with positive and negative controls. Investigated eight read-only management events across five API actions and correlated them to one assumed role, including a five-event burst over 20 seconds. Recommended escalation and monitoring; no confirmed compromise or live containment.

[![AWS root login detection validation](screenshots/IR023-7-Detection-Accuracy-Validation.png)](screenshots/IR023-7-Detection-Accuracy-Validation.png)

**[Full technical report, timeline and 19 evidence links](reports/Enterprise-SIEM-Investigation-Report.md#ir023--aws-cloudtrail-identity-threat-detection-and-investigation)**

### [IR022 — Identity and Access Governance](reports/Enterprise-SIEM-Investigation-Report.md#ir022--identity-and-access-governance)

**Tools:** Windows PowerShell, Security Event Logs, AuditPol, NET commands.

**Outcome:** Reviewed five local identities, identified privileged-access and password-policy risks, restored two audit subcategories, and validated six account lifecycle event types through SID and session correlation. The temporary standard-user account was removed; pre-existing administrator and password-policy findings remain open.

[![Audit policy remediation](screenshots/IR022-6-Account-ManagementAudit-Remediation.png)](screenshots/IR022-6-Account-ManagementAudit-Remediation.png)

**[Full technical report](reports/Enterprise-SIEM-Investigation-Report.md#ir022--identity-and-access-governance)** · [All 13 screenshots](#ir022--illustrated-investigation-evidence)

### [IR021 — SIEM Deployment, Recovery and Process Detection](reports/Enterprise-SIEM-Investigation-Report.md)

**Tools:** Wazuh, Windows Security logs, Sysmon, PowerShell, VirtualBox.

**Outcome:** Recovered SIEM services, enrolled agent 001 and validated centralized Windows Event 4688 and local Sysmon Event 1. Exact same-execution correlation and centralized Sysmon forwarding remain unverified.

[![Centralized process detection](screenshots/IR021-17-Centralized-Process-Detection.png)](screenshots/IR021-17-Centralized-Process-Detection.png)

**[Full technical report](reports/Enterprise-SIEM-Investigation-Report.md)** · [All screenshots](#ir021--illustrated-investigation-evidence) · [CSV evidence](evidence/IR021-Process-Detection-Evidence.csv.csv)

## Lab architecture

```mermaid
flowchart LR
    W[Windows endpoint CLIENT01] --> A[Wazuh agent 001]
    A --> M[Wazuh manager]
    M --> I[Wazuh indexer]
    I --> D[Dashboard and threat hunting]
    W --> S[Local Sysmon event review]
```

The environment uses VirtualBox, a local Windows endpoint and a Wazuh server. Local Sysmon review is distinct from validated centralized Windows Security collection. IR022 used CLIENT01 alone; the domain controller and Wazuh server were offline. IR023 used a separate offline workflow on Windows PowerShell with public AWS CloudTrail samples. It models a financial-services SOC investigation; no live AWS tenant or SIEM integration was involved.

## Demonstrated capabilities

- SIEM deployment, service health validation and recovery
- Endpoint enrollment and connectivity troubleshooting
- Resource-constrained virtualization and indexer optimization
- Windows Security Event 4688 and local Sysmon Event 1 analysis
- Process lineage, user attribution and privilege-context review
- Alert filtering, evidence export and evidence-based incident assessment

- Identity inventory, privileged access review and role-based access control (RBAC)
- Windows audit policy configuration and account lifecycle event correlation
- Risk documentation, least privilege and access governance

- CloudTrail identity authentication detection, event deduplication and controlled predicate validation
- IAM/STS role and request-outcome correlation, temporal analysis and cloud incident triage
- Evidence hashing, timeline reconstruction and financial-services response planning

## IR022 — Illustrated investigation evidence

The screenshots follow the account assessment, audit policy change, controlled access assignment and offboarding. Select any image to open the original.

### Evidence 1 — Local account inventory

[![Local account inventory](screenshots/IR022-1-Local-Account-Security-Baseline.png)](screenshots/IR022-1-Local-Account-Security-Baseline.png)

### Evidence 2 — Privileged group enumeration and fallback

[![Privileged group enumeration and fallback](screenshots/IR022-2-Priviledged-Group-Membership.png)](screenshots/IR022-2-Priviledged-Group-Membership.png)

### Evidence 3 — Privileged account risk assessment

[![Privileged account risk assessment](screenshots/IR022-3-Priviledged-Account-Risk-Assessment.png)](screenshots/IR022-3-Priviledged-Account-Risk-Assessment.png)

### Evidence 4 — Password and lockout policy

[![Password and lockout policy](screenshots/IR022-4-Password-Policy-Security-Assessment.png)](screenshots/IR022-4-Password-Policy-Security-Assessment.png)

### Evidence 5 — Missing account management auditing

[![Missing account management auditing](screenshots/IR022-5-Account-Management-Audit-Gap.png)](screenshots/IR022-5-Account-Management-Audit-Gap.png)

### Evidence 6 — Audit policy remediation

[![Audit policy remediation](screenshots/IR022-6-Account-ManagementAudit-Remediation.png)](screenshots/IR022-6-Account-ManagementAudit-Remediation.png)

### Evidence 7 — Account creation — 4720

[![Account creation — 4720](screenshots/IR022-7-User-Account-Creation-Detection.png)](screenshots/IR022-7-User-Account-Creation-Detection.png)

### Evidence 8 — Password requirement verification

[![Password requirement verification](screenshots/IR022-8-Password-Enforcement-Remediation.png)](screenshots/IR022-8-Password-Enforcement-Remediation.png)

### Evidence 9 — Account modification — 4738

[![Account modification — 4738](screenshots/IR022-9-Account-Modification-Audit-Validation.png)](screenshots/IR022-9-Account-Modification-Audit-Validation.png)

### Evidence 10 — Standard group access — 4732

[![Standard group access — 4732](screenshots/IR022-10-RBAC-Group-Membership-Audit.png)](screenshots/IR022-10-RBAC-Group-Membership-Audit.png)

### Evidence 11 — Access revocation — 4733

[![Access revocation — 4733](screenshots/IR022-11-Access-Revocation-Audit.png)](screenshots/IR022-11-Access-Revocation-Audit.png)

### Evidence 12 — Account deactivation — 4725

[![Account deactivation — 4725](screenshots/IR022-12-Account-Deactivation-Verification.png)](screenshots/IR022-12-Account-Deactivation-Verification.png)

### Evidence 13 — Account deletion — 4726

[![Account deletion — 4726](screenshots/IR022-13-Account-Deletion-and-Cleanup.png)](screenshots/IR022-13-Account-Deletion-and-Cleanup.png)

[Read the full IAM investigation, risk register and correlated event timeline](reports/Enterprise-SIEM-Investigation-Report.md#ir022--identity-and-access-governance)

## IR021 — Illustrated investigation evidence

The following screenshots document the local SIEM deployment, recovery and detection validation in chronological order. Select any image to inspect the original. Screenshot 10 is intentionally excluded because it belongs to a separate cloud deployment attempt.

### Evidence 1 — SHA512 Integrity Verification

[![SHA512 Integrity Verification](screenshots/IR021-1-SHA512-Integrity-Verification.png)](screenshots/IR021-1-SHA512-Integrity-Verification.png)

### Evidence 2 — SSH Remote Administration

[![SSH Remote Administration](screenshots/IR021-2-SSH-Remote-Administration.png)](screenshots/IR021-2-SSH-Remote-Administration.png)

### Evidence 3 — Wazuh Manager Startup Failure

[![Wazuh Manager Startup Failure](screenshots/IR021-3-Wazuh-Manager-Startup-Failure.png)](screenshots/IR021-3-Wazuh-Manager-Startup-Failure.png)

### Evidence 4 — Wazuh Manager Startup Remediation

[![Wazuh Manager Startup Remediation](screenshots/IR021-4-Wazuh-Manager-Startup-Remediation.png)](screenshots/IR021-4-Wazuh-Manager-Startup-Remediation.png)

### Evidence 5 — SIEM Service Health Verification

[![SIEM_Service Health Verification](screenshots/IR021-5-SIEM_Service-Health-Verification.png)](screenshots/IR021-5-SIEM_Service-Health-Verification.png)

### Evidence 6 — Indexer Startup Failure

[![Indexer Startup Failure](screenshots/IR021-6-Indexer-Startup-Failure.png)](screenshots/IR021-6-Indexer-Startup-Failure.png)

### Evidence 7 — Indexer Memory Optimization

[![Indexer Memory Optimization](screenshots/IR021-7-Indexer-Memory-Optimization.png)](screenshots/IR021-7-Indexer-Memory-Optimization.png)

### Evidence 8 — SIEM Dashboard Baseline

[![SIEM Dashboard Baseline](screenshots/IR021-8-SIEM-Dashboard-Baseline.png)](screenshots/IR021-8-SIEM-Dashboard-Baseline.png)

### Evidence 9 — Agent Installation Restart Conflict

[![Agent Installation Restart Conflict](screenshots/IR021-9-Agent-Installation-Restart-Conflict.png)](screenshots/IR021-9-Agent-Installation-Restart-Conflict.png)

### Evidence 11 — Manager Recovery and Port Validation

[![Manager Recovery and Port Validation](screenshots/IR021-11-Manager-Recovery-and-Port-Validation.png)](screenshots/IR021-11-Manager-Recovery-and-Port-Validation.png)

### Evidence 12 — Enrollment Port Reachable

[![Enrollment Port Reachable](screenshots/IR021-12-Enrollment-Port-Reachable.png)](screenshots/IR021-12-Enrollment-Port-Reachable.png)

### Evidence 13 — Agent Enrollment and Connection

[![Agent Enrollment and Connection](screenshots/IR021-13-Agent-Enrollment-and-Connection.png)](screenshots/IR021-13-Agent-Enrollment-and-Connection.png)

### Evidence 14 — Wazuh Operational Dashboard

[![Wazuh Operational Dashboard](screenshots/IR021-14-Wazuh-Operational-Dashboard.png)](screenshots/IR021-14-Wazuh-Operational-Dashboard.png)

### Evidence 15 — Endpoint Telemetry Verification

[![Endpoint Telemetry Verification](screenshots/IR021-15-Endpoint-Telemetry-Verification.png)](screenshots/IR021-15-Endpoint-Telemetry-Verification.png)

### Evidence 16 — Sysmon Process Execution Verification

[![Sysmon Process Execution Verification](screenshots/IR021-16-Sysmon-Process-Execution-Verification.png)](screenshots/IR021-16-Sysmon-Process-Execution-Verification.png)

### Evidence 17 — Centralized Process Detection

[![Centralized Process Detection](screenshots/IR021-17-Centralized-Process-Detection.png)](screenshots/IR021-17-Centralized-Process-Detection.png)

### Evidence 18 — Process Lineage and User Attribution

[![Process Lineage and User Attribution](screenshots/IR021-18-Process-Lineage-and-User-Attribution.png)](screenshots/IR021-18-Process-Lineage-and-User-Attribution.png)

### Evidence 19 — Windows Security Event Validation

[![Windows Security Event Validation](screenshots/IR021-19-Windows-Security-Event-Validation.png)](screenshots/IR021-19-Windows-Security-Event-Validation.png)

[Read the full technical investigation and analyst commentary](reports/Enterprise-SIEM-Investigation-Report.md)

## Repository organization

- [Reports](reports/Enterprise-SIEM-Investigation-Report.md): consolidated investigation documentation, organized by case.
- [Screenshots](screenshots/): visual technical evidence.
- [Evidence](evidence/): exported investigation data.

## Scope and limitations

All activity was performed in an authorized lab. The project demonstrates local SIEM operation, process detection, endpoint identity governance and offline cloud identity investigation, not a production deployment or a confirmed real-world compromise. IR022 does not establish centralized IAM telemetry, domain-wide remediation or formal compliance. Centralized Sysmon ingestion and exact same-execution correlation remain unverified. IR023 does not establish live AWS telemetry ingestion, malicious attribution, or production response; the local CSV exports are not yet committed. 

[License](LICENSE)
