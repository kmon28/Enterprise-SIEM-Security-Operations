# Enterprise SIEM Security Operations

Hands-on SOC portfolio covering SIEM deployment, endpoint monitoring, threat hunting and incident investigation in an authorized lab.

## Investigations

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

The environment uses VirtualBox, a local Windows endpoint and a Wazuh server. Local Sysmon review is distinct from validated centralized Windows Security collection.

## Demonstrated capabilities

- SIEM deployment, service health validation and recovery
- Endpoint enrollment and connectivity troubleshooting
- Resource-constrained virtualization and indexer optimization
- Windows Security Event 4688 and local Sysmon Event 1 analysis
- Process lineage, user attribution and privilege-context review
- Alert filtering, evidence export and evidence-based incident assessment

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

All activity was performed in an authorized lab. The project demonstrates local SIEM operation and process detection, not a production deployment or a confirmed real-world compromise. Centralized Sysmon ingestion and exact same-execution correlation remain unverified. Future investigations will be added to the shared report as they are completed.

[License](LICENSE)
