# Enterprise SIEM Security Operations

Hands-on SOC operations portfolio focused on security monitoring, detection validation, threat hunting and incident response in an isolated enterprise-style lab.

## Investigation index

| Investigation | Focus | Outcome |
|---|---|---|
| [IR021 — SIEM deployment, recovery and process detection](reports/Enterprise-SIEM-Investigation-Report.md#ir021--local-siem-deployment-recovery-and-process-detection) | Wazuh, Windows Security, Sysmon, endpoint enrollment, infrastructure troubleshooting | Local and centralized process visibility demonstrated; exact execution correlation unverified |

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
