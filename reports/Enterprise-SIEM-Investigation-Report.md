# Enterprise SIEM Investigation Report

## Investigation index
- [IR021 — Local SIEM deployment, recovery and process detection](#ir021--local-siem-deployment-recovery-and-process-detection)

## IR021 — Local SIEM deployment, recovery and process detection

**Disposition:** Authorized lab activity; detection capability demonstrated. No confirmed security incident.

### Executive summary
Deployed and recovered a local Wazuh SIEM, enrolled a Windows endpoint, verified telemetry ingestion, and investigated process-creation records associated with controlled identity-discovery activity. Local Sysmon and centralized Windows Security telemetry independently demonstrated visibility into process execution. Exact same-execution correlation and centralized Sysmon ingestion were not established.

### Scope and architecture
| Component | Role |
|---|---|
| WAZUH01 — 192.168.56.106 | Manager, indexer and dashboard |
| CLIENT01 — 192.168.56.102 | Windows endpoint, Wazuh agent 001, Sysmon |
| lab.local | Isolated lab domain |
| VirtualBox | Local virtualization |

Telemetry flow: Windows Security log → Wazuh agent → manager/rule processing → indexer → dashboard. Sysmon Operational was also queried locally; this investigation does not establish its forwarding to the manager.

### Deployment and recovery
The lab included image integrity verification, SSH administration, manager startup remediation, indexer memory optimization, dashboard validation and endpoint enrollment troubleshooting. Recovery was validated through service health, port reachability, agent connection and endpoint telemetry rather than assuming a service restart was sufficient.

The host experienced approximately 98% memory utilization and 100% disk activity during concurrent VM operation. Resource contention was a significant operational constraint; paging was suspected, not measured directly. Saving VM state and switching between systems allowed local log review and analysis of already-indexed events. Continuous collection cannot be assumed during VM suspension.

### Investigation methodology
On CLIENT01, queried Sysmon process creation records:
```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1; StartTime=(Get-Date).AddDays(-2)} | Where-Object {$_.Message -match 'whoami.exe'} | Select-Object -First 3 TimeCreated, Message | Format-List
```

In Wazuh Threat Hunting, searched a three-day window:
```text
agent.id:"001" AND data.win.eventdata.newProcessName:*whoami.exe
```

Expanded the matching event to review process lineage, account attribution, privilege context and source channel. Exported the filtered alert summary as CSV.

### Findings
| Attribute | Local Sysmon | Centralized Windows Security |
|---|---|---|
| Event ID | 1 | 4688 |
| Activity | whoami.exe /all | whoami.exe |
| Parent | powershell.exe | powershell.exe |
| Account | LAB\\Administrator | LAB\\Administrator |
| Privilege context | High integrity | High integrity reported in lab review |
| Recorded time | Dec 4, 2026, 11:51 PM | Dec 5, 2026, 01:36:52.213 |
| Process ID | 6512 | 6016 (0x1780) |
| Wazuh rule | Not established | 67027, level 3 |
| Record ID | Not reproduced here | 105023 |

Times are as displayed in the lab records; timezone normalization was not established. The differing timestamps and reported process IDs prevent a defensible assertion that both records represent the same execution. The CSV contains alert summary fields only, not full process or command-line details.

### Analyst assessment
Identity discovery is consistent with MITRE ATT&CK T1033 (System Owner/User Discovery); this mapping describes behavior, not proof of malicious intent. Administrators may legitimately use whoami to verify permissions. Wazuh level 3 is the recorded rule level, not an independently determined incident severity. In a production SOC, correlate successful and failed logons (4624/4625), special privileges (4672), process lineage (Sysmon 1), network connections (Sysmon 3), file creation (Sysmon 11), and PowerShell script block logging (4104), where enabled. Validate authorization, source host, logon session, timestamps and subsequent activity before escalation. If evidence supports compromise, coordinate account and endpoint containment, evidence preservation, and incident response under organizational procedures. No real compromise or containment action was demonstrated here.

### Validation matrix

| Test | Expected | Observed | Outcome |
|---|---|---|---|
| Infrastructure recovery | Operational dashboard | Service and dashboard recovery documented | Pass within lab scope |
| Agent enrollment | Connected endpoint | Agent 001 and endpoint telemetry | Pass |
| Local process visibility | Sysmon Event 1 | whoami.exe recorded | Pass |
| Centralized process visibility | Windows process creation alert | Rule 67027, Event 4688 | Pass |
| Exact execution correlation | Matching process identity and normalized time | Different recorded times; identity not established | Not verified |
| Centralized Sysmon | Indexed Sysmon Event 1 | Not established | Not verified |
| Evidence export | Machine-readable alert summary | One CSV row | Pass, summary only |

### Illustrated investigation findings

#### 1. SHA512 Integrity Verification

Integrity check before deployment; this does not by itself authenticate the download.

[![SHA512 Integrity Verification](../screenshots/IR021-1-SHA512-Integrity-Verification.png)](../screenshots/IR021-1-SHA512-Integrity-Verification.png)

*Figure 1 — SHA512 Integrity Verification.*

#### 2. SSH Remote Administration

Remote administration establishes the management workflow.

[![SSH Remote Administration](../screenshots/IR021-2-SSH-Remote-Administration.png)](../screenshots/IR021-2-SSH-Remote-Administration.png)

*Figure 2 — SSH Remote Administration.*

#### 3. Wazuh Manager Startup Failure

Initial manager failure establishes the troubleshooting baseline.

[![Wazuh Manager Startup Failure](../screenshots/IR021-3-Wazuh-Manager-Startup-Failure.png)](../screenshots/IR021-3-Wazuh-Manager-Startup-Failure.png)

*Figure 3 — Wazuh Manager Startup Failure.*

#### 4. Wazuh Manager Startup Remediation

Recovery step; compare against the initial failure and subsequent service health.

[![Wazuh Manager Startup Remediation](../screenshots/IR021-4-Wazuh-Manager-Startup-Remediation.png)](../screenshots/IR021-4-Wazuh-Manager-Startup-Remediation.png)

*Figure 4 — Wazuh Manager Startup Remediation.*

#### 5. SIEM Service Health Verification

Service health is a prerequisite for telemetry collection.

[![SIEM_Service Health Verification](../screenshots/IR021-5-SIEM_Service-Health-Verification.png)](../screenshots/IR021-5-SIEM_Service-Health-Verification.png)

*Figure 5 — SIEM Service Health Verification.*

#### 6. Indexer Startup Failure

Indexer failure illustrates why a reachable manager alone is insufficient.

[![Indexer Startup Failure](../screenshots/IR021-6-Indexer-Startup-Failure.png)](../screenshots/IR021-6-Indexer-Startup-Failure.png)

*Figure 6 — Indexer Startup Failure.*

#### 7. Indexer Memory Optimization

Memory tuning addresses resource constraints; sustained capacity was not measured.

[![Indexer Memory Optimization](../screenshots/IR021-7-Indexer-Memory-Optimization.png)](../screenshots/IR021-7-Indexer-Memory-Optimization.png)

*Figure 7 — Indexer Memory Optimization.*

#### 8. SIEM Dashboard Baseline

Dashboard baseline establishes interface availability, not yet endpoint coverage.

[![SIEM Dashboard Baseline](../screenshots/IR021-8-SIEM-Dashboard-Baseline.png)](../screenshots/IR021-8-SIEM-Dashboard-Baseline.png)

*Figure 8 — SIEM Dashboard Baseline.*

#### 9. Agent Installation Restart Conflict

Installation conflict illustrates the need to verify agent service state.

[![Agent Installation Restart Conflict](../screenshots/IR021-9-Agent-Installation-Restart-Conflict.png)](../screenshots/IR021-9-Agent-Installation-Restart-Conflict.png)

*Figure 9 — Agent Installation Restart Conflict.*

#### 11. Manager Recovery and Port Validation

Manager recovery and port checks establish prerequisites for enrollment.

[![Manager Recovery and Port Validation](../screenshots/IR021-11-Manager-Recovery-and-Port-Validation.png)](../screenshots/IR021-11-Manager-Recovery-and-Port-Validation.png)

*Figure 11 — Manager Recovery and Port Validation.*

#### 12. Enrollment Port Reachable

Reachability does not alone establish successful authentication or enrollment.

[![Enrollment Port Reachable](../screenshots/IR021-12-Enrollment-Port-Reachable.png)](../screenshots/IR021-12-Enrollment-Port-Reachable.png)

*Figure 12 — Enrollment Port Reachable.*

#### 13. Agent Enrollment and Connection

Agent enrollment and connection establish the endpoint relationship.

[![Agent Enrollment and Connection](../screenshots/IR021-13-Agent-Enrollment-and-Connection.png)](../screenshots/IR021-13-Agent-Enrollment-and-Connection.png)

*Figure 13 — Agent Enrollment and Connection.*

#### 14. Wazuh Operational Dashboard

Operational dashboard provides centralized investigation access.

[![Wazuh Operational Dashboard](../screenshots/IR021-14-Wazuh-Operational-Dashboard.png)](../screenshots/IR021-14-Wazuh-Operational-Dashboard.png)

*Figure 14 — Wazuh Operational Dashboard.*

#### 15. Endpoint Telemetry Verification

Endpoint telemetry demonstrates collection beyond connectivity.

[![Endpoint Telemetry Verification](../screenshots/IR021-15-Endpoint-Telemetry-Verification.png)](../screenshots/IR021-15-Endpoint-Telemetry-Verification.png)

*Figure 15 — Endpoint Telemetry Verification.*

#### 16. Sysmon Process Execution Verification

Local Event 1 establishes process visibility independently of forwarding.

[![Sysmon Process Execution Verification](../screenshots/IR021-16-Sysmon-Process-Execution-Verification.png)](../screenshots/IR021-16-Sysmon-Process-Execution-Verification.png)

*Figure 16 — Sysmon Process Execution Verification.*

#### 17. Centralized Process Detection

Filtered centralized alert establishes visibility into process creation.

[![Centralized Process Detection](../screenshots/IR021-17-Centralized-Process-Detection.png)](../screenshots/IR021-17-Centralized-Process-Detection.png)

*Figure 17 — Centralized Process Detection.*

#### 18. Process Lineage and User Attribution

Review parent process, user and privilege context before classification.

[![Process Lineage and User Attribution](../screenshots/IR021-18-Process-Lineage-and-User-Attribution.png)](../screenshots/IR021-18-Process-Lineage-and-User-Attribution.png)

*Figure 18 — Process Lineage and User Attribution.*

#### 19. Windows Security Event Validation

Event 4688 and Security channel distinguish native auditing from Sysmon.

[![Windows Security Event Validation](../screenshots/IR021-19-Windows-Security-Event-Validation.png)](../screenshots/IR021-19-Windows-Security-Event-Validation.png)

*Figure 19 — Windows Security Event Validation.*

### Evidence register

| ID | Screenshot |
|---|---|
| 1 | [SHA512 Integrity Verification](../screenshots/IR021-1-SHA512-Integrity-Verification.png) |
| 2 | [SSH Remote Administration](../screenshots/IR021-2-SSH-Remote-Administration.png) |
| 3 | [Wazuh Manager Startup Failure](../screenshots/IR021-3-Wazuh-Manager-Startup-Failure.png) |
| 4 | [Wazuh Manager Startup Remediation](../screenshots/IR021-4-Wazuh-Manager-Startup-Remediation.png) |
| 5 | [SIEM_Service Health Verification](../screenshots/IR021-5-SIEM_Service-Health-Verification.png) |
| 6 | [Indexer Startup Failure](../screenshots/IR021-6-Indexer-Startup-Failure.png) |
| 7 | [Indexer Memory Optimization](../screenshots/IR021-7-Indexer-Memory-Optimization.png) |
| 8 | [SIEM Dashboard Baseline](../screenshots/IR021-8-SIEM-Dashboard-Baseline.png) |
| 9 | [Agent Installation Restart Conflict](../screenshots/IR021-9-Agent-Installation-Restart-Conflict.png) |
| 11 | [Manager Recovery and Port Validation](../screenshots/IR021-11-Manager-Recovery-and-Port-Validation.png) |
| 12 | [Enrollment Port Reachable](../screenshots/IR021-12-Enrollment-Port-Reachable.png) |
| 13 | [Agent Enrollment and Connection](../screenshots/IR021-13-Agent-Enrollment-and-Connection.png) |
| 14 | [Wazuh Operational Dashboard](../screenshots/IR021-14-Wazuh-Operational-Dashboard.png) |
| 15 | [Endpoint Telemetry Verification](../screenshots/IR021-15-Endpoint-Telemetry-Verification.png) |
| 16 | [Sysmon Process Execution Verification](../screenshots/IR021-16-Sysmon-Process-Execution-Verification.png) |
| 17 | [Centralized Process Detection](../screenshots/IR021-17-Centralized-Process-Detection.png) |
| 18 | [Process Lineage and User Attribution](../screenshots/IR021-18-Process-Lineage-and-User-Attribution.png) |
| 19 | [Windows Security Event Validation](../screenshots/IR021-19-Windows-Security-Event-Validation.png) |

[Exported alert summary CSV](../evidence/IR021-Process-Detection-Evidence.csv.csv)

Screenshot numbering intentionally skips 10, an unrelated cloud deployment attempt. Evidence references use the existing repository filenames.

### Lessons learned and next validation
- Verify collector, transport, indexer and dashboard independently.
- Distinguish native Windows auditing from Sysmon and alert generation from exact event correlation.
- For a future controlled test, record synchronized timestamps, process identifiers, command line and logon context; verify the desired event channel is collected and compare raw source and indexed documents.
- Use trusted TLS certificates, capacity monitoring and appropriately sized infrastructure for production. The local lab is not a production deployment.
- Maintain the distinction between demonstrated capabilities and planned improvements.

**Status:** Technical lab complete within documented scope. Exact execution correlation and centralized Sysmon ingestion remain unverified.

### Evidence handling and reviewer notes
The published CSV contains one alert row, including timestamp, agent name, rule description, level and rule ID. It is not a raw EVTX export or a full Wazuh event document. Screenshot filenames are preserved; no evidence hashes or chain of custody are asserted for the published artifacts. The report is based on the recorded lab investigation and uploaded evidence inventory.

### References
- [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Windows Event 4688](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688)
- [Wazuh documentation](https://documentation.wazuh.com/current/index.html)
- [MITRE ATT&CK T1033](https://attack.mitre.org/techniques/T1033/)
