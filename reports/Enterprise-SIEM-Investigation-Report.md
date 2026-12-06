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
| Process ID | Not reproduced here | 6016 (as recorded in lab review) |
| Wazuh rule | Not established | 67027, level 3 |
| Record ID | Not reproduced here | 105023 |

Times are as displayed in the lab records; timezone normalization was not established. The differing timestamps and reported process IDs prevent a defensible assertion that both records represent the same execution. The CSV contains alert summary fields only, not full process or command-line details.

### Analyst assessment
Identity discovery is consistent with MITRE ATT&CK T1033 (System Owner/User Discovery); this mapping describes behavior, not proof of malicious intent. Administrators may legitimately use whoami to verify permissions. Wazuh level 3 is the recorded rule level, not an independently determined incident severity. In a production SOC, correlate successful and failed logons (4624/4625), special privileges (4672), process lineage (Sysmon 1), network connections (Sysmon 3), file creation (Sysmon 11), and PowerShell script block logging (4104), where enabled. Validate authorization, source host, logon session, timestamps and subsequent activity before escalation. If evidence supports compromise, coordinate account and endpoint containment, evidence preservation, and incident response under organizational procedures. No real compromise or containment action was demonstrated here.

### Evidence register
- [1 SHA512 Integrity Verification](../screenshots/IR021-1-SHA512-Integrity-Verification.png)
- [2 SSH Remote Administration](../screenshots/IR021-2-SSH-Remote-Administration.png)
- [3 Wazuh Manager Startup Failure](../screenshots/IR021-3-Wazuh-Manager-Startup-Failure.png)
- [4 Wazuh Manager Startup Remediation](../screenshots/IR021-4-Wazuh-Manager-Startup-Remediation.png)
- [5 SIEM_Service Health Verification](../screenshots/IR021-5-SIEM_Service-Health-Verification.png)
- [6 Indexer Startup Failure](../screenshots/IR021-6-Indexer-Startup-Failure.png)
- [7 Indexer Memory Optimization](../screenshots/IR021-7-Indexer-Memory-Optimization.png)
- [8 SIEM Dashboard Baseline](../screenshots/IR021-8-SIEM-Dashboard-Baseline.png)
- [9 Agent Installation Restart Conflict](../screenshots/IR021-9-Agent-Installation-Restart-Conflict.png)
- [11 Manager Recovery and Port Validation](../screenshots/IR021-11-Manager-Recovery-and-Port-Validation.png)
- [12 Enrollment Port Reachable](../screenshots/IR021-12-Enrollment-Port-Reachable.png)
- [13 Agent Enrollment and Connection](../screenshots/IR021-13-Agent-Enrollment-and-Connection.png)
- [14 Wazuh Operational Dashboard](../screenshots/IR021-14-Wazuh-Operational-Dashboard.png)
- [15 Endpoint Telemetry Verification](../screenshots/IR021-15-Endpoint-Telemetry-Verification.png)
- [16 Sysmon Process Execution Verification](../screenshots/IR021-16-Sysmon-Process-Execution-Verification.png)
- [17 Centralized Process Detection](../screenshots/IR021-17-Centralized-Process-Detection.png)
- [18 Process Lineage and User Attribution](../screenshots/IR021-18-Process-Lineage-and-User-Attribution.png)
- [19 Windows Security Event Validation](../screenshots/IR021-19-Windows-Security-Event-Validation.png)
- [Exported alert summary CSV](../evidence/IR021-Process-Detection-Evidence.csv.csv)

Screenshot numbering intentionally skips 10, an unrelated cloud deployment attempt. Evidence references use the existing repository filenames.

### Lessons learned and next validation
- Verify collector, transport, indexer and dashboard independently.
- Distinguish native Windows auditing from Sysmon and alert generation from exact event correlation.
- For a future controlled test, record synchronized timestamps, process identifiers, command line and logon context; verify the desired event channel is collected and compare raw source and indexed documents.
- Use trusted TLS certificates, capacity monitoring and appropriately sized infrastructure for production. The local lab is not a production deployment.
- Maintain the distinction between demonstrated capabilities and planned improvements.

**Status:** Technical lab complete within documented scope. Exact execution correlation and centralized Sysmon ingestion remain unverified.
