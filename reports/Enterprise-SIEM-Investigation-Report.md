# Enterprise SIEM Investigation Report

## Investigation index
- [IR022 — Identity and access governance](#ir022--identity-and-access-governance)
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

---

## IR022 — Identity and access governance

**Date:** December 6, 2026  
**Disposition:** Authorized endpoint control assessment and lifecycle validation; no confirmed compromise.  
**Tools:** Windows PowerShell, Windows Security Event Log, AuditPol, NET commands, VirtualBox.

### Executive summary

I reviewed local identities and administrative access on CLIENT01, a domain-joined Windows workstation in an isolated lab. The review identified an enabled local administrator with a password-not-required setting, a weak workstation password baseline and missing account-management auditing. I restored auditing for two relevant subcategories, then used a temporary standard-user account to validate provisioning, password enforcement, group-based access and offboarding.

The test produced six distinct Security event types tied to the same account SID and administrative logon session. The temporary account was removed successfully. I left the existing administrator account and workstation password policy unchanged pending an approved recovery and remediation plan.

### Scope and approach

CLIENT01 (DESKTOP-KRA02L9) was the only active VM. The session ran as LAB\Administrator. The domain controller and Wazuh server were offline, so this is a local Windows identity and access management (IAM) assessment, not a domain-wide access certification or centralized SIEM test. Group membership models role-based access control (RBAC) and least privilege at the endpoint; no production privileged access management (PAM) platform or actual employee termination was involved.

### 1. Inventory and privileged access review

```powershell
Get-LocalUser | Select-Object Name,Enabled,LastLogon,PasswordRequired
Get-LocalGroupMember -Group "Administrators"
net localgroup Administrators
net user "Client User"
```

Five local accounts were listed; only Client User was enabled. The built-in Administrator, DefaultAccount, Guest and WDAGUtilityAccount were disabled. The PowerShell group enumeration returned error 1789. I switched to the native NET utility, which successfully listed Administrator and Client User as local Administrators members. The offline domain controller is a possible contributor to the error; a broken trust relationship was not independently established.

**Evidence 1 — Local account inventory**

[![Local account inventory](../screenshots/IR022-1-Local-Account-Security-Baseline.png)](../screenshots/IR022-1-Local-Account-Security-Baseline.png)

**Evidence 2 — Administrator group enumeration and fallback**

[![Administrator group enumeration and fallback](../screenshots/IR022-2-Priviledged-Group-Membership.png)](../screenshots/IR022-2-Priviledged-Group-Membership.png)

Client User was active, had no account or password expiration, and showed Password required: No. Its last recorded logon was May 25, 2026 (about six months earlier). The two utilities displayed last-logon times one hour apart; timezone normalization was not performed. A password-not-required flag does not establish that the password is blank. The business purpose and authorization of the account were not established. Removing the only enabled local administrator listed without verified alternate recovery access could cause lockout.

**Evidence 3 — Privileged account properties**

[![Privileged account properties](../screenshots/IR022-3-Priviledged-Account-Risk-Assessment.png)](../screenshots/IR022-3-Priviledged-Account-Risk-Assessment.png)

### 2. Password policy assessment

```powershell
whoami
net accounts
```

The workstation reported a seven-character minimum, 24 remembered passwords, minimum age one day, maximum age 42 days and no account lockout threshold. A short minimum length and absent lockout increase password-guessing exposure; other rate-limiting or compensating controls were not verified. The existing policy was not changed during this assessment.

**Evidence 4 — Workstation password and lockout policy**

[![Workstation password and lockout policy](../screenshots/IR022-4-Password-Policy-Security-Assessment.png)](../screenshots/IR022-4-Password-Policy-Security-Assessment.png)

### 3. Restore account management visibility

```powershell
auditpol /get /category:"Account Management"
auditpol /set /subcategory:"User Account Management","Security Group Management" /success:enable /failure:enable
auditpol /get /category:"Account Management"
```

All six account-management subcategories initially showed No Auditing. After the change, User Account Management and Security Group Management both showed Success and Failure; the other four remained unchanged. Enabling auditing does not recreate historical events. Successful event generation was validated below, but failure-event generation and persistence after Group Policy refresh were not tested.

**Evidence 5 — Account management audit gap**

[![Account management audit gap](../screenshots/IR022-5-Account-Management-Audit-Gap.png)](../screenshots/IR022-5-Account-Management-Audit-Gap.png)

**Evidence 6 — Audit policy before and after remediation**

[![Audit policy before and after remediation](../screenshots/IR022-6-Account-ManagementAudit-Remediation.png)](../screenshots/IR022-6-Account-ManagementAudit-Remediation.png)

### 4. Provision a temporary identity and enforce password requirements

```powershell
New-LocalUser -Name "IR022-TestUser" -Password (Read-Host "Enter test password" -AsSecureString) -Description "Authorized IAM audit validation"
net user "IR022-TestUser" /passwordreq:yes
Get-LocalUser -Name "IR022-TestUser" | Format-List Name,Enabled,PasswordRequired,PasswordLastSet
```

Event 4720 captured account creation. Its initial attributes included Account Disabled and Password Not Required; these are creation-time attributes, not the final account state. After explicitly enforcing the password requirement, the account was enabled, PasswordRequired was True, and PasswordLastSet was recorded. Event 4738 confirmed Password Not Required was disabled (old UAC value 0x14, new 0x10). These are the event's reported SAM account-control values. No password was exposed in the published command or evidence.

**Evidence 7 — Account creation — 4720**

[![Account creation — 4720](../screenshots/IR022-7-User-Account-Creation-Detection.png)](../screenshots/IR022-7-User-Account-Creation-Detection.png)

**Evidence 8 — Password requirement verified**

[![Password requirement verified](../screenshots/IR022-8-Password-Enforcement-Remediation.png)](../screenshots/IR022-8-Password-Enforcement-Remediation.png)

**Evidence 9 — Account modification — 4738**

[![Account modification — 4738](../screenshots/IR022-9-Account-Modification-Audit-Validation.png)](../screenshots/IR022-9-Account-Modification-Audit-Validation.png)

### 5. Assign standard access and revoke it

```powershell
net localgroup Users "IR022-TestUser" /add
net user "IR022-TestUser"
net localgroup Users "IR022-TestUser" /delete
```

The account was added to BUILTIN\Users rather than Administrators. The membership listing showed Users only, and the account reported Last logon: Never. Event 4732 recorded the addition; 4733 recorded removal. Both identify group SID S-1-5-32-545 and the same member SID as account creation, even though the member-name field is blank. This is a controlled group-membership test, not evidence of actual privilege escalation or successful resource access.

**Evidence 10 — Standard Users group assignment — 4732**

[![Standard Users group assignment — 4732](../screenshots/IR022-10-RBAC-Group-Membership-Audit.png)](../screenshots/IR022-10-RBAC-Group-Membership-Audit.png)

**Evidence 11 — Group access removal — 4733**

[![Group access removal — 4733](../screenshots/IR022-11-Access-Revocation-Audit.png)](../screenshots/IR022-11-Access-Revocation-Audit.png)

### 6. Deactivate, delete and verify

```powershell
Disable-LocalUser -Name "IR022-TestUser"
Get-LocalUser -Name "IR022-TestUser" | Select-Object Name,Enabled
Remove-LocalUser -Name "IR022-TestUser"
Get-LocalUser -Name "IR022-TestUser" -ErrorAction SilentlyContinue
```

The disabled state was verified as False for Enabled, and Event 4725 recorded deactivation. Following deletion, the targeted lookup returned no account and Event 4726 confirmed removal. Together these provide stronger evidence than a silent command alone. In a production offboarding workflow, disable access promptly after authorization, revoke active sessions and tokens where applicable, preserve evidence and delete only according to retention requirements.

**Evidence 12 — Account disabled — 4725**

[![Account disabled — 4725](../screenshots/IR022-12-Account-Deactivation-Verification.png)](../screenshots/IR022-12-Account-Deactivation-Verification.png)

**Evidence 13 — Account deleted — 4726**

[![Account deleted — 4726](../screenshots/IR022-13-Account-Deletion-and-Cleanup.png)](../screenshots/IR022-13-Account-Deletion-and-Cleanup.png)

### Correlated event timeline

All six records display December 6, 2026 and the subject LAB\Administrator, logon ID 0x65201D. The target/member SID is S-1-5-21-4273850578-3463168106-4179953440-1004. Times are as displayed by PowerShell; no UTC conversion was performed.

| Time (displayed) | Event ID | Observed action | Evidence |
|---|---:|---|---|
| 02:22:31 | 4720 | Local account created | 7 |
| 02:27:17 | 4738 | Password-not-required flag disabled | 9 |
| 02:34:14 | 4732 | Added to BUILTIN Users | 10 |
| 02:37:59 | 4733 | Removed from BUILTIN Users | 11 |
| 02:40:52 | 4725 | Account disabled | 12 |
| 02:44:24 | 4726 | Account deleted | 13 |

The observed lifecycle spans 21 minutes and 53 seconds. Matching the full SID rather than relying on the username makes attribution defensible when group events omit the member name. The same logon ID supports common session attribution on this endpoint; it does not identify a human independently.

The investigation used targeted Get-WinEvent queries against the Security channel, for example:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4733} -MaxEvents 1 |
    Format-List TimeCreated,Id,Message
```

For a production investigation, constrain queries by time and correlate structured event fields, target SID, host and subject session; the latest event alone is not sufficient in a busy environment.

### Risk register and recommended actions

Priorities are qualitative lab assessments, not CVSS scores or formal compliance findings.

| Finding | Priority | Status | Recommended owner and action |
|---|---|---|---|
| Enabled local administrator with password-not-required flag and stale logon | High | Open | IAM / endpoint team: confirm ownership and dependencies, verify alternate administrative recovery, approve password enforcement or disablement, validate access afterward |
| Missing user and security-group auditing | High | Remediated locally for two subcategories | Security engineering: enforce via approved policy, verify persistence and failure telemetry, establish centralized collection and retention |
| Seven-character minimum and no lockout threshold | Medium | Open | Endpoint security: review approved password baseline and rate-limiting controls; balance guessing resistance with denial-of-service risk |
| Temporary test identity | Controlled | Closed | Test account removed; deletion event and empty lookup documented |

### Operational detection and response recommendations

- Monitor unexpected account creation (4720), account changes (4738), and additions to privileged local groups (4732). For administrator group additions, scope to group SID S-1-5-32-544, not the standard Users SID used here.
- Correlate subject logon ID with successful authentication (4624) and review failed authentication (4625), special privileges assigned at logon (4672), approved change tickets and asset ownership where available.
- Treat after-hours changes as investigative signals rather than proof of malicious behavior. An authorized change and a compromised administrator session can produce similar event types.
- When auditing was absent, seek retained centralized logs, identity records, change tickets and endpoint evidence. Missing records do not establish that an event never occurred.
- Map the demonstrated control work conceptually to NIST SP 800-53 account management (AC-2), least privilege (AC-6), event logging (AU-2) and audit record generation (AU-12). This is not an assessment of full control compliance.

### Evidence and limitations

All 13 uploaded screenshots are embedded in the relevant findings and open the original image. The published timeline is a transcription of visual records, not raw EVTX or cryptographically preserved forensic evidence. No centralized ingestion, alert rule deployment, domain-wide IAM changes, MFA enforcement, failure-event test, or live sign-in rejection was demonstrated in IR022. The domain controller remained offline; the pre-existing administrator finding and password baseline remain open.

**Status:** Practical assessment and controlled account lifecycle completed. Follow-up remediation and centralized monitoring remain recommendations.

### References

- [Microsoft — Audit User Account Management](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-user-account-management)
- [Microsoft — Audit Security Group Management](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-security-group-management)
- [Microsoft — Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)
- [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
