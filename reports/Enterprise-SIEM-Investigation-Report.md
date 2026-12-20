# Enterprise SIEM Investigation Report

## Investigation index
- [IR023 — AWS CloudTrail identity threat detection and investigation](#ir023--aws-cloudtrail-identity-threat-detection-and-investigation)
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

## IR023 — AWS CloudTrail identity threat detection and investigation

**Case status:** Lab investigation complete; simulated escalation recommended. No confirmed unauthorized access, malicious actor attribution or production remediation.

**Environment:** Financial-services SOC simulation | Offline AWS CloudTrail datasets | Windows PowerShell | No live AWS account, endpoint VM, domain controller or SIEM required.

### Executive assessment

Two independent public CloudTrail samples were examined for cloud identity risk. The first contains a successful AWS root console login without MFA. Two duplicate records represent one unique authentication event. The second contains eight read-only IAM/STS management events from one assumed-role identity, including a concentrated sequence of identity, access-key metadata and policy enumeration. The activity supports an IAM reconnaissance hypothesis, but the evidence cannot establish hostile intent or a compromised credential.

In a financial-services environment, root-account misuse could affect workloads, security controls and systems supporting sensitive financial or customer data. Discovery of identities and permissions could precede more consequential activity. These are potential business risks, not observed impacts in this lab. The recommended disposition is to escalate the root-login finding to cloud security/IAM and investigate the role activity against approved changes and baseline behavior before deciding on containment.

| Finding | Observed evidence | Provisional SOC priority | Confidence |
|---|---|---|---|
| IR023-A: Root console login without MFA | 1 unique successful root login; MFAUsed = No | High | High for the logged condition; intent unknown |
| IR023-B: IAM discovery activity | 8 events; 5 actions; 1 assumed role; all read-only | Medium pending authorization check | High for recorded behavior; low for malicious attribution |

Priorities are proposed for the scenario, not an assertion of a real organization's severity policy.

### Scope, acquisition and evidence integrity

| Evidence | File size | SHA-256 recorded at acquisition and final review |
|---|---:|---|
| `cloudtrail.json` | 2,272 bytes | `395D8A667D12577FE83116C5FD0D850EA1B27DD21B1E303D08529869A5872B9A` |
| `iam-discovery.json` | 13,101 bytes | `36F9AB822B107B28823D2A2966A20023C1439B1DCB63A4581FDDD9A68F53E127` |

Source datasets: Splunk Attack Data, [AWS login without MFA sample](https://github.com/splunk/attack_data/tree/master/datasets/attack_techniques/T1078.004/aws_login_sfa) and [AWS IAM discovery sequence](https://github.com/splunk/attack_data/tree/master/datasets/attack_techniques/T1087.004/aws_iam_discovery_sequence). The second file was saved locally as `iam-discovery.json`. These are source references recorded during acquisition, not immutable version pins.

Acquisition and final hash values match in the captured console output. This provides evidence of unchanged file contents across the recorded checks; it does not authenticate upstream provenance or substitute for an independently rehashed copy. No raw source files are committed in this repository at review time. Local evidence screenshots document the original acquisition and final check.

### IR023-A — Authentication detection and deduplication

The raw file contains two records with the same CloudTrail event ID, `630d3da9-9cdc-44a4-a617-33e2f8f21a32`. The analyst grouped by event ID, then retained one unique record before measuring detections. This prevents duplicate ingestion from inflating incident counts.

| Field | Observed value |
|---|---|
| UTC event time | 2022-10-04 20:12:11Z |
| Event / service | ConsoleLogin / signin.amazonaws.com |
| Identity | Root |
| Login outcome | Success |
| MFA used | No |
| AWS region | us-east-1 |
| Transport | TLS 1.2 |
| Raw records / unique events | 2 / 1 |

The source address and client metadata are preserved in the source screenshots; neither establishes actor identity. TLS does not compensate for absent MFA.

[![Root login finding after deduplication](../screenshots/IR023-4-Root-Login-Without-MFA-Detection.png)](../screenshots/IR023-4-Root-Login-Without-MFA-Detection.png)

#### Detection logic and validation

PowerShell detection function reproduced from the lab's captured console execution:

```powershell
function Find-RiskyLogin {
    param($Logs)
    $Logs | Where-Object {
        $_.eventName -eq 'ConsoleLogin' -and
        $_.userIdentity.type -eq 'Root' -and
        $_.responseElements.ConsoleLogin -eq 'Success' -and
        $_.additionalEventData.MFAUsed -eq 'No'
    }
}
$events = Get-Content .\cloudtrail.json | ForEach-Object { $_ | ConvertFrom-Json }
$uniqueEvents = $events | Sort-Object eventID -Unique
@(Find-RiskyLogin -Logs $uniqueEvents).Count
```

| Validation case | Expected | Observed |
|---|---:|---:|
| Deduplicated successful root login, MFA = No | 1 | 1 |
| In-memory copied event changed to MFA = Yes | 0 | 0 |

The negative control modifies a copied object, not the source evidence. Two controlled cases verify the intended predicate, not general detection accuracy, precision or recall. Further testing should cover failed sign-ins, non-root users, missing fields, malformed records, and missing/duplicate event IDs. The current logic is an offline prototype rather than a deployed SIEM rule.

[![Detection positive and negative controls](../screenshots/IR023-7-Detection-Accuracy-Validation.png)](../screenshots/IR023-7-Detection-Accuracy-Validation.png)

### IR023-B — IAM discovery and behavior correlation

The analyst parsed a second CloudTrail sample, ordered observations by UTC timestamp, grouped event names, correlated the assumed-role ARN and credential identifier with source IP, reviewed errors, classified the read-only flag and measured gaps between events.

| Metric | Observed |
|---|---:|
| Total events | 8 |
| Distinct API actions | 5 |
| Distinct assumed-role identities | 1 |
| Read-only events | 8 |
| Non-read-only events in this sample | 0 |
| Recorded error codes/messages | 0 |
| Observation duration | 01:44:50 |
| Final activity cluster | 5 events in 20 seconds |

All eight rows share the ARN `arn:aws:sts::111122223333:assumed-role/LabDiscoveryRole1/lab-session-1`, one logged access-key identifier and the documentation address `192.0.2.1`. The key identifier is not a secret access key. Recorded user-agent strings include AWS CLI 2.36.10 and macOS ARM64/Python metadata; those strings describe reported client context, not independently authenticated host identity. Multiple user-agent session markers are present, but the evidence does not establish separate credential sessions. Blank error fields indicate no error was recorded, not proof of downstream effects.

#### Reconstructed UTC timeline

| Date | Time (UTC) | API event | Gap from previous |
|---|---|---|---:|
| 2026-11-25 | 17:22:43 | GetCallerIdentity | — |
| 2026-11-25 | 17:23:19 | ListUsers | 36 s |
| 2026-11-25 | 17:25:54 | ListRoles | 155 s |
| 2026-11-25 | 19:07:13 | GetCallerIdentity | 6,079 s |
| 2026-11-25 | 19:07:19 | ListUsers | 6 s |
| 2026-11-25 | 19:07:24 | ListAccessKeys | 5 s |
| 2026-11-25 | 19:07:29 | ListAttachedUserPolicies | 5 s |
| 2026-11-25 | 19:07:33 | ListRoles | 4 s |

The 20-second cluster is consistent with rapid enumeration; automation or malicious intent cannot be concluded from timing alone. A legitimate administrator, security inventory job or authorized audit could create comparable activity. ListAccessKeys exposes key metadata, not secret access keys. No access-key creation, policy mutation, secret retrieval or data exfiltration appears in the examined eight records. The dataset does not establish that such activity never occurred elsewhere.

Representative analyst pivots (from the lab workflow):

```powershell
$iamEvents = Get-Content .\iam-discovery.json |
    ForEach-Object { $_ | ConvertFrom-Json }
$iamEvents | Group-Object eventName | Select-Object Count, Name
$iamEvents | Group-Object { $_.userIdentity.arn } | Select-Object Count, Name
$iamEvents | Group-Object { $_.userIdentity.accessKeyId }, sourceIPAddress |
    Select-Object Count, Name
$iamEvents | Select-Object eventName, errorCode, errorMessage
$iamEvents | Select-Object eventName, readOnly, eventCategory
$times = $iamEvents | Sort-Object eventTime |
    ForEach-Object { [datetimeoffset]$_.eventTime }
$times[-1] - $times[0]
```

[![Scope and timing summary](../screenshots/IR023-17-Incident-Scope-Assessment.png)](../screenshots/IR023-17-Incident-Scope-Assessment.png)

### Threat interpretation and ATT&CK alignment

| Technique | Relevance | Evidence boundary |
|---|---|---|
| [T1078.004 — Valid Accounts: Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/) | Root-account authentication without MFA is relevant to cloud-account abuse investigations | Does not prove credentials were stolen or an attacker used them |
| [T1087.004 — Account Discovery: Cloud Account](https://attack.mitre.org/techniques/T1087/004/) | ListUsers and related identity inspection support a cloud account discovery hypothesis | Does not establish an adversary or connect the two source samples |
| [T1069.003 — Permission Groups Discovery: Cloud Groups](https://attack.mitre.org/techniques/T1069/003/) | Role and attached-policy enumeration may inform permission discovery | Contextual mapping, not proof of escalation or malicious execution |

The two datasets have different account contexts and event dates. They are separate cases, not stages of a single intrusion.

### Incident response and financial-services operational recommendations

| Phase | Proposed action | Owner / validation |
|---|---|---|
| Triage | Preserve originals; compare hashes; validate event uniqueness, account inventory and telemetry coverage | SOC analyst; immutable evidence location and documented case scope |
| Escalation | Notify cloud security/IAM and the SOC lead; verify root activity with the designated account owner and change records | Incident lead; authorized business purpose or unresolved discrepancy |
| Investigation | Review surrounding sign-in, federation, STS role assumption and management/data-event telemetry where enabled; correlate with identity provider records and known automation | Cloud security; identity/session timeline and verified baseline |
| Containment decision | If unauthorized use is corroborated, follow approved account recovery, session revocation and credential rotation procedures; coordinate changes with identity owners | Incident commander and cloud IAM; access restored safely, affected identities scoped |
| Recovery and monitoring | Validate root MFA and access governance, tune alerting, verify normal operations, examine recurrence and document residual risk | Cloud IAM, SOC and service owners; detection tests and monitoring evidence |

The root finding warrants prompt review. The IAM signal warrants contextual validation rather than automatic account disabling. In a financial-services setting, abrupt access changes could disrupt critical services; escalation and containment should respect documented authorization and business continuity procedures. No production changes, customer data exposure, regulatory violation or notification obligation were established in this offline exercise.

### Evidence packaging and reproducibility

The local workflow exported a sorted IAM timeline to `IR023-IAM-Timeline.csv` and generated `IR023-Evidence-Manifest.csv`. The final inventory screenshot shows both files (1,319 and 385 bytes respectively). The repository currently contains screenshot evidence of these artifacts, not the CSV files themselves. They should be added after review for sensitive fields; raw telemetry should remain in a controlled evidence store unless approved for publication. The timeline above is transcribed from captured evidence, not represented as an uploaded original CSV.

| Evidence number | Screenshot / purpose |
|---:|---|
| 1 | [Initial CloudTrail acquisition and SHA-256](../screenshots/IR023-1-CloudTrail-Evidence-Integrity.png) |
| 2 | [Parse authentication records and extract outcome/MFA](../screenshots/IR023-2-CloudTrail-Authentication-Analysis.png) |
| 3 | [Identify two records carrying the same event ID](../screenshots/IR023-3-CloudTrail-Event-Deduplication.png) |
| 4 | [Deduplicated successful root login without MFA](../screenshots/IR023-4-Root-Login-Without-MFA-Detection.png) |
| 5 | [Account, region, source and TLS context](../screenshots/IR023-5-CloudTrail-Identity-Analysis.png) |
| 6 | [Reusable PowerShell detection function](../screenshots/IR023-6-Reusable-Cloud-Detection-Function.png) |
| 7 | [Positive match and synthetic MFA-enabled negative control](../screenshots/IR023-7-Detection-Accuracy-Validation.png) |
| 9 | [IAM discovery acquisition and SHA-256](../screenshots/IR023-9-IAM-Discovery-Evidence-Acquistion.png) |
| 10 | [Chronological IAM event review](../screenshots/IR023-10-IAM-Discovery-Event-Timeline.png) |
| 11 | [Action frequencies and role identity correlation](../screenshots/IR023-11-Cloud-Identity-Correlation.png) |
| 12 | [Credential identifier and source address correlation](../screenshots/IR023-12-Cloud-Session-Correlation.png) |
| 13 | [Request error field assessment](../screenshots/IR023-13-IAM-Request-Outcome-Analysis.png) |
| 14 | [Read-only management event classification](../screenshots/IR023-14-Read-Only-Activity-Classification.png) |
| 15 | [Behavioral aggregation by identity](../screenshots/IR023-15-Cloud-Behavioral-Analysis.png) |
| 16 | [Event spacing and temporal behavior](../screenshots/IR023-16-Temporal-Behavior-Analysis.png) |
| 17 | [Aggregate incident scope and duration](../screenshots/IR023-17-Incident-Scope-Assessment.png) |
| 18 | [Final SHA-256 evidence checks](../screenshots/IR023-18-Final-Evidence-Integrity.png) |
| 19 | [Chronological CSV export / preview](../screenshots/IR023-19-IAM-Timeline-Export.png) |
| 20 | [Local evidence artifact inventory](../screenshots/IR023-20-Final-Evidence-Inventory.png) |

Screenshot 8 is absent from the uploaded evidence series. Original numbering is preserved for traceability; the gap is not treated as an additional verified artifact. The final integrity review is captured in screenshot 18.

### Limitations and follow-up

- Static public sample analysis demonstrates investigative workflow without requiring AWS access. No live CloudTrail collection, SIEM ingestion, alert latency measurement or live containment was conducted.
- Limited sample size, no organizational baseline, no independently verified raw file hashes or complete historical telemetry. Source address, user agent and role identity do not establish a human actor.
- For operational readiness, add the original sanitized CSV exports, record source revision/provenance, expand detection tests, and validate a cloud-SIEM rule against authorized workload baselines.
- Escalation and continued monitoring remain the recommended simulated disposition. Investigation documentation is complete for available evidence, while production-level validation and response are outside scope.
