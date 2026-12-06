# Final Incident Report

## 1. Executive Summary

This report documents a digital forensics and incident response investigation into the simulated compromise of the Windows workstation CLIENT2, used by the account alice. The incident occurred on 30 August 2024. The workstation was identified with the internal address 192.168.0.104.

The investigation identified a suspicious download from `w1ndowsupdate.com`. DNS evidence resolved the domain to `3.140.33.120`. Network traffic showed CLIENT2 communicating with that host over TCP port 8000 and successfully downloading `update.exe.hta`.

Static analysis of the downloaded HTA revealed an encoded PowerShell launcher. The decoded script retrieves additional content from the external host and passes the processed result to PowerShell's `IEX` operator. Sysmon also recorded PowerShell process creation with an encoded command argument.

Further investigation identified suspicious external communication references involving ports 9001 and 9003, a per user Registry Run value named `Updater`, and a scheduled task also named `Updater`. SIEM command line records showed commands to archive Alice's Documents directory to `C:\Temp\1.zip` and then remove the archive.

The combined evidence supports that CLIENT2 was exposed to and executed suspicious PowerShell activity associated with the downloaded HTA. Persistence configurations were identified. The available evidence does not independently establish successful privilege escalation, successful execution of every persistence mechanism, successful archive creation or successful data exfiltration.

The instructor's scenario reveal describes a broader sequence involving two PowerShell agents, privilege escalation, reconnaissance, process injection attempts and archive upload. These details are used as investigative context, but are not treated as proven unless supported by the evidence examined in this case.

## Incident Attack Chain

The diagram below provides a visual overview of the investigated activity. It distinguishes evidence supported by the supplied artefacts from activity described only in the scenario reveal.

![Alice Workstation Attack Chain](Alice%20Workstation%20Attack%20Chain.png)

## 2. Incident Overview

| Field | Value |
|---|---|
| Case | Alice Workstation Compromise |
| Environment | Simulated enterprise workstation |
| Incident date | 30 August 2024 |
| SOC detection time | 22:56:20 UTC |
| Investigation start time recorded in case overview | 22:50:27 UTC |
| Hostname | CLIENT2 |
| User account | alice |
| Internal IP address | 192.168.0.104 |
| Suspicious domain | w1ndowsupdate.com |
| Resolved external address | 3.140.33.120 |
| Downloaded file | update.exe.hta |
| Download URL | hxxp://w1ndowsupdate[.]com:8000/update.exe.hta |

The investigation scope focused on CLIENT2 and the supplied evidence associated with the incident. Other systems and infrastructure are discussed only where they appear in the available evidence.

## 3. Scope and Objectives

The investigation aimed to:

1. Identify the suspicious file and determine how it reached CLIENT2.
2. Examine the downloaded file and identify its behaviour.
3. Reconstruct process and command execution using SIEM and endpoint evidence.
4. Identify relevant external network indicators.
5. Examine memory and disk artefacts for evidence of execution and persistence.
6. Investigate possible data staging and exfiltration.
7. Correlate findings into a defensible incident sequence.
8. Document limitations and distinguish observed evidence from scenario context.

The investigation used the evidence supplied for the Blue Cape training scenario. It was not a live response to a real organisation or production endpoint.

## 4. Evidence Sources and Handling

The following evidence sources were examined:

| Evidence source | Examination purpose |
|---|---|
| Network packet capture | DNS resolution, HTTP requests, server responses and exported HTA |
| Splunk event export | Sysmon and Windows event records, process creation and command lines |
| Windows endpoint triage | Registry hives, scheduled task files, filesystem metadata and user activity |
| Memory image | Process information, residual PowerShell strings, registry references and network artefacts |
| Pagefile | Supporting source for residual data examination |
| Firefox history | Browser access to the suspicious domain and download path |
| NTFS MFT | Filesystem metadata associated with the suspicious download |
| ShellBags | Folder navigation context |
| Registry artefacts | Run key and startup configuration |
| Scheduled task artefacts | Task definition and registration information |

Evidence was examined using working copies where possible. Original supplied materials were kept separate from analysis output. SHA256 hashes were recorded for the memory image and pagefile.

| Evidence | SHA256 |
|---|---|
| memdump.mem | `f52d01cfa6451af0f2153f026ddf7c192e863c1fdacee73e8aa76d11b5e8101f` |
| pagefile.sys | `aaa936d2b4b48adc2f51db02ee236f91499bc5a46ab3b66dd610f6c9ceedded0` |

The original PCAP, memory image, pagefile, triage archive and sensitive exports are not included in this repository. The repository contains documentation, sanitised screenshots and relevant findings.

Velociraptor and KAPE collection workflows were reviewed and documented. A successful new live acquisition from CLIENT2 was not established. Findings from the separate Velociraptor review, including the labels `Alis` and `updator`, are kept distinct from the supplied CLIENT2 artefacts for `alice` and `Updater`.

## 5. Investigation Methodology

The investigation was conducted across several forensic areas.

### Network analysis

Wireshark was used to review packet and protocol statistics, DNS requests, HTTP traffic and server responses. The HTA object was exported and inspected. Its encoded PowerShell content was decoded with CyberChef.

### SIEM investigation

The Splunk export was imported into the `main` index with host set to CLIENT2. The imported dataset contained 3,946 events, including 3,189 Sysmon Operational events. Searches focused on the suspicious domain, file creation, process creation, Process GUID relationships and command line activity.

For chronology, the source `UtcTime` and `CreationUtcTime` fields were used where available. Automatically assigned Splunk `_time` values were not treated as authoritative where they conflicted with source timestamps.

### Endpoint and disk analysis

The supplied Windows triage was examined for filesystem metadata, Firefox history, ShellBags, UserAssist, BAM, Registry Run values and scheduled task artefacts. RegRipper and Plaso were used during the examination.

### Memory analysis

Volatility 3 was used to examine system information, process information, command lines and network connections. Raw memory strings were also searched for PowerShell commands, registry references, IP addresses and HTTP request artefacts.

### Timeline reconstruction

A Plaso timeline was generated from the NTFS MFT. The resulting CSV was manually filtered and correlated with the other evidence sources. Timesketch was deployed and the MFT timeline uploaded, but indexing did not complete successfully. The final reconstruction therefore relies on manual correlation rather than a fully indexed super timeline.

## 6. Technical Findings

### 6.1 Initial access and suspicious download

The PCAP showed CLIENT2 querying the internal DNS server at `192.168.0.10` for `w1ndowsupdate.com`. The DNS response resolved the domain to `3.140.33.120`.

CLIENT2 then communicated with the external address over TCP port **8000**. The HTTP requests included access to the root directory and a request for:

`/update.exe.hta`

The server returned HTTP `200 OK` with content type `application/hta` and content length of 2,898 bytes. Wireshark identified and exported the HTA object.

The correct download port in the case evidence is 8000. The instructor's scenario diagram displays 8080, which is an error in the diagram.

**Assessment:** The PCAP confirms that the suspicious HTA was successfully delivered to CLIENT2.

### 6.2 HTA and PowerShell behaviour

Static inspection of the exported HTA revealed an embedded script that launches PowerShell through `WScript.Shell`. The command used the following options:

```text
-NoP -sta -w 1 -enc
```

The encoded command was decoded using CyberChef. The decoded PowerShell creates a .NET WebClient object, configures a browser user agent, uses the default web proxy and credentials, and retrieves additional content from:

`/login/process.php`

The retrieved content is processed by a custom decoding routine and passed to PowerShell's `IEX` operator. The script also contains a reference to:

`http://3.140.33.120:9001`

This behaviour is consistent with a staged loader that retrieves additional code for execution.

Sysmon Event ID 1 recorded PowerShell process creation at `2024-08-30 22:57:56.351 UTC`. The process was:

`C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe`

The event recorded PID 6128, user context `BCS\alice`, medium integrity and an encoded command argument.

**Assessment:** The decoded HTA content and Sysmon process creation evidence support suspicious PowerShell execution associated with the download. The complete parent process chain from the HTA handler to PowerShell has not been fully demonstrated in the documentation and is not presented as independently confirmed.

### 6.3 File creation and download origin

Sysmon Event ID 11 recorded Firefox creating:

`C:\Users\alice\Downloads\update.exe.hta`

The event timestamp was `22:56:20.324 UTC`.

Sysmon Event ID 15 recorded creation of:

`C:\Users\alice\Downloads\update.exe.hta:Zone.Identifier`

The event timestamp was `22:56:21.319 UTC`.

The Zone.Identifier stream contained ZoneId 3 and the suspicious download URL and referrer. Firefox history showed access to the directory listing at approximately 22:55:41 and the HTA path at approximately 22:56:20.

The MFT timeline contained records for file reference `111228-4` and parent directory reference `103337-7`. The long filename and short filename alias `UPDATE~1.HTA` refer to the same MFT record.

**Assessment:** Browser history, packet capture, Sysmon, Zone.Identifier and MFT metadata independently support the presence and download of the suspicious HTA on CLIENT2. The MFT records establish filesystem metadata activity, not execution by themselves.

### 6.4 Process and command line activity

The SIEM investigation identified PowerShell process creation and subsequent activity involving `schtasks.exe`.

A Process GUID relationship search returned records associated with the PowerShell process and subsequent activity. The event detail view showed PowerShell as the parent of later activity, including `schtasks.exe`.

At `2024-08-30 23:00:21.587 UTC`, `schtasks.exe` ran the Windows task:

`\Microsoft\Windows\DiskCleanup\SilentCleanup`

The recorded parent image was Windows PowerShell. This is distinct from the separate command line that created the task named `Updater`.

The command line review also identified system discovery commands, including `systeminfo.exe`, `whoami.exe /user` and `whoami.exe /groups`.

**Assessment:** The SIEM records support PowerShell activity, task related command execution and system discovery. The full sequence of every command described in the scenario reveal has not been independently reconstructed.

### 6.5 External communication indicators

The PCAP and decoded HTA identify the external host `3.140.33.120` and the initial download over port 8000. The decoded script references port 9001.

Raw memory string analysis recovered an HTTP request artefact containing:

`GET /admin/get.php`

The associated host information included `3.140.33.120:9001`. Other recovered memory strings contained listener configuration references to port 9003.

The memory network scan did not show an established connection to `3.140.33.120` in the connections recovered by `windows.netscan`. The port references were recovered from raw memory strings and could not be attributed to separate processes through that plugin.

The scenario reveal describes two PowerShell agents, with agent 1 communicating over port 9001 and agent 2 communicating over port 9003.

**Assessment:** The evidence supports suspicious external communication references involving ports 9001 and 9003. The scenario provides context for interpreting them as two agents, but the current evidence does not independently attribute each port to a distinct PowerShell process.

### 6.6 Persistence

Disk and Registry analysis identified a per user Run value named `Updater` in Alice's NTUSER.DAT.

The configured command launches hidden PowerShell and retrieves a value named `Debug` from:

`HKCU\Software\Microsoft\Windows\CurrentVersion\Debug`

The Run key last write time was recorded at approximately 22:59:43 on 30 August 2024.

A separate scheduled task named `Updater` was found at:

`Windows\System32\Tasks\Updater`

The task was authored by `BCS\alice`, enabled, configured with a logon trigger and set to run as SYSTEM. Its action launches hidden PowerShell, reads a value named `debug` from `HKLM:\Software\Microsoft\Network`, decodes the value as Unicode Base64 and passes the result to `IEX`.

TaskCache recorded task registration at approximately 23:01:14 UTC. SIEM command line evidence also contained a task creation command using `schtasks.exe`.

The Registry Run value and scheduled task are separate persistence mechanisms. Their shared name does not prove that they were created by the same command or that both successfully executed.

Memory strings also contained references to the Run key and the Debug registry path. The memory evidence supports the presence of persistence related command content, but does not independently establish the final state or successful execution of every mechanism.

**Assessment:** Two separate persistence configurations were identified. The evidence establishes their presence and configuration, not successful triggering or payload execution.

### 6.7 User activity and network share navigation

ShellBags artefacts recorded navigation to:

`\\ML-RefVm-433106\Users\bcs-admin\Desktop\FILES_BACKUP`

The navigation was recorded at approximately 22:43:57 UTC and included folders named `projects`, `admin` and `accounting`.

ShellBags also recorded activity involving Alice's Downloads folder near the suspicious HTA file creation.

**Assessment:** The ShellBags records establish folder navigation. They do not establish that files were copied from the network share or that data was exfiltrated.

### 6.8 Data staging and possible exfiltration

SIEM command line evidence contained the following commands:

```powershell
powershell.exe -command compress-archive C:\users\alice\documents -destinationpath c:\temp\1.zip
powershell.exe -command remove-item -path C:\Temp\1.zip
```

These commands indicate an attempt to archive Alice's Documents directory and subsequently remove the archive.

The Velociraptor endpoint review separately reported a USN Journal result involving creation of a temp folder and deletion of a file named `1.zip`. The Velociraptor result used a different account label and remains a separate evidence source. It has not been conclusively tied to the supplied CLIENT2 triage record.

The instructor's scenario reveal describes the archive being uploaded through agent 2. However, the evidence documented in this investigation does not independently establish successful archive creation, archive contents or transfer of the archive outside CLIENT2.

**Assessment:** Archive staging and removal commands were recorded. Successful archive creation and exfiltration remain unconfirmed.

### 6.9 Privilege escalation and process injection

The scenario reveal describes privilege escalation involving an environment variable and failed process injection attempts.

The evidence reviewed and documented for this report does not currently establish the specific environment variable technique, a successful privilege escalation or the process injection attempts. These details are retained as scenario context and investigative leads only.

**Assessment:** Privilege escalation and process injection are not confirmed findings in this report.

## 7. Consolidated Incident Timeline

The table below presents the chronology supported by the available source records. Source time fields and timezone handling must be considered when comparing records from different artefacts.

| Time | Event | Evidence source | Assessment |
|---|---|---|---|
| 22:43:57 UTC | Navigation to a network share containing backup folders | ShellBags | Navigation recorded. Copying is not established. |
| 22:55:41 UTC | Firefox accessed the suspicious website | Firefox history | Browser access recorded. |
| 22:56:17 GMT | Server returned HTTP 200 for the HTA request | PCAP | Successful HTTP response recorded. |
| 22:56:20 UTC | Firefox created update.exe.hta | Sysmon Event ID 11 | File creation recorded. |
| 22:56:20 to 22:56:21 | MFT metadata records associated with the HTA and Zone.Identifier | NTFS MFT | Filesystem metadata activity corroborated. |
| 22:56:21.319 UTC | Zone.Identifier stream created | Sysmon Event ID 15 | Download origin metadata recorded. |
| 22:57:56.351 UTC | PowerShell process created with encoded command argument | Sysmon Event ID 1 | Process creation recorded. |
| 22:59:43 | Updater Registry Run key last write | Registry analysis | Persistence configuration present. |
| 23:00:21.587 UTC | PowerShell launched schtasks.exe to run SilentCleanup | SIEM process creation event | Task execution command recorded. |
| 23:01:14 UTC | Updater scheduled task registration | TaskCache and task artefacts | Scheduled task configuration present. |
| 23:22:50 UTC | System time reported by the captured memory image | Volatility windows.info | Memory acquisition state reference. |

The scenario reveal places the two C2 agents, privilege escalation, reconnaissance, process injection attempts and archive upload within the broader attack sequence. Exact times for those activities are not added here because they have not been established by the evidence documented in this report.

The PCAP server response date is reported as GMT. It is not silently converted or treated as a separate event from the corresponding Sysmon file creation record.

## 8. Indicators of Compromise

The following indicators were recovered during the investigation. They are provided for defensive correlation and detection.

| Type | Indicator | Context |
|---|---|---|
| Domain | `w1ndowsupdate.com` | Suspicious domain queried by CLIENT2 |
| IPv4 address | `3.140.33.120` | DNS resolution and external server |
| URL | `hxxp://w1ndowsupdate[.]com:8000/update.exe.hta` | Suspicious HTA download |
| URL path | `/login/process.php` | Referenced in decoded PowerShell |
| URL path | `/admin/get.php` | Recovered HTTP request string in memory |
| TCP port | `8000` | HTA delivery |
| TCP port | `9001` | External URL and HTTP host reference |
| TCP port | `9003` | Listener configuration reference in memory |
| File | `update.exe.hta` | Downloaded HTA |
| File path | `C:\Users\alice\Downloads\update.exe.hta` | File created by Firefox |
| Registry value | `Updater` | Current user Run key |
| Scheduled task | `Updater` | Logon triggered task configured to launch PowerShell |
| File path | `C:\Temp\1.zip` | Archive staging path referenced in SIEM commands |

The presence of an indicator does not alone prove malicious execution or successful communication. Indicators should be evaluated with their event context and source reliability.

## 9. Impact Assessment

The investigation established suspicious code delivery to CLIENT2 and subsequent PowerShell process creation. It also identified persistence configurations and commands intended to archive Alice's Documents directory.

The evidence therefore supports a compromise of the workstation in the context of this simulated exercise.

The following impact questions remain unresolved:

1. Whether the configured Registry Run value triggered successfully.
2. Whether the scheduled task triggered and executed its PowerShell action.
3. Whether the environment variable technique described in the scenario reveal resulted in privilege escalation.
4. Whether the archive `C:\Temp\1.zip` was successfully created and what data it contained.
5. Whether the archive or other data was transferred outside CLIENT2.
6. Whether process injection attempts occurred as described in the scenario reveal.

No conclusion of confirmed data exfiltration is made. The packet capture contains a substantial conversation between CLIENT2 and the external address, but conversation volume alone does not establish that Alice's documents or the archive were transferred.

## 10. Limitations and Unresolved Questions

1. The Plaso CSV was generated from the NTFS MFT. It is not a full super timeline combining all available artefacts.
2. Timesketch indexing and search did not complete, so the investigation used manual filtering and correlation.
3. Timestamp normalization across all sources requires further validation. Source UTC fields were used where available.
4. The full parent process chain from the HTA handler to PowerShell requires further validation against the original process creation records.
5. Memory strings recovered references to ports 9001 and 9003, but did not independently attribute each port to a separate process.
6. The current evidence does not independently establish the environment variable privilege escalation technique described in the scenario reveal.
7. Process injection attempts described in the scenario reveal were not independently confirmed.
8. Registry and scheduled task configuration does not prove successful triggering or payload execution.
9. SIEM archive commands do not independently prove successful archive creation or removal.
10. The Velociraptor USN Journal result is maintained separately from the supplied CLIENT2 triage and has not been conclusively correlated to it.
11. Successful data exfiltration has not been established.
12. The supplied triage review did not locate a matching USN Journal file for the suspicious HTA. This is a limitation of the available collection and does not prove that no journal record ever existed.

## 11. Recommendations

The following recommendations are appropriate for a workstation affected by similar activity.

### Immediate containment and response

1. Isolate an affected endpoint from untrusted networks while preserving volatile evidence where operationally possible.
2. Block and investigate the suspicious domain and external address through approved security controls.
3. Preserve the original HTA, packet capture, event logs, memory and disk evidence for further examination.
4. Review other endpoints for access to the same domain, IP address, URL paths and downloaded filename.

### Endpoint investigation and remediation

1. Review PowerShell process creation and script block logging around the incident period.
2. Examine Registry Run locations and scheduled tasks for unexpected PowerShell actions.
3. Validate the contents and execution history of the `Updater` Run value and scheduled task.
4. Search for the archive path `C:\Temp\1.zip` and related file activity on the affected endpoint.
5. Review account activity and privileges to determine whether the user or other credentials were exposed.
6. Rebuild the affected workstation from a trusted source if compromise is confirmed and eradication cannot be assured.

### Detection improvements

1. Alert on suspicious HTA downloads followed by `mshta.exe` or PowerShell execution.
2. Monitor PowerShell launched with hidden windows, encoded commands and non interactive options.
3. Alert on unexpected Registry Run values and scheduled tasks that launch PowerShell.
4. Monitor archive creation involving user profile directories and temporary paths.
5. Correlate process creation with outbound network connections and DNS activity.
6. Retain PowerShell logging, Sysmon process creation and network telemetry to improve future investigations.

## 12. Conclusion

The investigation identified a suspicious HTA download to CLIENT2 from `w1ndowsupdate.com` over port 8000. The packet capture confirmed successful delivery of the file from `3.140.33.120`. Static analysis of the HTA revealed an encoded PowerShell launcher that retrieves additional content and passes the processed result to PowerShell for execution.

Sysmon recorded PowerShell process creation with an encoded command argument. Memory analysis recovered additional PowerShell, registry and network request artefacts, including references to ports 9001 and 9003. Disk and Registry analysis identified a per user `Updater` Run value and a separate `Updater` scheduled task configured to launch hidden PowerShell commands.

SIEM command line evidence showed commands intended to archive Alice's Documents directory to `C:\Temp\1.zip` and remove the archive. These commands, together with the scenario reveal, raise a clear concern about attempted data collection. However, successful archive creation and data exfiltration were not independently established by the evidence examined.

The investigation supports that CLIENT2 experienced suspicious code delivery and PowerShell execution, with persistence configurations present. The final assessment deliberately distinguishes those findings from activity described only by the scenario reveal. Further correlation of process telemetry, memory artefacts, filesystem records and network transfer evidence would be required to resolve the remaining questions.

## 13. Supporting Investigation Records

The detailed methods, screenshots and supporting observations are documented in the preceding investigation stages:

1. [PCAP Analysis](../02-pcap-analysis/)
2. [SIEM Investigation](../03-siem-investigation/)
3. [Endpoint Investigation](../04-endpoint-investigation/)
4. [Evidence Collection](../05-evidence-collection/)
5. [Memory Forensics](../06-memory-forensics/)
6. [Disk Forensics](../07-disk-forensics/)
7. [Timeline Analysis](../08-timeline-analysis/)

The original evidence files are not redistributed in this repository. This report is based on the case materials examined during the investigation and the findings documented in the linked stages.
