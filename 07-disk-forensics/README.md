# Disk Forensics

## Objective

Examine the supplied Windows triage collection for system identification, user activity, suspicious downloads, filesystem metadata and persistence artefacts relevant to the compromise of CLIENT2.

Analysis was performed in Kali Linux using working copies of the supplied evidence. Original evidence was kept separate. Only screenshots and investigation findings are included in this repository.

## Environment

| Detail | Value |
|---|---|
| Host | CLIENT2 |
| User | alice |
| Incident date | 30 August 2024 |
| Internal IP | 192.168.0.104 |
| Time standard | UTC |

All timestamps below are reported in UTC unless otherwise stated.

## Tools and methods

| Tool | Purpose |
|---|---|
| RegRipper | Parse Windows Registry hives |
| Plaso | Parse NTFS MFT metadata and produce timeline events |
| Linux forensic timeline viewer | Review exported Plaso CSV events |
| SQLite | Examine Firefox browser history |
| ShellBags artefact parser | Review folder navigation |
| Registry artefact review | Examine UserAssist, BAM and autorun information |

## 1. System identification

Registry analysis identified the workstation as Windows Server 2019 Datacenter Evaluation, version 1809, build 17763. The computer name was CLIENT2.

The SYSTEM hive network configuration identified 192.168.0.104 as the workstation IP address. This is consistent with the address observed in the network and SIEM evidence.

![Windows operating system identification](screenshots/01-windows-os-identification.png)

![Hostname identification](screenshots/02-hostname-identification.png)

![Network configuration](screenshots/03-network-configuration.png)

![Additional system identification evidence](screenshots/04-System%20identification.png)

## 2. User activity and execution

UserAssist and Background Activity Moderator (BAM) artefacts were reviewed to examine application execution and user activity.

The recovered UserAssist and BAM output was retained as supporting evidence. These artefacts provide execution-related context, but should be interpreted alongside process-creation telemetry and other independent evidence rather than treated as standalone proof of malicious execution.

![UserAssist execution artefacts](screenshots/05-userassist-execution.png)

![Additional UserAssist execution output](screenshots/05-user%20assist%20execution%20pt2.png)

![BAM execution evidence](screenshots/06-bam-execution-evidence.png)

![BAM findings recorded during analysis](screenshots/07-bam%20execution%20evidence%20notepad%20.png)

## 3. Folder navigation and user activity

ShellBags artefacts recorded navigation to the network share:

`\\ML-RefVm-433106\Users\bcs-admin\Desktop\FILES_BACKUP`

The share navigation was recorded at approximately 22:43:57 UTC on 30 August 2024. The artefacts included the `projects`, `admin` and `accounting` folders.

ShellBags also recorded activity involving Alice's Downloads folder at approximately 22:56:22 UTC. This is close in time to the SIEM file-creation event for the suspicious HTA.

ShellBags records support folder-navigation activity. They do not establish that files were copied from the share or exfiltrated.

![ShellBags folder navigation evidence](screenshots/08-shellbag%20activity.png)

![Additional ShellBags folder activity](screenshots/09-shellbag%20folder%20activity%20.png)

## 4. Suspicious download and file metadata

### Firefox history

Firefox history contained the following visits:

| Time (UTC) | URL | Recorded title |
|---|---|---|
| 22:55:41 | `http://w1ndowsupdate.com:8000/` | Directory listing for / |
| 22:56:20 | `http://w1ndowsupdate.com:8000/update.exe.hta` | update.exe.hta |

### Zone.Identifier

The downloaded file's Zone.Identifier stream contained:

- ZoneId: `3`
- Referrer: `http://w1ndowsupdate.com:8000/`
- Host URL: `http://w1ndowsupdate.com:8000/update.exe.hta`

ZoneId 3 identifies the Internet security zone. The stream preserves download-origin information associated with the file.

![Zone.Identifier download-origin information](screenshots/10-zone-identifier-download-origin.png)

![Firefox history showing the suspicious download](screenshots/11-zone-identifier-firefox-history.png)

### SIEM correlation

The browser and filesystem evidence aligns with the following SIEM records:

| Evidence | Time (UTC) | Observation |
|---|---|---|
| Sysmon Event ID 11 | 22:56:20.324 | Firefox created `C:\Users\alice\Downloads\update.exe.hta` |
| Sysmon Event ID 15 | 22:56:21.319 | Firefox created the file's `Zone.Identifier` stream |

### MFT timeline

The MFT was parsed with Plaso's MFT parser. The resulting timeline contained approximately 1.36 million events and was exported to CSV for review in a Linux graphical timeline viewer.

Four events were returned when searching for the suspicious filename. One event was recorded at 22:56:20 UTC. A related event at 22:56:21 UTC referenced:

- `\Users\alice\Downloads\update.exe.hta`
- `\Users\alice\Downloads\update.exe.hta:Zone.Identifier`

The related event referenced the `$STANDARD_INFORMATION` attribute and file reference `111228-4`. Its MACB value was `MAC.`, and the record was marked allocated.

The MFT, browser history, Zone.Identifier and Sysmon records provide consistent evidence that the suspicious HTA was downloaded to Alice's Downloads directory. MFT timestamp metadata alone does not prove execution.

![MFT timeline results for the suspicious download](screenshots/12-mft-download-timeline.png)

## 5. Persistence

### Registry Run key

RegRipper was used to examine Alice's `NTUSER.DAT`. The following autorun value was present:

| Field | Value |
|---|---|
| Key | `Software\Microsoft\Windows\CurrentVersion\Run` |
| Value name | `Updater` |
| Key LastWrite | 30 August 2024, 22:59:43 UTC |

The Run value invokes Windows PowerShell. Its command retrieves a value named `Debug` from Alice's `HKCU\Software\Microsoft\Windows\CurrentVersion` registry path, then launches a second PowerShell process with a hidden window and passes the retrieved value as an encoded command.

This is evidence of a configured per-user autorun mechanism. The Run-key entry alone does not establish that the referenced payload executed successfully.

![RegRipper output showing the Updater Registry Run value](screenshots/13registry%20run%20updater.png)

### Scheduled task

The task file `Windows\System32\Tasks\Updater` was examined.

| Field | Value |
|---|---|
| Task | `\Updater` |
| Author | `BCS\alice` |
| Trigger | Logon |
| Enabled | True |
| Run-as identity | SYSTEM |
| Action | Hidden PowerShell command |

The task action reads a value named `debug` from `HKLM:\Software\Microsoft\Network`, Base64-decodes it as Unicode and passes the result to `IEX`.

TaskCache recorded the Updater task registration at 23:01:14 UTC. SIEM process evidence also recorded a `schtasks.exe` task-creation command during the incident.

The task XML establishes the configured persistence behaviour. It does not, by itself, prove that the task triggered or that the payload completed execution. The task XML time fields and TaskCache registration time require careful timezone interpretation during final timeline reconstruction.

The Registry Run value and scheduled task are separate persistence mechanisms. Their shared `Updater` name does not, by itself, establish that they were created by the same execution chain.

## 6. USN Journal and archive staging

A filename search of the supplied triage collection returned no matching USN Journal file. USN Journal analysis could therefore not be completed using the available collection.

SIEM command-line evidence references `C:\temp\1.zip` during archive-staging activity. This disk-forensics examination did not independently establish whether the archive was successfully created, deleted or exfiltrated.

## Findings

| Finding | Supporting artefacts | Assessment |
|---|---|---|
| CLIENT2 system identity | SOFTWARE and SYSTEM registry hives | Hostname, OS and IP identified |
| User folder navigation | ShellBags | Navigation to the backup share and Downloads folder recorded |
| Suspicious HTA download | Firefox history, Zone.Identifier, Sysmon and MFT | Corroborated download and file creation |
| Execution-related activity | UserAssist and BAM | Supporting execution context; interpret with other telemetry |
| Registry persistence | Alice's NTUSER.DAT Run key | Per-user `Updater` autorun configured |
| Scheduled task persistence | Updater task XML, TaskCache and SIEM | Logon-triggered task configured to run hidden PowerShell |
| Archive staging | SIEM command-line evidence for `1.zip` | Staging reference identified; deletion and transfer not independently confirmed |
| USN Journal | Filename search of supplied triage | Not located; journal analysis unavailable |

## Assessment

The disk artefacts corroborate the suspicious HTA download and identify two configured persistence mechanisms associated with the incident: Alice's Registry Run value and the `Updater` scheduled task.

The ShellBags, UserAssist and BAM artefacts provide additional context for user activity and execution. These records should be correlated with endpoint telemetry and the wider incident timeline.

The available disk artefacts do not independently prove successful data exfiltration. The USN Journal was not located, and the presence of the `1.zip` path in SIEM command-line evidence is not proof that the archive was transferred.

## Evidence handling and limitations

- Original triage files and other supplied case evidence are not included in this repository.
- Only screenshots, methodology and relevant findings are published.
- The USN Journal was not located by filename search in the supplied triage collection. This is recorded as unavailable for this examination, not as proof that no USN records ever existed.
- MFT timestamps describe filesystem metadata and do not independently prove program execution.
- UserAssist and BAM records require correlation with other execution evidence.
- The final incident sequence will be developed in the timeline-analysis stage by correlating disk, endpoint, SIEM, memory and network timestamps.
