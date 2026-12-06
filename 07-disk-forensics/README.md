# Disk Forensics

## Objective

Examine the supplied Windows triage collection for filesystem activity, user activity, downloaded files and persistence artefacts relevant to the compromise of CLIENT2.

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
| RegRipper | Parse Windows Registry hives and scheduled task artefacts |
| Plaso | Parse NTFS MFT metadata and produce timeline events |
| Linux forensic timeline viewer | Review exported Plaso CSV events in a graphical interface |
| SQLite | Examine Firefox browser history |
| ShellBags parser | Review folder navigation artefacts |

Analysis was performed in Kali Linux using working copies of the supplied triage evidence. Original evidence was kept separate.

## Findings

### 1. System identification

Registry analysis identified the workstation as Windows Server 2019 Datacenter Evaluation, version 1809, build 17763. The computer name was CLIENT2.

The SYSTEM hive network configuration identified 192.168.0.104 as the workstation IP address. This is consistent with the address observed in the network and SIEM evidence.

### 2. User activity and folder navigation

ShellBags artefacts recorded navigation to the network share:

`\\ML-RefVm-433106\Users\bcs-admin\Desktop\FILES_BACKUP`

The share navigation was recorded at approximately 22:43:57 UTC on 30 August 2024. The artefacts included the `projects`, `admin` and `accounting` folders.

ShellBags also recorded Alice's Downloads folder activity around 22:56:22 UTC. This is close to the SIEM file creation event for the suspicious HTA.

ShellBags records support folder navigation. They do not prove that files were copied from the share or exfiltrated.

### 3. Suspicious download and file metadata

Firefox history contained the following visits:

| Time (UTC) | URL | Recorded title |
|---|---|---|
| 22:55:41 | `http://w1ndowsupdate.com:8000/` | Directory listing for / |
| 22:56:20 | `http://w1ndowsupdate.com:8000/update.exe.hta` | update.exe.hta |

The browser history aligns with the SIEM evidence:

| Evidence | Time (UTC) | Observation |
|---|---|---|
| Sysmon Event ID 11 | 22:56:20.324 | Firefox created `C:\Users\alice\Downloads\update.exe.hta` |
| Sysmon Event ID 15 | 22:56:21.319 | Firefox created the file's `Zone.Identifier` stream |
| Zone.Identifier | 22:56:21.319 | ZoneId 3, with referrer `http://w1ndowsupdate.com:8000/` and host URL `http://w1ndowsupdate.com:8000/update.exe.hta` |

The MFT was parsed with Plaso's MFT parser. The resulting timeline contained approximately 1.36 million events. Four events were returned when reviewing the suspicious filename. One event was recorded at 22:56:20 UTC. A related event at 22:56:21 UTC referenced the paths:

- `\Users\alice\Downloads\update.exe.hta`
- `\Users\alice\Downloads\update.exe.hta:Zone.Identifier`

The related MFT event referenced the `$STANDARD_INFORMATION` attribute and file reference `111228-4`. Its MACB value was `MAC.`, and the record was marked allocated.

The MFT, browser history, Zone.Identifier and Sysmon records provide consistent evidence that the suspicious HTA was downloaded to Alice's Downloads directory.

### 4. Registry Run-key persistence

RegRipper was used to examine Alice's `NTUSER.DAT`. The following autorun value was present:

| Field | Value |
|---|---|
| Key | `Software\Microsoft\Windows\CurrentVersion\Run` |
| Value name | `Updater` |
| Key LastWrite | 30 August 2024, 22:59:43 UTC |

The value launches Windows PowerShell with a hidden window and retrieves an encoded value named `Debug` from Alice's `HKCU\Software\Microsoft\Windows\CurrentVersion` registry path before passing it to PowerShell for execution.

This is evidence of a configured per-user autorun mechanism. The Run-key entry alone does not establish that the referenced payload executed successfully.

### 5. Scheduled task persistence

The task file `Windows\System32\Tasks\Updater` was examined.

The XML identifies:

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

The task XML establishes the configured persistence behaviour. It does not, by itself, prove that the task triggered or that the payload completed execution. The task XML time fields and TaskCache registration time also require careful timezone interpretation during final timeline reconstruction.

### 6. USN Journal and archive staging

A filename search of the supplied triage collection did not locate a USN Journal file. USN Journal analysis could therefore not be completed from the available collection.

SIEM command-line evidence references `C:\temp\1.zip` during archive staging activity. This disk-forensics pass did not independently establish whether the archive was successfully created, deleted or exfiltrated.

## Assessment

The disk artefacts corroborate the suspicious HTA download and identify two configured persistence mechanisms associated with the incident: Alice's Registry Run value and the `Updater` scheduled task.

The evidence supports compromise-related activity on CLIENT2. However, the available disk artefacts do not independently prove successful data exfiltration. The USN Journal was not located, and the presence of the `1.zip` path in SIEM command-line evidence is not proof that the archive was transferred.

## Evidence handling and limitations

Original triage files and other supplied case evidence are not included in this repository. Only sanitised screenshots, methodology and relevant findings should be published.

The USN Journal was not located by filename search in the supplied triage collection. This is recorded as unavailable for this examination, not as proof that no USN records ever existed.

The final incident sequence will be developed in the timeline analysis stage by correlating disk, endpoint, SIEM, memory and network timestamps.
