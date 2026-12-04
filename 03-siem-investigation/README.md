# SIEM Investigation

## Objective

Examine the Splunk export and Windows event records for activity associated with CLIENT2 during the 30 August 2024 incident. The investigation focused on the suspicious HTA download, related DNS activity, PowerShell execution, process relationships and command-line activity.

## Data Source and Scope

![Initial Splunk data overview](screenshots/01-initial%20Data%20Overview.png)

The Splunk dataset was imported into the `main` index with host set to `CLIENT2`.

Initial overview:

- Total events: 3,946
- Sysmon Operational events: 3,189
- The remaining events came from other Windows event logs, including System, Security, PowerShell and Task Scheduler logs.

The screenshots show the original CSV source as `Splunk_logs_export.csv` with sourcetype `csv`.

### Timestamp handling

The imported CSV's automatic Splunk `_time` values were not consistently aligned with the event timestamps. Some results displayed dates that did not match the incident date. For event chronology, use the source `UtcTime` field and, where applicable, `CreationUtcTime`. Do not treat the displayed `_time` value as authoritative without validating it against the event data.

## Investigation

### 1. Initial event overview

The following search was used to review the event distribution by Windows log:

```spl
index="main" host=CLIENT2
| stats count by LogName
```

The result contained 3,946 events. The largest source was `Microsoft-Windows-Sysmon/Operational` with 3,189 events.

### 2. Search for the suspicious domain

![Initial compromise search](screenshots/02-Initial%20Compromise%20Search.png)

The domain search returned five matching events:

```spl
index="main" host="CLIENT2" *w1ndowsupdate.com*
| reverse
```

The returned event data included a DNS query for `w1ndowsupdate.com` from user `BCS\\alice`. One displayed result contained the resolved address `3.140.33.120`. This supports the DNS relationship between CLIENT2 and the suspicious domain. The PCAP investigation provides the corresponding network-level context.

### 3. Suspicious HTA download

![HTA file creation event](screenshots/05-file%20creation.png)

A search for the downloaded HTA returned six matching events:

```spl
index="main" host="CLIENT2" *update.exe.hta*
```

A Sysmon Event ID 11 (File Create) recorded Firefox creating:

```text
C:\Users\alice\Downloads\update.exe.hta
```

The event's `CreationUtcTime` was `2024-08-30 22:56:20.324`. The recorded process was Firefox, running as `BCS\\alice`.

### 4. Mark-of-the-Web evidence

![File stream creation event](screenshots/03-file%20stream%20creation.png)

A Sysmon Event ID 15 (File Stream Create) recorded the creation of the alternate data stream:

```text
C:\Users\alice\Downloads\update.exe.hta:Zone.Identifier
```

The event content included:

- `ZoneId=3`
- Referrer URL on `w1ndowsupdate.com:8000`
- Host URL for `/update.exe.hta`

This is Mark-of-the-Web evidence associated with a file obtained from an Internet zone. It corroborates the download context. The event is not, by itself, proof that the HTA executed.

### 5. PowerShell process creation

![Malicious file analysis](screenshots/04-Malicious%20File%20Analysis.png)

![PowerShell process creation event](screenshots/06-process%20creation.png)

![Encoded PowerShell command](screenshots/08-%20encoded%20command.png)

A Sysmon Event ID 1 (Process Create) recorded Windows PowerShell starting at `2024-08-30 22:57:56.351 UTC`.

The process details showed:

- Image: `C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe`
- Process ID: `6128`
- User context: `BCS\\alice`
- Integrity level: Medium
- Command-line flags: `-noP -sta -w 1 -enc`

The `-enc` argument indicates that the command supplied to PowerShell was encoded. The process event links this execution to the suspicious activity investigated in the case. The encoded command should be decoded and assessed alongside the HTA and PCAP findings.

### 6. Process relationship review

![Process and child process activity using GUID](screenshots/07-process%20and%20child%20process%20activity%20using%20GUID.png)

The following search was used to find events associated with the PowerShell process GUID and its parent/child relationships:

```spl
index="main" host="CLIENT2"
(ProcessGuid="{4cd32793-4e74-66d2-da01-000000001900}"
 OR ParentProcessGuid="{4cd32793-4e74-66d2-da01-000000001900}")
| reverse
```

The search returned 1,761 events. The result count represents all matching records for the GUID relationship search, not 1,761 child processes. The event detail view showed PowerShell as the parent of subsequent activity, including a `schtasks.exe` process.

At `2024-08-30 23:00:21.587 UTC`, `schtasks.exe` ran the Windows task:

```text
\Microsoft\Windows\DiskCleanup\SilentCleanup
```

The recorded parent image was Windows PowerShell. This event documents a scheduled task run initiated from the PowerShell process. It should be distinguished from the separate `Updater` task creation command described below.

### 7. PowerShell temporary script file

![PowerShell script analysis](screenshots/09-analysis%20.png)

![PowerShell persistence analysis](screenshots/10-ps1%20persistence.png)

A Sysmon Event ID 11 recorded PowerShell creating a temporary script file:

```text
C:\Users\alice\AppData\Local\Temp\__PSScriptPolicyTest_yderbw3n.5h0.ps1
```

The event timestamp was `2024-08-30 22:57:57.759 UTC`, and the event associated the file creation with PowerShell process ID `6128`. The filename is consistent with a PowerShell script policy test artefact. This event should be considered in context with the encoded PowerShell execution, rather than treated as persistence on its own.

### 8. Command-line frequency and suspicious commands

![Command-line frequency analysis](screenshots/11-Frequency%20analysis%20of%20command%20lines.png)

![Command-line analysis page 2](screenshots/12-analysis%20of%20command%20linesp2.png)

![Command-line analysis page 3](screenshots/13-analysis%20of%20command%20line%20p3.png)

The command-line frequency search was:

```spl
index="main" EventCode=1 LogName=*sysmon* Image!=*firefox*
| stats count by CommandLine
```

The search returned 53 process-creation events and 45 distinct command-line values.

Among the displayed command lines were:

**Scheduled task creation**

```text
schtasks.exe /Create /F /RU system /SC ONLOGON /TN Updater /TR "..."
```

The task was configured with the name `Updater`, an on-logon trigger and the SYSTEM run account. Its task action invoked PowerShell with hidden, non-interactive execution options and an encoded command. This is evidence of a persistence mechanism being configured in the recorded command line. The screenshots do not independently establish that the task was successfully registered or later executed.

**Document archive and removal commands**

The command-line results also included:

```powershell
powershell.exe -command compress-archive C:\users\alice\documents -destinationpath c:\temp\1.zip
powershell.exe -command remove-item -path C:\Temp\1.zip
```

These commands indicate an attempt to archive Alice's Documents directory and subsequently remove the archive. The screenshots do not establish whether the archive was successfully created, whether it contained data of interest, or whether it was transferred off the workstation. Do not describe this as confirmed data exfiltration without corroborating network or file evidence.

Other displayed commands included system discovery commands such as `systeminfo.exe` and `whoami.exe /user` and `whoami.exe /groups`. These are useful context for the wider command-line review but should be interpreted with their process and timestamp context.

## Key Findings

1. Splunk contained 3,946 events for the imported dataset, including 3,189 Sysmon Operational events.
2. DNS telemetry associated CLIENT2 and `BCS\\alice` with the suspicious domain `w1ndowsupdate.com`; a returned result included `3.140.33.120`.
3. Firefox created `update.exe.hta` in Alice's Downloads directory at 22:56:20.324 UTC.
4. Sysmon Event ID 15 recorded a Zone.Identifier stream with `ZoneId=3` and a referrer/host URL associated with the suspicious domain.
5. PowerShell started at 22:57:56.351 UTC using encoded command execution options.
6. The process relationship review connected the PowerShell process to later activity, including a scheduled run of the Windows Disk Cleanup SilentCleanup task.
7. Command-line telemetry contained a command to create an `Updater` scheduled task configured to run as SYSTEM at logon. This is consistent with an attempted persistence mechanism, but successful task registration is not confirmed by the screenshots alone.
8. Command-line telemetry also contained commands to archive Alice's Documents directory to `C:\temp\1.zip` and remove the archive. Successful collection or exfiltration is not established by these screenshots.

## Assessment

The SIEM evidence supports a sequence involving a suspicious HTA download, Internet-origin marking, encoded PowerShell execution and subsequent command-line activity. The scheduled task creation command is consistent with an attempt to establish persistence. The archive and removal commands warrant further investigation as possible data staging activity.

These findings should be correlated with the PCAP, file-system artefacts, memory analysis and timeline results before making conclusions about successful persistence, payload execution or data exfiltration. The SIEM screenshots alone do not prove that data left CLIENT2.

## Evidence

Screenshots supplied for this investigation:

- `01-initial Data Overview.png`
- `02-Initial Compromise Search.png`
- `03-file stream creation.png`
- `04-Malicious File Analysis.png`
- `05-file creation.png`
- `06-process creation.png`
- `07-process and child process activity using GUID.png`
- `08- encoded command.png`
- `09-analysis .png`
- `10-ps1 persistence.png`
- `11-Frequency analysis of command lines.png`
- `12-analysis of command linesp2.png`
- `13-analysis of command line p3.png`

Only sanitised screenshots and investigation notes should be published. Do not upload the original CSV export, raw event logs, memory/pagefile images, PCAP or other case evidence unless publication is explicitly permitted.
