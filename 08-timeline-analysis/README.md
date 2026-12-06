# Timeline Analysis

## Objective

Correlate timestamps and artefacts collected during the network, SIEM, endpoint, memory and disk investigations to reconstruct the activity associated with the Alice Workstation Compromise.

The focus is on establishing the sequence of events, identifying relationships between independent evidence sources, and separating confirmed activity from interpretations and unresolved questions.

This stage uses manual correlation of the available forensic exports. Timesketch was deployed and the timeline file was uploaded, but search indexing did not complete successfully. The investigation therefore does not claim to have produced or searched a fully indexed Timesketch super timeline.

## Investigation Context

| Field | Value |
|---|---|
| Host | CLIENT2 |
| User | alice |
| Incident date | 30 August 2024 |
| Internal address | 192.168.0.104 |
| Suspicious domain | w1ndowsupdate.com |
| Resolved address | 3.140.33.120 |
| Suspicious file | update.exe.hta |
| Primary file location | C:\Users\alice\Downloads\update.exe.hta |

## Methodology

The timeline is reconstructed by correlating records from the following evidence sources:

* Plaso MFT timeline export
* Firefox browser history
* Sysmon and Windows event records
* Splunk event exports
* DNS and PCAP evidence
* Windows Registry artefacts
* Scheduled Task artefacts
* Memory dump and pagefile analysis

Each event is assessed against its original source. A timestamp or artefact is not treated as proof of an action beyond what that source can establish. For example, an MFT record can support file system activity but cannot independently prove that a file was executed.

### Timeline preparation

The existing Plaso output was generated from the NTFS $MFT. The resulting files are:

* `mft_timeline.plaso`
* `mft_timeline.csv`

The CSV contains MFT derived events. It is not a full super timeline containing all browser, event log, registry and network sources.

Timestamp normalization must be considered when correlating sources. The timezone field and source specific timestamp handling must be checked before asserting exact ordering across artefacts. Times are identified as UTC only where the originating evidence establishes UTC.

### Timesketch limitation

Timesketch was deployed locally and the MFT Plaso file was uploaded. The interface displayed a timeline, but searches failed because no valid search indices were available. Search and indexing could not be completed in the available environment.

The Timesketch attempt is recorded as a tooling limitation. The investigation continued through manual filtering and correlation of the existing exports. No Timesketch search results or analysis findings are claimed.

## 01 | Initial Web Access and File Creation

### Browser activity

Firefox history records access to the suspicious domain and the download path associated with `update.exe.hta`.

The available investigation records place the browser activity around 22:55:41 to 22:56:20 on 30 August 2024.

### File creation

Sysmon Event ID 11 recorded Firefox creating:

`C:\Users\alice\Downloads\update.exe.hta`

The event is recorded at approximately 22:56:20.324 UTC.

Sysmon Event ID 15 recorded creation of the file's Zone.Identifier alternate data stream at approximately 22:56:21.319 UTC.

The Zone.Identifier content records ZoneId 3 and references the suspicious download URL and referrer.

### MFT correlation

The MFT timeline contains records associated with file reference `111228-4` and parent directory reference `103337-7`.

The records include:

* The long filename `update.exe.hta`
* The short filename alias `UPDATE~1.HTA`
* Creation timestamp records around 22:56:20
* Additional timestamp records around 22:56:20 and 22:56:21
* Path hints for the Zone.Identifier alternate data stream

The long filename and short filename alias refer to the same MFT file record. They are not evidence of two separate downloads.

The MFT records corroborate file system activity associated with the suspicious file. They do not independently establish execution.

## 02 | Execution Chain

The SIEM investigation identified the process relationship:

`explorer.exe → mshta.exe → powershell.exe`

This process chain links the user's desktop process to the HTA handler and a PowerShell child process.

The process creation evidence is used to assess whether the downloaded HTA was launched and whether it initiated further script execution.

Process relationships should be interpreted using the available process identifiers, parent process identifiers, command lines and Process GUIDs where present.

The process chain supports execution activity on CLIENT2. Specific payload behaviour or command and control attribution requires separate supporting evidence.

## 03 | PowerShell and Network Activity

PowerShell activity was examined using the SIEM exports, memory evidence, pagefile and PCAP.

The memory investigation identified PowerShell related strings and context associated with the suspicious activity. The available process tree did not independently establish every expected PowerShell process relationship.

Network evidence was examined for communication involving the suspicious domain and resolved address `3.140.33.120`.

Any conclusion about command and control must be tied to the actual network records and, where possible, correlated with the relevant process and execution evidence.

The instructor's demonstration included communication over port 9000 to an Amazon hosted endpoint. Those details belong to the instructor's case and are not attributed to CLIENT2 without independent evidence.

## 04 | Persistence

### Registry Run key

Registry analysis identified an `Updater` Run key.

The configured command launches hidden PowerShell and retrieves a value named `Debug` from:

`HKCU\Software\Microsoft\Windows\CurrentVersion\Debug`

The Run key last write time was recorded at approximately 22:59:43 on 30 August 2024.

This establishes the presence of a persistence configuration. The registry entry alone does not prove that the command successfully executed.

### Scheduled Task

The Windows triage data contains a scheduled task named `Updater`.

The task is configured with a logon trigger, is enabled, runs as SYSTEM and launches a hidden PowerShell action. The action reads a value named `debug` from:

`HKLM\Software\Microsoft\Network`

The task registration was identified at approximately 23:01:14 UTC.

SIEM evidence also contains task creation activity involving `schtasks.exe`.

The task configuration and registration evidence support the presence of a scheduled task persistence mechanism. They do not, by themselves, prove that the task triggered or that its payload completed successfully.

## 05 | Data Staging and Exfiltration

SIEM command line evidence contains a reference to:

`C:\temp\1.zip`

This is an investigative lead for possible data staging.

The available evidence has not independently established that the archive was successfully created, what it contained, or that its contents were transferred outside CLIENT2.

The MFT timeline, triage data and PCAP should be considered together when assessing file creation, staging and outbound transfer.

Successful exfiltration remains unconfirmed unless supported by evidence of data leaving the workstation.

## 06 | Correlated Incident Timeline

The following sequence summarizes the events established by the investigations completed so far. Exact ordering across sources remains subject to timezone validation.

| Time | Event | Evidence source | Assessment |
|---|---|---|---|
| 22:43:57 | Navigation to a network share containing backup folders | ShellBags | Navigation recorded. File copying is not established. |
| 22:55:41 | Firefox accessed the suspicious website | Firefox history | Browser access recorded. |
| 22:56:20 | Firefox downloaded or accessed update.exe.hta | Firefox history | Browser activity associated with the suspicious file. |
| 22:56:20.324 | Firefox created update.exe.hta in Alice's Downloads directory | Sysmon Event ID 11 | File creation recorded. |
| 22:56:20 | MFT records associated with update.exe.hta | NTFS MFT | File system activity corroborated. |
| 22:56:21.319 | Zone.Identifier alternate data stream created | Sysmon Event ID 15 | Download origin metadata recorded. |
| After initial file activity | explorer.exe, mshta.exe and powershell.exe process chain identified | SIEM exports | Execution relationship supported by process telemetry. |
| 22:59:43 | Updater Run key last write | Registry analysis | Persistence configuration present. |
| 23:01:14 | Updater scheduled task registration | Scheduled Task artefacts | Scheduled task configuration present. |

The timeline is a working reconstruction. The source timestamps must be normalized before using small time differences to assert a definitive sequence.

## 07 | Key Findings

### Initial access

Firefox history, Sysmon file creation events, Zone.Identifier metadata and MFT records corroborate the presence of the suspicious HTA file in Alice's Downloads directory.

### Execution

SIEM process evidence identifies the process chain from explorer.exe to mshta.exe and powershell.exe. This supports execution activity associated with the suspicious HTA.

### Persistence

The Registry and scheduled task investigations identified two separate mechanisms named `Updater`, both configured to launch hidden PowerShell commands.

### Potential data staging

The SIEM reference to `C:\temp\1.zip` warrants further investigation. Creation, contents and transfer have not been independently confirmed.

### Exfiltration

Successful exfiltration has not been established from the evidence reviewed so far.

## 08 | Limitations

* The current Plaso CSV is an MFT focused timeline, not a full multi source super timeline.
* Timesketch search indexing did not complete, so its search and analysis features could not be used.
* Timestamp timezone handling must be validated across all evidence sources before asserting exact cross source ordering.
* MFT timestamps establish file system metadata activity, not process execution.
* Registry and scheduled task configuration does not independently prove successful execution.
* The reference to `C:\temp\1.zip` does not independently prove archive creation or exfiltration.
* The supplied USN Journal review did not identify a matching record for the suspicious file. This is an evidence limitation and does not prove that the file was never recorded.

## 09 | Future Improvements

* Generate a full Plaso super timeline using additional Windows Event Logs, Sysmon, Firefox, registry and other available artefacts.
* Configure Timesketch indexing and search successfully, then ingest the expanded timeline.
* Use saved searches and event tagging to organize related activity.
* Correlate process GUIDs, process identifiers and network connections across event sources.
* Apply relevant Sigma rules and IOC searches to the expanded dataset.
* Validate timestamp normalization and document the timezone used for each source.

## Conclusion

The correlated evidence supports a sequence beginning with suspicious web access and the appearance of `update.exe.hta` in Alice's Downloads directory, followed by process execution involving mshta.exe and PowerShell.

The investigation also identified an `Updater` Registry Run key and an `Updater` scheduled task configured to launch hidden PowerShell commands.

A reference to `C:\temp\1.zip` was identified in SIEM command line evidence, but successful archive creation and exfiltration have not been established.

The timeline provides a cross source reconstruction of the activity supported by the evidence currently available. Unverified activity and tooling limitations are documented separately rather than presented as confirmed findings.
