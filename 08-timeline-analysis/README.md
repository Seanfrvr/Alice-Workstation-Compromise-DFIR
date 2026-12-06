# Timeline Analysis

## Objective

Correlate timestamps and artefacts collected during the network, SIEM, endpoint, memory and disk investigations to reconstruct activity associated with the Alice Workstation Compromise.

The focus is to establish the sequence of events, identify relationships between independent evidence sources and separate confirmed activity from interpretation and unresolved questions.

This stage uses manual correlation of the available forensic exports. Timesketch was deployed and the MFT timeline was uploaded, but search indexing did not complete successfully. This investigation therefore does not claim to have produced or searched a fully indexed Timesketch super timeline.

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
| Download port | 8000 |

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

The available investigation records place the browser activity at approximately 22:55:41 and 22:56:20 on 30 August 2024.

The PCAP and download metadata identify port **8000** as the download port. The port shown in the instructor's scenario diagram as 8080 is a diagram error. The case evidence records port 8000.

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

## 02 | Execution Activity

The SIEM investigation identified a PowerShell process creation event at 22:57:56.351 UTC.

The recorded process was:

`C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe`

The event recorded process ID 6128, user context `BCS\alice`, medium integrity and the command line flags `-noP -sta -w 1 -enc`.

The encoded command indicates that PowerShell received an encoded command argument. The decoded HTA content and the PowerShell event should be assessed together when reconstructing the execution sequence.

The instructor's scenario reveal depicts the HTA being handled by mshta.exe before PowerShell execution. The current SIEM documentation establishes the PowerShell process creation event, but the documented evidence does not yet provide the complete parent process record needed to independently confirm every link in an `explorer.exe`, `mshta.exe` and `powershell.exe` chain. The full chain is therefore not presented here as independently confirmed.

The SIEM investigation also identified subsequent activity involving `schtasks.exe`. At 23:00:21.587 UTC, a PowerShell parent process launched `schtasks.exe` to run the Windows task `\Microsoft\Windows\DiskCleanup\SilentCleanup`. This event is distinct from the separate creation of the `Updater` scheduled task.

## 03 | PowerShell and Network Activity

PowerShell activity was examined using the SIEM exports, memory evidence, pagefile and PCAP.

The decoded HTA content contained PowerShell logic to retrieve additional content from the external host. The PCAP investigation identified the suspicious external address `3.140.33.120`. Memory string analysis recovered HTTP request artefacts involving this address and the path `/admin/get.php`.

The memory findings include a request with host information identifying `3.140.33.120:9001`. Other recovered memory strings contain listener configuration references to port `9003`.

The scenario reveal describes these ports as two separate PowerShell agents, with agent 1 communicating over port 9001 and agent 2 communicating over port 9003. The recovered memory strings support the presence of references to both ports. However, the available structured process and network results do not independently attribute each port to a distinct PowerShell process. The two agent interpretation is therefore retained as scenario context and an investigative hypothesis, not as a fully proven process attribution.

The instructor's demonstration includes different infrastructure and a different port. Those details are not attributed to CLIENT2. The download port in this case is 8000. The memory and scenario references to ports 9001 and 9003 concern the later communication stages.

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

The Registry Run key and scheduled task are separate persistence mechanisms. Their shared name, `Updater`, does not independently establish that they were created by the same command or that both executed successfully.

### Scenario reveal context

The instructor's scenario reveal describes privilege escalation involving an environment variable and identifies Registry persistence as part of the intended attack sequence. The current evidence documented in this repository establishes the Run key and scheduled task configurations. It does not yet independently demonstrate the environment variable technique or confirm successful privilege escalation. Those details must remain scenario context until supported by a specific artefact.

## 05 | Reconnaissance and Post Exploitation

The scenario reveal describes reconnaissance commands, failed process injection attempts and additional shell activity after the second agent was established.

The SIEM command line review includes system discovery commands such as `systeminfo.exe`, `whoami.exe /user` and `whoami.exe /groups`. These commands provide evidence of system and account discovery activity.

The current documentation does not identify a specific event or memory artefact that independently confirms the process injection attempts described in the scenario reveal. Those attempts are therefore not reported as confirmed findings.

The recovered commands and memory strings should be correlated with process identifiers, timestamps and network activity before assigning them to a particular agent or stage of the attack.

## 06 | Data Staging and Exfiltration

SIEM command line evidence contains the following commands:

```powershell
powershell.exe -command compress-archive C:\users\alice\documents -destinationpath c:\temp\1.zip
powershell.exe -command remove-item -path C:\Temp\1.zip
```

These commands indicate an attempt to archive Alice's Documents directory and subsequently remove the archive.

The scenario reveal describes the archive as being uploaded through agent 2. The current evidence documented in this repository has not independently established that the archive was successfully created, what it contained, or that its contents were transferred outside CLIENT2.

The MFT timeline, triage data, memory evidence and PCAP should be considered together when assessing file creation, staging and outbound transfer.

Successful exfiltration remains unconfirmed unless supported by evidence of data leaving the workstation. The scenario reveal is not a substitute for that evidence.

## 07 | Correlated Incident Timeline

The following sequence summarizes events established by the investigations completed so far. Exact ordering across sources remains subject to timezone validation.

| Time | Event | Evidence source | Assessment |
|---|---|---|---|
| 22:43:57 UTC | Navigation to a network share containing backup folders | ShellBags | Navigation recorded. File copying is not established. |
| 22:55:41 UTC | Firefox accessed the suspicious website on port 8000 | Firefox history | Browser access recorded. |
| 22:56:20 UTC | Firefox accessed the update.exe.hta download path | Firefox history | Browser activity associated with the suspicious file. |
| 22:56:20.324 UTC | Firefox created update.exe.hta in Alice's Downloads directory | Sysmon Event ID 11 | File creation recorded. |
| 22:56:20 and 22:56:21 | MFT records associated with update.exe.hta and Zone.Identifier | NTFS MFT | File system activity corroborated. MFT timezone handling still requires validation. |
| 22:56:21.319 UTC | Zone.Identifier alternate data stream created | Sysmon Event ID 15 | Download origin metadata recorded. |
| 22:57:56.351 UTC | PowerShell process created with an encoded command argument | Sysmon Event ID 1 | Process creation recorded. Full parent chain requires further validation. |
| 22:59:43 | Updater Run key last write | Registry analysis | Persistence configuration present. Timestamp interpretation should be checked against source metadata. |
| 23:00:21.587 UTC | PowerShell launched schtasks.exe to run SilentCleanup | SIEM process creation event | Scheduled task execution command recorded. This is not the Updater task creation event. |
| 23:01:14 UTC | Updater scheduled task registration | TaskCache and task artefacts | Scheduled task configuration present. |

The scenario reveal places the two C2 agents, privilege escalation, reconnaissance, process injection attempts and archive upload within the broader attack sequence. These are not assigned exact timestamps in this table because the evidence documented here does not currently establish those times.

The timeline is a working reconstruction. Source timestamps must be normalized before small time differences are used to assert a definitive sequence.

## 08 | Scenario Reveal Compared With Forensic Findings

The instructor's scenario reveal provides the intended sequence of the exercise. It is useful as a reference model for checking whether the investigation examined the expected activity. It is not itself forensic evidence from CLIENT2.

| Scenario detail | Evidence recovered in this investigation | Assessment |
|---|---|---|
| Firefox downloads the HTA | Firefox history, PCAP, Sysmon Event IDs 11 and 15, Zone.Identifier and MFT | Corroborated |
| Download uses port 8000 | PCAP and download metadata | Corroborated. The 8080 value in the scenario diagram is a mistake. |
| HTA initiates PowerShell activity | Decoded HTA content and Sysmon PowerShell process creation | Supported |
| Agent 1 communicates over port 9001 | Memory HTTP request artefacts and scenario reveal | Port reference recovered. Distinct agent attribution not independently established. |
| Registry Run key persistence | Alice's NTUSER.DAT and memory strings | Persistence configuration identified |
| Privilege escalation through an environment variable | Scenario reveal | Not independently established by the evidence documented here |
| Agent 2 communicates over port 9003 | Memory listener configuration strings and scenario reveal | Port reference recovered. Distinct agent attribution not independently established. |
| Reconnaissance | SIEM command line evidence includes system discovery commands | Supported in part |
| Failed process injection attempts | Scenario reveal | Not independently established by the evidence documented here |
| Archive staging to C:\Temp\1.zip | SIEM command line evidence | Commands recorded. Successful archive creation not established. |
| Archive upload through agent 2 | Scenario reveal | Successful transfer not independently established |

This comparison helps identify remaining investigative gaps without converting the exercise's intended narrative into unsupported forensic conclusions.

## 09 | Key Findings

### Initial access and file creation

Firefox history, PCAP, Sysmon file creation events, Zone.Identifier metadata and MFT records corroborate the suspicious HTA download to Alice's Downloads directory. The correct download port is 8000.

### Execution activity

Sysmon recorded PowerShell process creation with an encoded command argument. The decoded HTA content provides context for the PowerShell activity. The complete parent process chain is not independently established in the current documentation.

### External communication

Memory string analysis recovered HTTP request artefacts involving `3.140.33.120:9001` and listener configuration references to port 9003. The scenario describes two agents, but the evidence documented here does not independently attribute each port to a separate process.

### Persistence

The Registry and scheduled task investigations identified two separate mechanisms named `Updater`, both configured to launch hidden PowerShell commands.

### Reconnaissance

SIEM command line evidence includes system and account discovery commands. These support reconnaissance activity, but the full sequence described in the scenario reveal has not been independently reconstructed.

### Potential data staging

The SIEM records contain commands to create and remove `C:\Temp\1.zip`. Successful archive creation, contents and transfer have not been independently confirmed.

### Exfiltration

Successful exfiltration has not been established from the evidence reviewed so far.

## 10 | Limitations

* The current Plaso CSV is an MFT focused timeline, not a full multi source super timeline.
* Timesketch search indexing did not complete, so its search and analysis features could not be used.
* Timestamp timezone handling must be validated across all evidence sources before asserting exact cross source ordering.
* MFT timestamps establish file system metadata activity, not process execution.
* Registry and scheduled task configuration does not independently prove successful execution.
* Memory strings referencing ports 9001 and 9003 do not independently attribute each port to a distinct process.
* The complete parent process chain from the HTA to PowerShell requires validation against the original process creation records.
* The scenario reveal describes privilege escalation and process injection activity that has not yet been independently established in the documented evidence.
* The reference to C:\Temp\1.zip does not independently prove archive creation or exfiltration.
* The supplied USN Journal review did not identify a matching record for the suspicious file. This is an evidence limitation and does not prove that the file was never recorded.

## 11 | Future Improvements

* Generate a full Plaso super timeline using additional Windows Event Logs, Sysmon, Firefox, Registry and other available artefacts.
* Configure Timesketch indexing and search successfully, then ingest the expanded timeline.
* Use saved searches and event tagging to organize related activity.
* Correlate process GUIDs, process identifiers and network connections across event sources.
* Investigate the environment variable technique described in the scenario reveal and identify direct supporting artefacts if available.
* Validate whether the two C2 ports can be attributed to separate PowerShell processes.
* Investigate process injection claims using relevant event logs and memory artefacts.
* Correlate archive commands with filesystem and network evidence to determine whether staging and transfer succeeded.
* Apply relevant Sigma rules and IOC searches to the expanded dataset.
* Validate timestamp normalization and document the timezone used for each source.

## Conclusion

The correlated evidence supports a sequence beginning with suspicious web access and the appearance of `update.exe.hta` in Alice's Downloads directory, followed by PowerShell process creation with an encoded command argument.

The download occurred over port 8000. Memory analysis recovered external communication artefacts involving port 9001 and listener configuration references to port 9003. The instructor's scenario reveal describes these as two separate PowerShell agents, but the available evidence documented here does not independently attribute each port to a distinct process.

The investigation identified an `Updater` Registry Run key and an `Updater` scheduled task configured to launch hidden PowerShell commands. SIEM command line evidence also records archive creation and removal commands referencing `C:\Temp\1.zip`.

The evidence reviewed so far does not independently establish successful privilege escalation, process injection, archive creation or data exfiltration. These limitations are recorded separately from the scenario reveal.

This timeline provides a cross source reconstruction of the activity supported by the evidence currently available. It distinguishes forensic observations from the intended exercise narrative and identifies the areas that require further validation.
