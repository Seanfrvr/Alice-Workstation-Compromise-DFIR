# Endpoint Investigation

## Objective

The endpoint investigation focused on identifying suspicious files, execution activity and persistence associated with the suspected compromise of CLIENT2. The examination considered filesystem artefacts, scheduled tasks, registry startup locations, NTFS change records, running processes and network connections.

## Velociraptor Examination

Velociraptor was opened in the Kali analysis environment and the remapped client connected to the local server. I used the interface to follow the endpoint examination workflow and review the available artefact searches and findings.

The investigation areas included:

- User directory and MFT file searches
- Scheduled task definitions
- Registry startup locations
- NTFS USN Journal activity
- Running processes and network connections

Velociraptor presents hunt results in structured tables and notebooks. VQL queries can be filtered to reduce large result sets and focus on artefacts relevant to an incident.

The local remapped client's filesystem view did not populate the expected endpoint contents. I have therefore kept the Velociraptor examination findings separate from the direct examination of the supplied triage files. The two evidence sources are not treated as if they were collected from the same client.

## MFT File Search

The Velociraptor MFT search was scoped to user directories to locate HTA files without returning unrelated Windows system files.

The reviewed result identified:

```text
Users\Alis\Downloads\update.exe.hta
```

The result included file metadata such as size and timestamps. The location is relevant because it places the suspicious HTA in a user accessible Downloads directory.

The supplied PCAP and SIEM evidence for CLIENT2 independently identify a download of `update.exe.hta` to:

```text
C:\Users\alice\Downloads\update.exe.hta
```

Splunk recorded Firefox creating this file at `2024-08-30 22:56:20.324 UTC`. The Velociraptor result uses the account label `Alis`, so I have retained that name as it appears in that result rather than assuming it is the same record as the `alice` artefact in the supplied triage.

## Scheduled Task Investigation

The reviewed scheduled task search initially returned 130 results. Filtering out tasks under Microsoft paths reduced the results to five entries for closer review.

One result was a task named `updator`. Its action launched PowerShell with an expression referencing a registry value named `debug`.

This behaviour is suspicious because PowerShell retrieves content from the registry and executes it. A scheduled task can provide persistence by launching a command automatically when its configured trigger occurs.

The supplied CLIENT2 triage contains a separate scheduled task named `Updater`. Its task definition runs hidden PowerShell and references the `debug` value under `HKLM\Software\Microsoft\Network`. The names `updator` and `Updater` are recorded separately because the available evidence does not establish that they are the same task.

## Registry Startup Investigation

The Velociraptor examination also covered Windows startup locations, including the `CurrentVersion\Run` registry key.

A Run entry named `updator` was present in the reviewed results. It launched Windows PowerShell and referenced the `debug` registry value.

A scheduled task and a Run entry referencing the same registry value would provide two automatic execution locations. This is consistent with persistence behaviour. The contents of the `debug` value are needed to establish what PowerShell was instructed to execute.

## USN Journal Investigation

The NTFS USN Change Journal was examined for file system activity. The journal contained tens of thousands of records, so the reviewed results were filtered to focus on activity involving a `temp` directory.

The filtered results showed the creation of a `temp` folder and the deletion of a file named `1.zip`.

This is relevant to the SIEM investigation, which identified PowerShell command lines to archive Alice's Documents directory to `C:\temp\1.zip` and then remove the archive.

The USN Journal result provides a potentially relevant file system observation. However, the Velociraptor result and the CLIENT2 SIEM records are kept as separate evidence sources. The deletion record alone does not prove that the archive was successfully created or transferred from the workstation.

## Process and Network Review

The reviewed process and network results contained 49 entries, with 10 displayed at a time. Available fields included process name, executable path, command line, user, listening state and remote address and port.

No activity in the displayed snapshot was identified as directly malicious or clearly related to the incident. This was a point in time view and does not rule out earlier malicious activity.

## Findings from the Supplied CLIENT2 Triage

The supplied triage provides separate endpoint evidence for CLIENT2:

1. A scheduled task named `Updater` runs hidden PowerShell.
2. The task action references `HKLM\Software\Microsoft\Network\debug`.
3. The task name and registry path are consistent with the persistence activity identified in the SIEM command line.
4. The task artefact provides endpoint evidence to examine further during registry and memory analysis.

These findings use the account and task names present in the supplied CLIENT2 evidence. They are not merged with the `Alis` and `updator` labels in the Velociraptor results.

## Memory and Page File Context

The case evidence includes a memory image and `pagefile.sys`. The available case notes indicate that some process data of interest may have been paged out.

This makes the page file relevant to the next stage of analysis. Memory examination will look for process activity, command lines, network artefacts and other remnants that can help establish what occurred after the HTA was downloaded.

## Assessment

The endpoint examination identifies several lines of investigation: a suspicious HTA in a user Downloads directory, PowerShell execution through a registry value, scheduled task and Run key persistence indicators, and file system activity involving a temporary directory and a deleted ZIP archive.

The supplied CLIENT2 triage confirms an `Updater` task referencing the `debug` registry value. The separate Velociraptor results contain an `updator` task and Run entry. These observations are relevant to the same investigative questions, but the names and evidence sources must remain distinct until a direct link is established.

The SIEM archive and removal commands, together with the USN Journal observation involving `1.zip`, justify further examination for possible data staging. They do not establish successful archive creation or exfiltration.

## Limitations

The local remapped Velociraptor client's filesystem view did not expose the expected endpoint contents, so a successful local collection of those filesystem artefacts was not established. The Velociraptor results reviewed in this stage are documented separately from the supplied CLIENT2 triage.

The reviewed process and network output was a point in time snapshot. The contents of the `debug` registry value have not yet been established. The USN Journal deletion record does not independently prove successful archive creation or data transfer. Memory and disk analysis are required to investigate these unresolved questions.
