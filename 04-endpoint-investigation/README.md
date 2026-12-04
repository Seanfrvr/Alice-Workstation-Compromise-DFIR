# Endpoint Investigation

## Objective

The endpoint investigation focused on identifying suspicious files, execution activity and persistence on the compromised Windows workstation. Velociraptor was used to examine endpoint artefacts, search for indicators of compromise and narrow large result sets to activity relevant to the investigation.

## Velociraptor Examination

I used Velociraptor to examine the endpoint through its client and server interface. The investigation covered the filesystem, scheduled tasks, registry startup locations, the NTFS USN Journal, running processes and network connections.

Velociraptor hunts return structured results that can be reviewed in notebooks. The VQL queries can be adjusted to filter large result sets and remove default display limits, making it easier to focus on activity relevant to the case.

## MFT File Search

A file search was scoped to user directories to locate HTA files without returning unrelated Windows system files.

The search identified:

```text
Users\Alis\Downloads\update.exe.hta
```

The result included file metadata such as size and timestamps. Its location in the user's Downloads directory is significant because it places the suspicious HTA in a user accessible location.

This finding aligns with the network and SIEM evidence from this case. The PCAP showed CLIENT2 downloading `update.exe.hta` from the suspicious external host. Splunk recorded Firefox creating `C:\Users\alice\Downloads\update.exe.hta` at `2024-08-30 22:56:20.324 UTC`.

## Scheduled Task Investigation

The scheduled task search initially returned 130 results. Filtering out tasks under Microsoft paths reduced the results to five entries for closer review.

One task was named `updator`. Its action launched PowerShell with an expression referencing a registry value named `debug`.

This behaviour is suspicious because PowerShell retrieves content from the registry and executes it. A scheduled task can provide persistence by launching a command automatically when its configured trigger occurs.

The supplied triage files also contain a scheduled task named `Updater`. Its task definition runs hidden PowerShell and references the `debug` value under `HKLM\Software\Microsoft\Network`. This provides a direct artefact from the workstation that supports the persistence investigation.

## Registry Startup Investigation

The investigation also covered Windows startup locations, including the `CurrentVersion\Run` registry key.

A Run entry named `updator` was identified. It also launched Windows PowerShell and referenced the `debug` registry value.

The scheduled task and Run entry show two separate automatic execution locations referencing the same registry value. Both are consistent with persistence. The contents of the `debug` value are required to establish what PowerShell was instructed to execute.

## USN Journal Investigation

The NTFS USN Change Journal was examined for file system activity. The journal contained tens of thousands of records, so the results were filtered to focus on activity involving a `temp` directory.

The filtered results showed the creation of a `temp` folder and the deletion of a file named `1.zip`.

This is relevant to the SIEM findings, which included PowerShell commands to archive Alice's Documents directory to `C:\temp\1.zip` and then remove the archive.

The USN Journal provides additional file system context for those commands. The deletion record alone does not prove that the archive was successfully created or transferred from the workstation.

## Process and Network Review

Running processes and network connections were reviewed. The results contained 49 entries, with 10 displayed at a time. Available fields included process name, executable path, command line, user, listening state and remote address and port.

No activity in the displayed snapshot was identified as directly malicious or clearly related to the incident. This was a point in time view and does not rule out earlier malicious activity.

## Memory and Page File Context

The case evidence included a memory image and page file. The memory image was small, and some processes of interest had already been paged out.

This limits what can be recovered from the memory image alone. The page file may contain supporting data that is no longer present in physical memory and can be examined during the memory forensics stage.

## Findings

1. The MFT file search located `update.exe.hta` in the user's Downloads directory.
2. The scheduled task search returned 130 results and was narrowed to five non Microsoft tasks for review.
3. A task named `updator` launched PowerShell and referenced a registry value named `debug`.
4. A `CurrentVersion\Run` entry named `updator` also launched PowerShell and referenced `debug`.
5. The supplied triage contains an `Updater` scheduled task that runs hidden PowerShell and references `HKLM\Software\Microsoft\Network\debug`.
6. USN Journal filtering showed the creation of a `temp` folder and deletion of `1.zip`.
7. The process and network snapshot contained 49 entries, with no activity in that snapshot identified as directly malicious or case related.
8. The memory image was limited, with some process data reportedly paged out.

## Assessment

The endpoint findings identify a suspicious HTA file in the user's Downloads directory, persistence through scheduled task and Run key locations, and file system activity involving a temporary directory and a deleted ZIP archive.

The PowerShell commands associated with the scheduled task and Run entry reference the same registry value. The supplied `Updater` task confirms that registry backed execution is also present in the triage evidence. The contents of the `debug` value still need to be established before the payload can be identified.

The USN Journal activity is consistent with the archive creation and removal commands identified in the SIEM investigation, but does not establish successful data transfer.

## Limitations

The available Velociraptor results did not establish the contents of the `debug` registry value or provide detailed Windows Event Log findings. The process and network review was a point in time snapshot. The USN Journal records do not independently prove successful archive creation or exfiltration.

The local remapped Velociraptor client connected to the server, but its filesystem view did not expose the expected triage contents. The endpoint findings were therefore correlated with the artefacts available in the supplied triage files rather than treating the local remapped view as a successful collection.
