# Endpoint Investigation

## Objective

The endpoint investigation focused on identifying files, execution activity and persistence associated with the suspected compromise of CLIENT2. Velociraptor was used to examine Windows forensic artefacts and narrow large result sets to activity relevant to the incident.

## Investigation Method

Velociraptor hunts queried endpoint artefacts and returned results for review in notebooks. VQL queries can be adjusted to filter results and remove default display limits when a larger result set needs to be examined.

The investigation covered user file locations, scheduled tasks, registry startup locations, the USN Journal, running processes and network connections.

## MFT File Search

A file search scoped to user directories located one HTA file on client two:

```text
Users\Alis\Downloads\update.exe.hta
```

The result included file metadata such as size and timestamps. Its location in the user's Downloads directory is significant because it places the suspicious HTA in a user accessible location.

This is consistent with our case evidence. Splunk recorded Firefox creating `C:\Users\alice\Downloads\update.exe.hta` at `2024-08-30 22:56:20.324 UTC`. The PCAP confirmed that CLIENT2 downloaded the file from the suspicious external host.

## Scheduled Task Investigation

The scheduled task search initially returned 130 results on client two. Filtering out tasks under Microsoft paths reduced the results to five entries for review.

One task was named `updator`. Its action launched PowerShell with an expression referencing a registry value named `debug`.

The task is suspicious because it uses PowerShell to retrieve content from the registry and execute it. A scheduled task can provide persistence by launching a command automatically at a configured trigger.

## Registry Startup Investigation

The investigation also covered Windows startup locations, including the `CurrentVersion\Run` registry key.

A Run entry named `updator` was identified. It also launched PowerShell and referenced the `debug` registry value.

The same name and registry reference appeared in two automatic execution locations. Both are consistent with persistence. The referenced `debug` value needs to be examined to establish what PowerShell was instructed to execute.

## USN Journal Investigation

The NTFS USN Change Journal was filtered to focus on activity involving a `temp` directory. The results showed the creation of a `temp` folder and the deletion of a file named `1.zip`.

This is relevant to the SIEM findings, which included PowerShell commands to archive Alice's Documents directory to `C:\temp\1.zip` and then remove the archive.

The journal provides file system context for those commands. The deletion record alone does not prove that the archive was successfully created or transferred from the workstation.

## Process and Network Review

The process and network review returned 49 entries, with 10 displayed at a time. Available fields included process name, executable path, command line, user, listening state and remote address and port.

No activity in the displayed snapshot was identified as directly malicious or clearly related to the incident. This was a point in time view and does not rule out earlier malicious activity.

## Memory and Page File Context

The case material included a memory image and page file. The memory image was small, and some processes of interest had already been paged out. The page file may contain supporting data that is no longer present in physical memory and can be examined during the memory forensics stage.

## Findings

1. The MFT search located `update.exe.hta` in the user's Downloads directory on client two.
2. The scheduled task search returned 130 results and was narrowed to five non Microsoft tasks.
3. A task named `updator` launched PowerShell and referenced a registry value named `debug`.
4. A `CurrentVersion\Run` entry named `updator` also launched PowerShell and referenced `debug`.
5. USN Journal filtering showed the creation of a `temp` folder and deletion of `1.zip`.
6. The process and network snapshot contained 49 entries, with no activity in that snapshot identified as directly malicious or case related.
7. The memory image was limited, with some process data reportedly paged out.

## Assessment

The findings identify a suspicious HTA file in the user's Downloads directory, two automatic execution locations referencing the same registry value, and file system activity involving a temporary directory and a deleted ZIP archive.

The scheduled task and Run entry are consistent with persistence. The contents of the `debug` value are needed to establish what PowerShell was executing. The USN Journal activity is consistent with the archive creation and removal commands identified in the SIEM investigation, but does not establish successful data transfer.

The Velociraptor results use the task name `updator` and user label `Alis`. Our supplied endpoint data contains a task named `Updater` and the user `alice`. These names must remain tied to their respective evidence sources and should not be treated as identical artefacts.

## Limitations

The available Velociraptor results did not establish the contents of the `debug` registry value or provide detailed Windows Event Log findings. The process and network review was a point in time snapshot. The USN Journal records do not independently prove successful archive creation or exfiltration.

The local remapped Velociraptor client did not expose the expected filesystem contents, so a successful local hunt was not completed. The findings above are based on the case study's recorded Velociraptor results and are distinct from the direct examination of our supplied triage files.
