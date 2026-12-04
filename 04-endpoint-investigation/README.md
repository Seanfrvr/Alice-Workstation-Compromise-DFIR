# Endpoint Investigation

## Objective

The endpoint investigation used Velociraptor to search the Windows system for artefacts associated with the suspected compromise. The Lab 5.3 walkthrough demonstrates how to hunt across a client, filter forensic results and investigate suspicious files, persistence locations and file system activity.

## Investigation Method

Velociraptor was used as a remote forensic hunting platform. The instructor demonstrated running hunts against a client and reviewing the returned results in notebooks.

The notebook interface allows an analyst to inspect the VQL query behind an artefact, adjust filters and remove default result limits when more records need to be reviewed. This is useful when an artefact returns a large amount of normal system activity.

The investigation focused on user directories, scheduled tasks, registry startup locations, the USN Journal, running processes and network connections.

## MFT File Search

The instructor used a file search against user directories to look for HTA files. Scoping the search to user folders helps avoid unrelated Windows system files and focuses the results on files that may have been downloaded or placed by a user.

The search returned one result on client two:

```text
Users\Alis\Downloads\update.exe.hta
```

The result included file metadata such as its size and timestamps. The location is significant because it places the suspicious HTA in the user's Downloads directory.

This finding connects with the earlier investigation of `update.exe.hta`. In our case evidence, Splunk recorded Firefox creating `C:\Users\alice\Downloads\update.exe.hta` at `2024-08-30 22:56:20.324 UTC`, while the PCAP confirmed that CLIENT2 downloaded the file from the suspicious external host.

## Scheduled Task Investigation

The instructor queried scheduled task definitions from the Windows `System32\Tasks` directory. The initial hunt returned 130 results on client two.

The notebook query was then adjusted to exclude tasks under Microsoft paths. This reduced the results to five tasks for closer review.

One task stood out. It was named `updator` and its action launched PowerShell with an expression that referenced a registry value named `debug`.

The instructor identified this as suspicious because the task used PowerShell to execute content retrieved from the registry. The task was treated as a persistence mechanism because scheduled tasks can be configured to run automatically.

## Registry Startup Investigation

The investigation also examined Windows startup locations, including the `CurrentVersion\Run` registry key.

A Run entry named `updator` was identified. It also launched Windows PowerShell and referenced the `debug` registry value.

Finding the same name and registry reference in both a scheduled task and a Run entry is significant. These are separate automatic execution locations, and both can be used to maintain execution after a user logs on or the system restarts.

The instructor's next investigative step was to examine the referenced registry value and determine what content PowerShell was being instructed to execute.

## USN Journal Investigation

The instructor examined the NTFS USN Change Journal, which records file system change activity. The journal contained tens of thousands of records, so the results were filtered to focus on activity involving a `temp` directory.

The filtered results showed the creation of a `temp` folder and the deletion of a file named `1.zip`.

This is relevant because the earlier SIEM investigation identified PowerShell commands to archive Alice's Documents directory to `C:\temp\1.zip` and then remove the archive.

The USN Journal activity provides file system context for that command line activity. The deletion record does not, by itself, prove that the archive was successfully created or transferred from the workstation.

## Process and Network Review

The instructor also demonstrated reviewing running processes and network connections using Velociraptor.

The process and network results showed 49 entries, with 10 displayed at a time. The available fields included process name, executable path, command line, user, listening state and remote address and port.

Nothing in the displayed process and network snapshot was identified as directly malicious or clearly related to the incident. This is a point in time view and does not rule out earlier malicious activity.

## Memory and Page File Context

The instructor noted that a memory image and page file had been captured. The memory image was small, and some processes of interest had already been paged out.

This limits what can be recovered from the memory image alone. The page file may contain supporting data that is no longer present in physical memory and can be examined during the memory forensics stage.

## Windows Event Logs

Windows Event Logs were identified as an important source of endpoint evidence. The walkthrough did not demonstrate specific Event IDs or detailed event log findings for this part of the case.

Event log findings should therefore be established through the separate event log and SIEM examination rather than inferred from the Velociraptor demonstration.

## Findings

1. The MFT file search located `update.exe.hta` in the user's Downloads directory on client two.
2. The scheduled task hunt returned 130 results and was narrowed to five non Microsoft tasks for review.
3. A scheduled task named `updator` launched PowerShell and referenced a registry value named `debug`.
4. A `CurrentVersion\Run` entry named `updator` also launched PowerShell and referenced `debug`.
5. USN Journal filtering showed the creation of a `temp` folder and deletion of `1.zip`.
6. The displayed process and network snapshot contained 49 entries, with no activity directly identified by the instructor as malicious or case related.
7. The instructor noted that some process data may have been paged out of the captured memory image.

## Assessment

The endpoint findings provide evidence of a suspicious HTA file in the user's Downloads directory, two automatic execution locations referencing the same registry value, and file system activity involving a temporary directory and a deleted ZIP archive.

The scheduled task and Run entry are consistent with persistence. The registry value requires further examination to establish what PowerShell was executing. The USN Journal activity is consistent with the archive creation and removal commands identified in the SIEM investigation, although it does not establish successful data transfer.

The walkthrough uses the task name `updator` and user label `Alis`. Our supplied endpoint data contains a task named `Updater` and the user `alice`. These names are not interchangeable. The findings are useful for understanding the investigation method and correlating the behaviour, but the exact artefacts and names must remain tied to their respective evidence sources.

## Limitations

The walkthrough did not provide detailed Windows Event Log findings or establish the contents of the `debug` registry value. The process and network review was a point in time snapshot. The USN Journal records described in the walkthrough do not independently prove successful archive creation or exfiltration.

The findings in this section are based on the Blue Cape Security Lab 5.3 Velociraptor walkthrough and are distinguished from the direct examination of our supplied triage files.

## Reference

Blue Cape Security, Lab 5.3 Analysis EDR / Velociraptor.
