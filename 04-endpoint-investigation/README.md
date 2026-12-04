# Endpoint Investigation

## Objective

I examined the supplied Windows triage data from CLIENT2 to look for signs of execution and persistence linked to the suspicious download.

## Evidence examined

I extracted `Triage.7z` into my working directory and kept the supplied archive separate. The collection includes the NTFS Master File Table (`$MFT`), machine and user registry hives, Windows Event Logs and scheduled task definitions.

The event logs include Security, System, PowerShell, Sysmon and Task Scheduler records. These provide several sources to compare when building a picture of activity on the workstation.

## Scheduled task: Updater

I found and examined a scheduled task named `Updater` under `Windows/System32/Tasks`.

The task XML identifies `BCS\\alice` as its author. It records a registration time of `2024-08-30T16:01:14` and a logon trigger of `2024-08-30T16:01:00`. The task is configured to run as Local System, using SID `S-1-5-18`.

Its action launches PowerShell in a hidden, non interactive session:

```powershell
powershell -NonI -W hidden -c "IEX ([Text.Encoding]::UNICODE.GetString([Convert]::FromBase64String((gp HKLM:\\Software\\Microsoft\\Network debug).debug)))"
```

The command reads a value named `debug` from `HKLM\\Software\\Microsoft\\Network`, decodes it from Base64 and Unicode, then passes the result to PowerShell's `IEX` command for execution.

The combination of a hidden PowerShell process, registry stored content and Local System execution makes this task suspicious. It is evidence of a persistence mechanism configured on the endpoint. The command also gives a specific registry location to investigate for the payload.

## Registry review

I examined the SOFTWARE hive and exported the `Microsoft\\Network` key. The export contained a `Media` subkey, but I did not find the `debug` value referenced by the scheduled task.

That means the payload was not recovered from the hive state I examined. It does not prove the value never existed. The registry transaction logs and any other available hive state would need to be checked before ruling out recovery.

I kept a separate working copy of the SOFTWARE hive. Its SHA256 hash matched the extracted source file.

## File system and event log artefacts

The triage collection includes an `$MFT` file, but I have not parsed it yet. I therefore have not used it to attribute file creation, modification or deletion activity.

The collection also contains Windows event logs that can help validate the task activity and identify related process execution. Those logs still need focused review and correlation with the PCAP and Splunk findings. I have not confirmed a usable USN Journal stream in the material examined so far.

## Velociraptor

I configured Velociraptor in the analysis environment and connected a remapped client to the local server. The client appeared in the interface, but its mapped filesystem did not show the expected directory contents.

I could not confirm a successful artifact collection from this client. The task and registry observations in this write up came from examining the extracted files directly, not from a Velociraptor hunt.

## Assessment

The `Updater` task is the clearest persistence related artefact identified in the endpoint data so far. Its action is designed to retrieve content from a registry value and execute it through PowerShell under the Local System account.

I have not recovered that content from the SOFTWARE hive export. I also have not yet established the exact relationship between this task and the downloaded `update.exe.hta` file. That needs to be tested against the event logs, filesystem metadata and the network and SIEM evidence.

## Next steps

The endpoint investigation remains in progress. I still need to parse the MFT, review the relevant PowerShell, Sysmon and Task Scheduler events, check the registry transaction logs and correlate the results with the earlier PCAP and Splunk analysis.

## Evidence handling

The original triage archive was kept separate from the extracted working data. The `Updater` task file was also copied into a separate analysis directory and its SHA256 hash matched the extracted source. Original case evidence is not included in this repository.
