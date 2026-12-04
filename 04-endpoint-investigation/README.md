# Endpoint Investigation

## Objective

Examine endpoint artefacts from CLIENT2 to identify execution, persistence and file system activity associated with the suspicious download. The investigation uses the supplied triage collection and follows the endpoint analysis workflow demonstrated in the Blue Cape Security DFIR course.

## Evidence examined

The supplied `Triage.7z` archive was extracted to a working copy. The original archive was preserved separately.

The extracted collection contains Windows event logs, registry hives, user profile hives, scheduled task files and the NTFS Master File Table (`$MFT`). These artefacts provide several sources for examining host activity and persistence.

## Methodology

The endpoint workflow focuses on the following areas:

1. **File system examination:** Use MFT metadata and file searches to identify suspicious files and relevant paths, including the downloaded `update.exe.hta`.
2. **Scheduled task analysis:** Review task definitions, triggers, execution context and command lines for unusual or unauthorised persistence.
3. **Registry analysis:** Examine machine and user registry hives for Run keys, application settings and values referenced by suspicious commands.
4. **PowerShell analysis:** Decode and inspect encoded commands, then trace any referenced scripts or registry-stored content.
5. **Startup analysis:** Review common startup locations and persistence entries, distinguishing expected system entries from unusual additions.
6. **USN Journal analysis:** Where the journal data is available, correlate file creation, modification, rename and deletion activity to help reconstruct the sequence of events.

Velociraptor is the intended framework for applying endpoint collection and analysis techniques. A remapped virtual Windows client was created from the extracted triage directory. The client successfully connected to the local Velociraptor server and identified itself as Windows. However, browsing the mapped filesystem did not return the expected directory contents, so artifact collection through that virtual client was not treated as validated evidence.

The investigative workflow and artifact categories are informed by the Blue Cape Security course demonstration. Findings below are limited to artefacts independently inspected from the supplied collection.

## Findings

### Scheduled task: `Updater`

A scheduled task named `Updater` was identified in the extracted Windows task directory.

The task definition records:

- **Author:** `BCS\\alice`
- **Registration time:** `2024-08-30T16:01:14`
- **Trigger:** User logon, recorded at `2024-08-30T16:01:00`
- **Execution context:** Local System, represented by SID `S-1-5-18`
- **Execution:** Hidden PowerShell launched with a non-interactive command.

The task command retrieves a registry value named `debug` from:

```powershell
HKLM:\\Software\\Microsoft\\Network
```

It then attempts to Base64-decode the value, interpret the result as Unicode text and execute it through PowerShell's `IEX` expression.

This is consistent with registry-backed PowerShell execution and warrants further examination of the referenced registry value and associated hive data.

### Registry value validation

The SOFTWARE hive was examined and the `Microsoft\\Network` key was exported for review. The examined key export contained a `Media` subkey, but the expected `debug` value was not present in that export.

The PowerShell command therefore identifies a registry location of interest, but the payload content has not been recovered or independently confirmed from the examined hive. This remains an unresolved item rather than a confirmed payload finding.

### File system artefacts

The extracted collection includes an `$MFT` file, which can support file metadata and timeline analysis. The presence of the file has been confirmed, but detailed MFT parsing and correlation with the suspicious download have not yet been completed.

USN Journal data has not yet been confirmed in the extracted collection. Any conclusions about file deletion or rename activity will require the relevant journal data and supporting analysis.

## Current assessment

The `Updater` scheduled task is a confirmed persistence-related artefact. Its hidden PowerShell command retrieves data from a machine-wide registry location and attempts to execute the decoded content. The task's execution as Local System increases its significance.

The actual registry-stored payload, the relationship between this task and `update.exe.hta`, and the complete sequence of endpoint activity remain under investigation. These points should not be treated as established until corroborated by additional artefacts.

## Limitations

- The Velociraptor virtual client connected successfully, but mapped filesystem browsing did not expose the expected Windows directory contents.
- The task definition and registry export were examined independently of a successful Velociraptor artifact collection.
- The expected `debug` registry value was not found in the SOFTWARE hive export examined so far.
- MFT parsing and USN Journal analysis remain outstanding.
- Course demonstration findings are used as methodological guidance and are not presented as independently reproduced results.

## Evidence handling

Analysis was performed against working copies. Original evidence remains preserved separately. Only sanitised screenshots and relevant investigative notes will be added to this repository; original case files and proprietary evidence are not redistributed.
