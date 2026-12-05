# Evidence Collection

## Objective

This stage documents the evidence available for the CLIENT2 investigation and the collection methods used to gather Windows forensic artefacts. It distinguishes the supplied triage evidence examined in this case from additional Velociraptor and KAPE collection workflows.

## Collection Strategy

Collection should be guided by the investigative questions and the condition of the endpoint. Two common approaches are targeted artefact collection and full acquisition.

Targeted collection gathers selected sources relevant to an investigation, including:

- NTFS Master File Table (`$MFT`)
- Windows Registry hives and keys
- Windows Event Logs
- Amcache
- Other selected Windows artefacts

This reduces unnecessary data transfer and focuses collection on specific investigative questions. The size of a targeted collection depends on the artefacts selected and the endpoint.

A full disk image is appropriate when a complete copy of storage is required for deeper forensic examination. Memory acquisition is a separate process that captures volatile system state, which can be lost when a computer is powered off.

## Live Collection with Velociraptor and KAPE

For a connected endpoint, a Velociraptor agent communicates with the server and allows an administrator to run a hunt or collection.

KAPE can be run through Velociraptor to gather selected Windows artefacts. A collection can use the `BasicCollection` target or a customised set of artefacts, depending on the investigation requirements.

After collection, the analyst can review the number of files gathered, the amount of data returned and the collection logs in the Velociraptor notebook. The resulting archive can then be staged and downloaded from the server.

When extracted, the collection can contain an `uploads/ntfs` directory structure that mirrors the target system's drive. The collected artefacts can then be examined locally with forensic tools.

## Offline Collector

An offline collector is useful when an endpoint cannot connect to the Velociraptor server.

A standalone Windows executable can be built from a server artefact and packaged with KAPE and selected collection targets. The executable is run directly on the endpoint.

Its output can be saved locally as an archive or configured for upload when connectivity is available. The resulting package can then be brought back into Velociraptor for review.

## Choosing a Collection Method

| Method | When it is useful |
|---|---|
| Targeted live collection | The endpoint is online and selected artefacts are required |
| KAPE through Velociraptor | A repeatable set of Windows artefacts needs to be gathered from connected endpoints |
| Offline collector | The endpoint cannot connect to the Velociraptor server |
| Full disk acquisition | A complete copy of storage is required |
| Memory acquisition | Volatile process, network and system state needs to be preserved |

The choice depends on endpoint availability, the evidence required and the scope of the investigation. Targeted collection is useful for triage and investigations across multiple systems, while full disk acquisition is appropriate when a complete forensic image is necessary.

## Artefacts Relevant to This Case

The supplied case materials include a triage archive, memory image, page file, packet capture and Splunk event export. The endpoint artefacts available in the triage are used to examine file activity, persistence and execution.

Relevant artefact types include:

- **MFT:** Helps identify files and review metadata, including suspicious files in user directories.
- **Registry:** Provides information about startup entries, configuration and values referenced by suspicious commands.
- **Scheduled tasks:** Shows commands configured to run automatically.
- **Windows Event Logs:** Can provide records of process, logon and system activity.
- **USN Journal:** Records file system changes, including file creation and deletion activity.
- **Amcache:** Can provide supporting information about program execution and application presence.

The presence of an artefact type in a collection does not by itself establish that it contains evidence of malicious activity. Each result must be examined and correlated with other sources.

## Evidence Handling

The supplied evidence was downloaded into the Kali environment and stored under `Case_Files/Original_Evidence/`. Working copies and extracted files were kept separately under `Case_Files/Working_Copies/`, with analysis output stored outside the original evidence directory.

The triage archive contents were inspected before extraction. A working copy of the PCAP was created, and its SHA256 checksum was compared with the original to verify that the copy matched. Original evidence remains unchanged.

The original case files, memory image, page file, packet capture and sensitive exports are not committed to this repository. Only sanitised screenshots, relevant findings and investigation notes are published.

## Collection Performed and Methods Reviewed

The supplied triage archive is the source of the endpoint artefacts examined in this case. Velociraptor was opened in the Kali environment and the remapped client connected to the local server, but its filesystem view did not expose the expected endpoint contents. A successful new live collection from CLIENT2 was therefore not established.

The Velociraptor and KAPE workflows, including targeted live collection and the standalone offline collector, are documented as collection methods. They are not presented as additional acquisitions performed against CLIENT2.

## Assessment

Targeted collection through Velociraptor and KAPE provides a practical way to gather relevant Windows artefacts without immediately acquiring an entire disk. An offline collector provides an alternative when a live connection is not possible. Memory acquisition preserves volatile evidence that a disk or triage collection may not contain.

For this case, the supplied triage archive and other provided evidence remain the basis of the endpoint examination. The collection methods described here explain how comparable artefacts can be gathered from connected or offline systems, while keeping the distinction between supplied evidence and new collection activity clear.
