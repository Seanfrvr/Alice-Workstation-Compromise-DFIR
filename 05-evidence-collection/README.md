# Evidence Collection

## Objective

This stage covers the evidence collection methods demonstrated in Blue Cape Security Lab 5.4. The walkthrough focuses on choosing the right collection method for an investigation and using Velociraptor with KAPE to gather Windows forensic artefacts from connected or offline endpoints.

## Collection Strategy

The instructor compared targeted artefact collection with full disk and memory acquisition.

Targeted collection gathers selected forensic sources that are relevant to the investigation. Examples include:

- NTFS Master File Table (`$MFT`)
- Windows Registry hives and keys
- Windows Event Logs
- Amcache
- Other selected Windows artefacts

This approach can reduce the amount of data transferred and gives the investigator relevant material for specific questions. The instructor noted that even a targeted collection from one endpoint can reach approximately 500 MB, which makes selecting the required artefacts important when collecting from multiple systems.

A full disk image is more appropriate when a complete acquisition is required for deeper forensic examination. It requires more storage and time than a targeted collection.

## Live Collection with Velociraptor and KAPE

The first method demonstrated was live remote collection through Velociraptor.

A Velociraptor agent connects to the server, allowing an administrator to run a hunt or collection against the endpoint. The instructor demonstrated using KAPE through Velociraptor to collect selected Windows artefacts.

The collection can use the `BasicCollection` target or a customised set of artefacts, depending on the investigation requirements.

After the collection runs, the analyst can review information such as the number of files collected, the amount of data returned and the collection logs in the Velociraptor notebook. The resulting archive can then be staged and downloaded from the server.

When extracted, the collection contains an `uploads/ntfs` directory structure that mirrors the target system's drive. This allows the collected artefacts to be examined locally with forensic tools.

## Offline Collector

The second method was an offline collector for endpoints that cannot connect to the Velociraptor server.

The instructor demonstrated using a server artefact in Velociraptor to build a standalone Windows executable collector. KAPE and selected artefact targets can be packaged into the collector.

The executable can be run directly on the endpoint. Its output can be saved locally as a collection archive or configured for upload when connectivity is available. The resulting package can then be brought back into Velociraptor for review.

This approach is useful when an endpoint is offline, unreachable or unable to maintain a live connection to the Velociraptor server.

## Choosing a Collection Method

The collection method depends on the state of the endpoint and the investigation objective.

| Method | When it is useful |
|---|---|
| Targeted live collection | The endpoint is online and selected artefacts are required |
| KAPE collection through Velociraptor | A repeatable set of Windows artefacts needs to be gathered from one or more connected endpoints |
| Offline collector | The endpoint cannot connect to the Velociraptor server |
| Full disk acquisition | A complete copy of the storage device is required for deeper examination |

The instructor recommended targeted collection for efficient triage and broader investigations, while reserving full disk acquisition for cases where a complete forensic image is needed.

## Relevance to This Investigation

The endpoint evidence supplied for this case includes the MFT, registry hives, scheduled task definitions and Windows Event Logs. These artefacts support the investigation of file activity, persistence and execution.

The findings from the endpoint investigation also show why these sources matter. The MFT can help locate suspicious files, scheduled task definitions can reveal automatic execution, registry data can expose stored command content and the USN Journal can provide a record of file system changes.

The instructor's collection demonstration explains how these artefacts can be gathered in a structured way for later analysis. Lab 5.4 is a collection workflow demonstration and does not introduce additional compromise indicators or new case specific findings.

## Evidence Handling

The supplied case evidence was kept in an original evidence directory, with separate working copies used for extraction and analysis. The original triage archive was tested before extraction, and SHA256 checks were used to verify the supplied evidence and selected analysis copies.

The collection methods described in this section are based on the instructor's Velociraptor and KAPE demonstration. A new live KAPE collection or standalone offline collector was not run against CLIENT2 as part of this case work.

## Assessment

Targeted collection through Velociraptor and KAPE provides a practical way to gather relevant Windows artefacts without immediately acquiring an entire disk. The offline collector provides an alternative when a live connection is not possible.

The collection approach should be selected according to the endpoint's availability, the evidence required and the scope of the investigation. The supplied triage archive provides the endpoint artefacts used in this case, while the walkthrough demonstrates additional ways those artefacts can be collected in an operational investigation.

## Reference

Blue Cape Security, Lab 5.4 Data Collection Techniques with Velociraptor.
