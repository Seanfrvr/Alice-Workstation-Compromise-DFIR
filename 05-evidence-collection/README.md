# Evidence Collection

## Objective

This stage covers the use of Velociraptor and KAPE to collect Windows forensic artefacts from connected or offline endpoints.

## Collection Strategy

Two broad approaches are targeted artefact collection and full disk or memory acquisition.

Targeted collection gathers selected sources relevant to the investigation, including:

- NTFS Master File Table (`$MFT`)
- Windows Registry hives and keys
- Windows Event Logs
- Amcache
- Other selected Windows artefacts

This reduces unnecessary data transfer and focuses collection on specific investigative questions. Even a targeted collection from one endpoint can reach approximately 500 MB, so the selected artefacts should match the investigation scope.

A full disk image is more suitable when a complete acquisition is required for deeper forensic examination. It requires more storage and time than targeted collection.

## Live Collection with Velociraptor and KAPE

For a connected endpoint, a Velociraptor agent communicates with the server and allows an administrator to run a hunt or collection.

KAPE can be run through Velociraptor to gather selected Windows artefacts. The collection can use the `BasicCollection` target or a customised set of artefacts, depending on the investigation requirements.

After collection, the analyst can review the number of files gathered, the amount of data returned and the collection logs in the Velociraptor notebook. The resulting archive can then be staged and downloaded from the server.

When extracted, the collection contains an `uploads/ntfs` directory structure that mirrors the target system's drive. The artefacts can then be examined locally with forensic tools.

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
| Full disk acquisition | A complete copy of the storage device is required |

The choice depends on endpoint availability, the evidence required and the scope of the investigation. Targeted collection is useful for triage and investigations across multiple systems, while full disk acquisition is appropriate when a complete forensic image is necessary.

## Relevance to This Investigation

The supplied case evidence includes the MFT, registry hives, scheduled task definitions and Windows Event Logs. These sources support examination of file activity, persistence and execution.

MFT data can help locate files, scheduled task definitions can reveal automatic execution, registry data can expose stored command content and the USN Journal can provide a record of file system changes.

## Evidence Handling

The supplied case evidence was kept in an original evidence directory, with separate working copies used for extraction and analysis. The original triage archive was tested before extraction, and SHA256 checks were used to verify the supplied evidence and selected analysis copies.

The collection methods described here were not run as a new live KAPE collection against CLIENT2. The supplied triage archive remains the source of the endpoint artefacts used in this case.

## Assessment

Targeted collection through Velociraptor and KAPE provides a practical way to gather relevant Windows artefacts without immediately acquiring an entire disk. An offline collector provides an alternative when a live connection is not possible.

The collection method should match the endpoint's availability and the investigation requirements. The supplied triage archive provides the endpoint artefacts examined in this case, while the Velociraptor and KAPE workflow describes how similar evidence can be acquired in a live or offline environment.
