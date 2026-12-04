# Evidence Collection

## Objective

Document the evidence supplied for the CLIENT2 investigation, how working copies were prepared, and the controls used to keep original case material separate from analysis.

## Evidence received

The case materials used across the investigation include:

| Evidence | Purpose |
|---|---|
| `traffic.pcapng` | Network traffic examination |
| Splunk event export | SIEM investigation and host event review |
| `Triage.7z` | Windows endpoint artefacts |
| `memdump.mem` | Memory analysis |
| `pagefile.sys` | Supporting memory and execution artefact analysis |

The endpoint triage archive contains Windows filesystem metadata, registry hives, scheduled task definitions and Windows Event Logs.

## Triage archive preparation

The original `Triage.7z` archive was retained in the original evidence directory. A separate working copy was extracted for examination.

The extraction completed successfully and produced:

- **190 directories**
- **634 files**
- **622,283,499 bytes** of extracted data

The extracted Windows collection was stored under the case working directory. Examination was performed against this extracted copy rather than modifying the original archive.

## Integrity checks

Integrity checks were performed on working evidence where applicable. The SHA-256 hash of the extracted scheduled task file was recorded during endpoint examination:

```text
b8b4bdfdb0ab15aef6dd38346913ca375981e052343a7e74ede9cfc2e09336fa
```

The PCAP working copy was also checked against its source copy. Hash values should be retained with the case notes or evidence manifest so that the comparison can be repeated.

A complete evidence manifest, including source path, working-copy path, file size, hash and verification result for every item, remains to be consolidated.

## Collection strategy

Collection scope should be driven by the investigative question and the evidence required to answer it. For this case, relevant Windows sources include:

- **NTFS metadata:** The Master File Table (`$MFT`) can provide file records, paths and timestamp information for filesystem analysis.
- **Windows Registry:** Machine and user hives can contain configuration, execution and persistence artefacts.
- **Windows Event Logs:** Security, System, PowerShell, Sysmon and Task Scheduler logs can help establish system and user activity.
- **Amcache:** Where available, this artefact can provide additional information relevant to application execution and inventory.

Targeted collection of relevant artefacts can reduce acquisition time and data volume compared with collecting an entire disk. Full disk imaging remains useful when a complete bit-for-bit acquisition is required, but it has different storage, time and acquisition requirements. The appropriate approach depends on the investigation, system state and evidence preservation requirements.

## Collection tooling

Velociraptor supports centrally managed collection from connected endpoints through its agent and artifact framework. It can also be used to prepare standalone offline collectors for systems that cannot be reached over the network.

KAPE (Kroll Artifact Parser and Extractor) is used to collect and process selected Windows forensic artefacts. It can be incorporated into a collection workflow managed through Velociraptor. This provides a way to gather defined artefact sets from remote systems and consolidate the resulting collection for later examination.

Live collection is useful during incident response when systems are running and reachable. Offline collection provides an alternative when network access is unavailable or unsuitable. In either case, collection scope, output size, timestamps, hashes and handling of the resulting data need to be recorded.

These are collection capabilities relevant to the case methodology. They are not presented as completed acquisition steps in this investigation unless supported by recorded results.

## Collection approach and limitations

The endpoint data examined in this case was supplied as a triage archive. It was not acquired by running a live collection against CLIENT2 during this investigation.

Velociraptor was configured in the analysis environment and a remapped client connected to the local server. However, the mapped filesystem did not expose the expected directory contents, and a successful artifact collection from that client was not established.

A KAPE collection, Velociraptor live hunt and standalone offline collector were not executed as part of the evidence preparation documented above. The supplied triage archive remains the source of the endpoint artefacts examined so far.

## Evidence preservation

- Keep supplied originals separate from extracted or modified working copies.
- Perform analysis against working copies.
- Record hashes and verification results when evidence is copied or prepared.
- Preserve command output and relevant collection notes.
- Review and sanitise screenshots before publication.
- Do not commit original archives, memory images, pagefiles, disk images, raw packet captures or sensitive exports to this repository.

## Outstanding work

- Consolidate a complete evidence manifest for all supplied evidence.
- Record source and working-copy paths, file sizes and SHA-256 values.
- Confirm and document hash comparisons for each copied item.
- Record any additional collection activity if it is performed later.
