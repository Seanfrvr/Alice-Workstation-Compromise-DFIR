# Evidence Collection

## Objective

Document the evidence supplied for the CLIENT2 investigation, how working copies were prepared, and the controls used to keep original case material separate from analysis.

## Evidence received

The supplied evidence retained under `~/DFIR/Case_Files/Original_Evidence` consists of:

| Evidence | Size (bytes) | Purpose |
|---|---:|---|
| `Triage.7z` | 37,317,772 | Windows endpoint artefacts |
| `Splunk_logs_export.csv` | 9,845,753 | SIEM investigation and host event review |
| `traffic.pcapng` | 55,866,516 | Network traffic examination |
| `memdump.mem` | 2,147,483,648 | Memory analysis |
| `pagefile.sys` | 1,446,547,456 | Supporting memory and execution artefact analysis |

The endpoint triage archive contains Windows filesystem metadata, registry hives, scheduled task definitions and Windows Event Logs.

## Triage archive preparation

The original `Triage.7z` archive was retained in the original evidence directory. Its integrity was tested with 7-Zip and the test completed with **Everything is Ok**. The archive was then extracted into a separate working directory for examination.

The extracted Windows collection includes the Master File Table (`$MFT`), machine and user registry hives, Windows Event Logs and scheduled task definitions. Analysis was performed against the extracted working copy rather than modifying the original archive.

## Integrity verification

A SHA-256 manifest was generated for all five original evidence files and checked with `sha256sum -c`. All five checks returned **OK**.

| Original evidence | SHA-256 |
|---|---|
| `memdump.mem` | `f52d01cfa6451af0f2153f026ddf7c192e863c1fdacee73e8aa76d11b5e8101f` |
| `pagefile.sys` | `aaa936d2b4b48adc2f51db02ee236f91499bc5a46ab3b66dd610f6c9ceedded0` |
| `Splunk_logs_export.csv` | `c2f0c692ac62733d5d9645f91d29d03a290646de0525e66f9821f82cd41ad1e0` |
| `traffic.pcapng` | `6e72d86979b35a23c5fde41414c8f82e890087a9e76e6e992d1f8a04aa5e27a4` |
| `Triage.7z` | `b308f3194ffe16590f088c6e3a223331d07729e3c3cc3635c7f885249975be2c` |

Two separate analysis copies were also compared against their extracted source files. Both pairs returned identical SHA-256 values:

| Artefact | SHA-256 | Result |
|---|---|---|
| Windows `SOFTWARE` hive | `9978b2226ae294c8da27b5abf94d783f0ab4e01085f25913ca35982fe743f4bc` | Match |
| `Updater` scheduled task | `b8b4bdfdb0ab15aef6dd38346913ca375981e052343a7e74ede9cfc2e09336fa` | Match |

The verification records are stored locally in `Case_Files/Hashes/original-evidence-sha256.txt` and `Case_Files/Hashes/working-copy-verification.txt`. These local manifests are not committed with the raw evidence.

## Collection strategy

Collection scope should be driven by the investigative question and the evidence required to answer it. Relevant Windows sources for this case include:

- **NTFS metadata:** The Master File Table (`$MFT`) can provide file records, paths and timestamp information for filesystem analysis.
- **Windows Registry:** Machine and user hives can contain configuration, execution and persistence artefacts.
- **Windows Event Logs:** Security, System, PowerShell, Sysmon and Task Scheduler logs can help establish system and user activity.
- **Amcache:** Where available, this artefact can provide additional information relevant to application execution and inventory.

Targeted collection of relevant artefacts can reduce acquisition time and data volume compared with collecting an entire disk. Full disk imaging remains useful when a complete bit-for-bit acquisition is required, but it has different storage, time and acquisition requirements. The appropriate approach depends on the investigation, system state and evidence preservation requirements.

## Collection tooling

Velociraptor supports centrally managed collection from connected endpoints through its agent and artifact framework. It can also be used to prepare standalone offline collectors for systems that cannot be reached over the network.

KAPE (Kroll Artifact Parser and Extractor) can collect and process selected Windows forensic artefacts. It can be incorporated into a collection workflow managed through Velociraptor. Live collection is useful during incident response when systems are running and reachable. Offline collection provides an alternative when network access is unavailable or unsuitable.

These are collection capabilities relevant to the case methodology. They are not presented as completed acquisition steps in this investigation unless supported by recorded results.

## Collection approach and limitations

The endpoint data examined in this case was supplied as a triage archive. It was not acquired by running a live collection against CLIENT2 during this investigation.

Velociraptor was configured in the analysis environment and a remapped client connected to the local server. However, the mapped filesystem did not expose the expected directory contents, and a successful artifact collection from that client was not established.

A KAPE collection, Velociraptor live hunt and standalone offline collector were not executed. The supplied triage archive remains the source of the endpoint artefacts examined so far.

## Evidence preservation

- Keep supplied originals separate from extracted or modified working copies.
- Perform analysis against working copies.
- Record hashes and verification results when evidence is copied or prepared.
- Preserve command output and relevant collection notes.
- Review and sanitise screenshots before publication.
- Do not commit original archives, memory images, pagefiles, disk images, raw packet captures or sensitive exports to this repository.

## Completion

The supplied evidence has been inventoried, the five original evidence files have passed SHA-256 verification, the triage archive has passed its integrity test, and the two documented analysis copies have been verified against their extracted source files.

This stage is complete for the evidence handling and integrity work performed with the supplied case materials. It does not imply that live endpoint acquisition, KAPE collection or additional forensic analysis has been completed. Those activities are outside the work documented in this stage.
