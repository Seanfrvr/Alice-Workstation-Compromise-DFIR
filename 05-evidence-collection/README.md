# Evidence Collection

## Evidence received

The case was supplied with five evidence files. I stored the originals in `~/DFIR/Case_Files/Original_Evidence` and used separate working directories for extraction and analysis.

| File | Size | Use in the investigation |
|---|---:|---|
| `Triage.7z` | 37.3 MB | Windows endpoint artefacts |
| `Splunk_logs_export.csv` | 9.8 MB | SIEM and host event review |
| `traffic.pcapng` | 55.9 MB | Network traffic analysis |
| `memdump.mem` | 2.0 GB | Memory forensics |
| `pagefile.sys` | 1.4 GB | Supporting memory analysis |

## Preparing the triage data

I tested the supplied `Triage.7z` archive with 7 Zip before extracting it. The integrity test completed successfully. I extracted the contents to a separate working directory and used that copy for endpoint examination.

The extracted collection contains the Windows Master File Table (`$MFT`), registry hives, scheduled task definitions and Windows Event Logs. The original archive was left in the evidence directory.

## Integrity checks

I generated a SHA256 manifest for the five original evidence files and verified it with `sha256sum -c`. All five files returned `OK`.

I also compared two files copied for closer examination with their extracted source files. The SOFTWARE registry hive and the `Updater` scheduled task returned matching SHA256 hashes. This confirms that those analysis copies were identical to the files they came from.

The hash manifests are kept locally in `Case_Files/Hashes`. They are not published with the case evidence.

## Collection considerations

The supplied triage archive provided the endpoint artefacts for this investigation. The main sources of interest are the MFT, registry hives, Windows Event Logs and scheduled task definitions. These can help establish file activity, application execution, persistence and system events.

Targeted collection is useful when the investigation has specific questions and does not require a full disk image. A full disk image may be appropriate when a complete acquisition is needed, but it requires more storage and time.

Velociraptor can be used to collect artefacts from connected endpoints and to prepare offline collectors. KAPE can gather selected Windows artefacts for later examination. These tools are relevant to the collection approach, but describing their capabilities does not mean they were used to acquire this case evidence.

## What I attempted

I configured Velociraptor in the analysis environment and connected a remapped client to the local server. The client appeared in the interface, but the mapped filesystem did not expose the expected directory contents. I could not confirm a successful artifact collection.

The endpoint evidence examined so far therefore comes from the supplied triage archive. I did not perform a live collection from CLIENT2, run a KAPE collection or execute a standalone offline collector.

## Handling notes

The supplied originals remain separate from the extracted data and analysis copies. The archive passed its integrity test, all five original files passed SHA256 verification, and the two copies checked during endpoint analysis matched their extracted sources.

Original archives, memory images, pagefiles, packet captures and raw evidence exports are not included in this repository. The repository contains investigation notes and sanitised supporting material only.

## Status

Evidence inventory, archive testing, extraction and the integrity checks described above are complete. This records the handling of the evidence supplied for the case. It does not mean that every possible artefact has been collected or that the endpoint investigation itself is complete.
