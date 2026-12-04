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

## Collection approach and limitations

The endpoint data examined in this case was supplied as a triage archive. It was not acquired by running a live collection against CLIENT2 during this investigation.

Velociraptor was configured in the analysis environment and a remapped client connected to the local server. However, the mapped filesystem did not expose the expected directory contents, and a successful artifact collection from that client was not established.

Live agent collection, offline collector generation and KAPE-based collection are relevant Windows forensic collection approaches, but they are not recorded here as completed actions because they were not performed as part of the evidence preparation documented above.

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
