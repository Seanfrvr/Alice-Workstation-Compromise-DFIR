# Environment Setup

## Purpose

Document the forensic workstation, case workspace, evidence preservation process and tools used to conduct the investigation.

## Host and virtual machine

| Component | Configuration |
|---|---|
| Host system | MacBook Pro Retina, Late 2013 |
| Host memory | 8 GB RAM |
| Host operating system | macOS 11.7.11 |
| Virtualisation platform | Oracle VirtualBox 6.1.46 |
| Analysis environment | Kali Linux virtual machine |
| VM memory | 2 GB RAM at the time of setup |
| VM storage | 79 GB filesystem |

The Kali virtual machine is used as the working environment for forensic examination. Resource allocation may affect the performance of memory and disk analysis.

## Case workspace

The case workspace is organised as follows:

```text
~/DFIR/
├── Analysis/
│   ├── Event_Logs/
│   ├── Memory/
│   ├── Network/
│   ├── Timeline/
│   └── Windows_Artifacts/
├── Case_Files/
│   ├── Hashes/
│   ├── Original_Evidence/
│   └── Working_Copies/
└── Reports/
```

Original evidence is stored separately from working copies. Analysis output and reports are kept outside the original evidence directory.

## Evidence handling and integrity

The supplied evidence was downloaded into the Kali environment and placed in `Case_Files/Original_Evidence/`.

SHA-256 checksums were generated for the original evidence and saved in a local manifest under `Case_Files/Hashes/`. The manifest and original evidence are retained locally and are not included in this repository.

A working copy of the network packet capture was created in `Case_Files/Working_Copies/`. Its SHA-256 checksum was calculated and matched against the corresponding original file.

This confirms that the working copy matched the downloaded original at the time of verification. It does not independently establish the authenticity of the source file before download.

Original evidence is preserved and will not be directly analysed or modified. Further evidence will be copied to the working directory before examination.

## Tools

Wireshark is the selected graphical tool for packet capture inspection. Tool versions and additional utilities will be recorded when verified and used during the relevant analysis stage.

## Security and handling considerations

- Original case evidence and the local checksum manifest are not committed to this repository.
- Credentials, tokens and private configuration are excluded from documentation.
- Screenshots, extracted artefacts and investigation output will be reviewed before publication.
- Only sanitised methodology, observations and findings permitted by the evidence provider's terms will be documented publicly.

## Setup status

The Kali analysis environment, case directory structure, evidence storage and initial integrity checks are in place. The working PCAP copy has been verified and is ready for network analysis.
