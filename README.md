# Alice Workstation Compromise: DFIR Investigation

A structured Digital Forensics and Incident Response investigation of a simulated enterprise workstation compromise.

The investigation follows one incident across network traffic, SIEM records, endpoint evidence, memory, disk artefacts and timeline reconstruction. Each section documents the investigative process, relevant findings and supporting screenshots.

> **Case context:** This is a simulated scenario. The investigation is limited to the evidence and environment provided for the case. No real organisation or user is being investigated.

## Case overview

The Security Operations Centre detected that user Alice downloaded a suspicious file to workstation CLIENT2.

| Case detail | Value |
|---|---|
| Incident date | 30 August 2024 |
| SOC detection time | 22:56:20 UTC |
| Investigation start time | 22:50:27 UTC |
| Workstation | CLIENT2 |
| Internal IP | 192.168.0.104 |
| User | alice |
| Suspicious resource | `hxxp://w1ndowsupdate[.]com:8000/update.exe.hta` |

The investigation aims to establish what the file did, whether the workstation was compromised, what indicators of compromise can be identified, what activity occurred on the endpoint, and whether evidence of data exfiltration exists.

## Investigation objectives

1. Determine the nature and behaviour of the suspicious file.
2. Identify relevant network and host-based indicators of compromise.
3. Reconstruct activity on CLIENT2 using available forensic evidence.
4. Correlate network traffic, SIEM events, endpoint artefacts, memory and disk evidence.
5. Assess whether data was accessed, staged or exfiltrated.
6. Produce a findings-based incident report supported by evidence.

## Scope

The investigation is restricted to:

- **Endpoint:** CLIENT2
- **Internal address:** `192.168.0.104`
- **User account:** `alice`
- **Time range:** 30 August 2024, 22:50:27 UTC onwards

Other infrastructure addresses may appear in the evidence and will be documented only where relevant to the investigation.

## Evidence sources

The investigation uses the following evidence sources:

- Network packet capture (PCAP)
- Splunk event data and Windows event log export
- Endpoint investigation and collection results
- Memory image and `pagefile.sys`
- Disk triage collection

Evidence will be examined using working copies. Original evidence will be preserved separately, and hashes will be recorded where appropriate.

**Evidence handling:** Original evidence files, memory images, pagefiles, disk images, packet captures and sensitive exports will not be committed to this repository. Screenshots and extracted artefacts will be reviewed and sanitised before documentation.

## Investigation workflow

The repository is organised into the following investigation stages.

| Stage | Focus | Status |
|---|---|---|
| [Case overview](00-case-overview/) | Scenario, scope and objectives | Complete |
| [Environment setup](01-environment-setup/) | DFIR workstation and case workspace | Complete |
| [PCAP analysis](02-pcap-analysis/) | Network traffic and suspicious communications | Complete |
| [SIEM investigation](03-siem-investigation/) | Splunk events and host activity | Complete |
| [Endpoint investigation](04-endpoint-investigation/) | Endpoint artefacts and Velociraptor methodology | In progress |
| [Evidence collection](05-evidence-collection/) | Collection process, integrity and handling | Not started |
| [Memory forensics](06-memory-forensics/) | Memory image and pagefile analysis | Not started |
| [Disk forensics](07-disk-forensics/) | Filesystem and disk artefact analysis | Not started |
| [Timeline analysis](08-timeline-analysis/) | Correlation and event reconstruction | Not started |
| [Final report](09-final-report/) | Findings, impact and conclusions | Not started |

Stages will be updated as the investigation is completed. No findings or conclusions are assumed in advance.

## Tools

Tools will be recorded as they are used during the investigation. The documentation will identify the purpose of each tool and the relevant commands or analysis techniques.

## Reporting approach

Each investigation stage will record:

- Objective and investigative questions
- Evidence examined
- Tools and methods used
- Relevant commands or queries
- Observations and supporting screenshots
- Findings, limitations and follow-up questions

The final report will distinguish confirmed findings from assumptions and unresolved questions. Conclusions will be supported by the evidence collected during the case.

## Disclaimer

This repository documents a Digital Forensics and Incident Response investigation conducted in a controlled environment. It presents the investigative methodology, technical analysis, findings, incident reconstruction and reporting developed throughout the investigation.

The repository is intended for educational and professional portfolio purposes. The underlying case scenario and evidence materials remain subject to their respective owners' usage and distribution terms. Original case files and proprietary materials are not redistributed through this repository.

## Acknowledgement

The case scenario and evidence materials used in this investigation were provided by [Blue Cape Security](https://bluecapesecurity.com/). Special thanks to their team for making the learning resources and practical investigation scenario available.
