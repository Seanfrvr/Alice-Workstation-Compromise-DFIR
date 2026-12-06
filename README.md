# Alice Workstation Compromise: DFIR Investigation

A structured Digital Forensics and Incident Response investigation of a simulated enterprise workstation compromise.

The investigation follows one incident across network traffic, SIEM records, endpoint artefacts, memory, disk evidence and timeline reconstruction. Each stage records the examination performed, relevant findings, supporting evidence and any limitations.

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

The investigation aims to establish what the file did, whether the workstation was compromised, which indicators of compromise can be identified, what activity occurred on the endpoint, and whether evidence of data exfiltration exists.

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

The case materials include:

- Network packet capture (PCAP)
- Splunk event data and Windows event log export
- Windows endpoint triage collection
- Memory image and `pagefile.sys`

Evidence is examined using working copies where possible. Original supplied materials are kept separate from analysis copies. Hashes are recorded when calculated and verified.

**Evidence handling:** Original evidence files, memory images, pagefiles, disk images, packet captures and sensitive exports are not committed to this repository. Only sanitised screenshots, relevant extracted findings and investigation notes are published.

## Investigation workflow

| Stage | Focus | Status |
|---|---|---|
| [Case overview](00-case-overview/) | Scenario, scope and objectives | Complete |
| [Environment setup](01-environment-setup/) | DFIR workstation and case workspace | Complete |
| [PCAP analysis](02-pcap-analysis/) | Network traffic and suspicious communications | Complete |
| [SIEM investigation](03-siem-investigation/) | Splunk events and host activity | Complete |
| [Endpoint investigation](04-endpoint-investigation/) | Windows endpoint artefacts and execution activity | Complete |
| [Evidence collection](05-evidence-collection/) | Evidence handling, collection methods and integrity | Complete |
| [Memory forensics](06-memory-forensics/) | Memory image and pagefile analysis | Complete |
| [Disk forensics](07-disk-forensics/) | Filesystem and disk artefact analysis | Complete |
| [Timeline analysis](08-timeline-analysis/) | Correlation and event reconstruction | Complete |
| [Final report](09-final-report/) | Findings, impact and conclusions | Complete |

All investigation stages have been documented. Timeline reconstruction was completed using manual correlation after Timesketch indexing did not complete successfully. The final report consolidates the findings and limitations from the investigation.

## Tools

Tools are documented in the relevant investigation stages alongside their purpose and the analysis performed.

## Reporting approach

Each stage records the evidence examined, investigative method, relevant observations, findings and limitations. Screenshots are included where they add value, but conclusions are based on the underlying evidence rather than the presence of screenshots.

The final report distinguishes confirmed findings from assumptions and unresolved questions. Conclusions are supported by evidence collected and examined during the case. The report does not claim successful data exfiltration where the available evidence does not establish it.

## Disclaimer

This repository documents a Digital Forensics and Incident Response investigation conducted in a controlled environment. It presents the investigative methodology, technical analysis, findings, incident reconstruction and reporting developed throughout the investigation.

The repository is intended for educational and professional portfolio purposes. The underlying case scenario and evidence materials remain subject to their respective owners' usage and distribution terms. Original case files and proprietary materials are not redistributed through this repository.

## Acknowledgement

The case scenario and evidence materials used in this investigation were provided by [Blue Cape Security](https://bluecapesecurity.com/). Thanks to their team for making the learning resources and practical investigation scenario available.
