# Alice Workstation Compromise: DFIR Investigation

A structured Digital Forensics and Incident Response investigation of a simulated enterprise workstation compromise from the Blue Cape Security DFIR Foundations and Techniques course.

The investigation follows one incident across network traffic, SIEM records, endpoint evidence, memory, disk artefacts and timeline reconstruction. Each section will document the investigative process, relevant findings and supporting screenshots.

> **Case context:** This is a simulated training scenario. The investigation is limited to the evidence and environment provided for the course. No real organisation or user is being investigated.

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

The course scenario provides or references the following evidence sources:

- Network packet capture (PCAP)
- Splunk event data and Windows event log export
- Endpoint investigation and collection results
- Memory image and `pagefile.sys`
- Disk triage collection

Evidence will be examined using working copies. Original evidence will be preserved separately, and hashes will be recorded where appropriate.

**Evidence handling:** Raw course evidence, memory images, pagefiles, disk images, packet captures and sensitive exports will not be committed to this repository. Screenshots and extracted artefacts will be reviewed and sanitised before documentation.

## Investigation workflow

The repository follows the investigation sequence used in the course.

| Stage | Focus | Status |
|---|---|---|
| [Case overview](00-case-overview/) | Scenario, scope and objectives | In progress |
| [Environment setup](01-environment-setup/) | DFIR workstation and case workspace | Not started |
| [PCAP analysis](02-pcap-analysis/) | Network traffic and suspicious communications | Not started |
| [SIEM investigation](03-siem-investigation/) | Splunk events and host activity | Not started |
| [Endpoint investigation](04-endpoint-investigation/) | EDR and Velociraptor evidence | Not started |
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

The repository is intended for educational and professional portfolio purposes. The underlying case scenario and evidence materials remain subject to their respective owners' usage and distribution terms. Original case files and proprietary training materials are not redistributed through this repository.

## Acknowledgement

The case scenario and evidence materials used in this investigation were provided by Blue Cape Security as part of its DFIR training programme.

The investigation activities, technical analysis, findings, documentation and reporting presented here reflect my work.
