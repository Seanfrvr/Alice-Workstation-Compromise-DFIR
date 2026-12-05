# Memory Forensics

## Objective

Examine the captured memory image from CLIENT2 to identify evidence of malicious execution, process activity, persistence mechanisms and network communications associated with the workstation compromise.

The investigation used Volatility 3 to examine structured Windows memory artefacts, followed by raw memory string analysis to identify residual command, configuration and network data.

## Environment and Tools

| Component | Details |
|---|---|
| Host | CLIENT2 |
| User | alice |
| Internal IP | `192.168.0.104` |
| Operating System | Windows Server 2019 |
| OS Build | 17763 |
| Architecture | 64-bit |
| Memory Forensics | Volatility 3 Framework 2.28.2 |
| Additional Analysis | Linux `strings`, `grep` |

## Evidence Integrity

SHA256 hashes were generated for the original memory image and pagefile before analysis.

| Evidence | SHA256 |
|---|---|
| `memdump.mem` | `f52d01cfa6451af0f2153f026ddf7c192e863c1fdacee73e8aa76d11b5e8101f` |
| `pagefile.sys` | `aaa936d2b4b48adc2f51db02ee236f91499bc5a46ab3b66dd610f6c9ceedded0` |

The original evidence was retained separately from the analysis output. Memory and pagefile images were not committed to this repository.

## Analysis

### 1. Memory Image Identification

**Plugin:** `windows.info`

The memory image was successfully parsed using Volatility 3. Recovered system information identified:

- Windows Server operating system.
- Windows build 17763.
- 64-bit architecture.
- AMD64 machine type.
- One logical processor.
- System time reported by the memory image: `2024-08-30 23:22:50 UTC`.

This established the operating system context and provided a reference point for interpreting process and network artefacts.

![Memory image identification and evidence hashes](screenshots/01-memory-image-system-identification.png)

### 2. Process Analysis

**Plugins:** `windows.pstree` and `windows.psscan`

The process tree was examined to understand process relationships, execution times and activity present in the captured memory.

The reconstructed process tree contained standard Windows processes, including `services.exe`, `svchost.exe`, `lsass.exe`, `winlogon.exe` and `explorer.exe`.

Additional processes of interest included:

| Process | PID | Observation |
|---|---:|---|
| `explorer.exe` | 2788 | Interactive user session process |
| `firefox.exe` | 4588 | Browser process with multiple child processes |
| `splunkd.exe` | 2116 | Splunk Universal Forwarder service |
| `Sysmon64.exe` | 2152 | Sysmon process |
| `FTK Imager.exe` | 2840 | Present in memory during the captured system state |
| `rdrleakdiag.exe` | 2496 | Recovered under `taskhostw.exe` |

The process scan also recovered exited processes, including `userinit.exe`, an earlier Firefox process, Firefox's `updater.exe` and an `msiexec.exe` child process.

The Firefox child processes were consistent with its multi-process architecture. The recovered Firefox `updater.exe` was associated with the Firefox process tree and was not treated as the separate persistence mechanism identified later in the investigation.

No clearly malicious process name was identified in the reconstructed process tree. The absence of a visible PowerShell process in this output does not establish that PowerShell was never executed.

![Volatility process tree](screenshots/02-memory%20process%20tree.png)

### 3. Command-Line Analysis

**Plugin:** `windows.cmdline`

Command-line artefacts were examined to identify process execution arguments and potentially suspicious command activity.

The output included:

- Splunk Universal Forwarder running as a service.
- Sysmon executable path.
- Standard Windows service command lines.
- Firefox processes and associated browser activity.
- FTK Imager executable path.

No suspicious PowerShell command line was recovered from the structured command-line output.

The filtered command-line review helped isolate relevant process entries from the larger output. The screenshots show the structured results and the subsequent filtered views used during review.

![Structured process command-line analysis](screenshots/03-memory-command-line-analysis.png)

![Filtered command-line output](screenshots/05-Command%20Line%20Analysis.png)

![Additional process command-line artefacts](screenshots/06-command%20line%20analysis%20p2.png)

Subsequent raw memory string analysis exposed PowerShell execution artefacts that were not apparent in the structured process command-line results. This demonstrated the importance of examining residual memory data rather than relying exclusively on reconstructed process information.

### 4. Network Connection Analysis

**Plugin:** `windows.netscan`

The network scan recovered established TCP connections associated with the workstation.

The local system address was `192.168.0.104`. Recovered connections included external HTTPS destinations, local network services, SMB connections and loopback communications.

One recovered connection involved:

| Source | Destination | Port | State |
|---|---|---:|---|
| `192.168.0.104` | `192.168.0.1` | 9997 | ESTABLISHED |

The destination port is consistent with a Splunk receiving service, although the recovered connection did not provide process attribution.

Most recovered connections did not include a resolved process ID or owner. The results were therefore treated as connection artefacts rather than proof of malicious activity.

The later recovered indicator `3.140.33.120` was not present in the established connections shown by `windows.netscan`.

![Established network connections](screenshots/04-memory-network-connections.png)

### 5. Raw Memory String Analysis

**Method:** Linux `strings` and `grep`

Structured Volatility output did not expose all relevant execution artefacts. The memory image was therefore extracted into a searchable strings file and examined for PowerShell references, encoded commands, registry paths, IP addresses and network request data.

This analysis revealed additional evidence relevant to the compromise.

#### Encoded PowerShell Execution

Recovered strings contained a PowerShell command with the following execution characteristics:

- `-NoP`: No PowerShell profile.
- `-NonI`: Non-interactive execution.
- `-W Hidden`: Hidden window.
- `-enc`: Encoded command argument.

The command line contained a Base64-encoded payload.

This provided evidence of concealed PowerShell command content that was not visible in the structured `windows.cmdline` output.

![Recovered encoded PowerShell command](screenshots/07-Encoded%20PowerShell%20Payload.png)

#### Persistence Mechanism

Further memory strings exposed PowerShell command content referencing the registry path:

`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`

A value named `Updater` was associated with the Windows PowerShell executable.

Additional recovered strings referenced:

`HKCU\Software\Microsoft\Windows\CurrentVersion\Debug`

The recovered command content also referenced listener configuration associated with port `9003`.

These artefacts indicate an attempt to configure registry-based persistence and retain listener configuration. The strings establish the presence of persistence-related command content in memory, but do not independently confirm the final state of the registry hive.

This Run-key artefact is distinct from the `Updater` scheduled task creation command identified in the SIEM investigation. Although both use the name `Updater`, they represent different persistence mechanisms: a current-user registry Run value and a scheduled task configured through `schtasks.exe`. The available evidence does not establish whether both mechanisms were successfully configured or whether they originated from the same execution chain. The Firefox `updater.exe` process identified during process analysis is a separate browser component.

![Registry persistence-related command strings](screenshots/08-Persistence%20Mechanism.png)

#### Network Indicators and Suspected C2 Communication

Memory string analysis recovered network request artefacts containing the following information:

| Indicator | Recovered value |
|---|---|
| Source IP | `192.168.0.104` |
| Source hostname | `Client2.BCS.local` |
| Destination IP | `3.140.33.120` |
| Destination hostname | `ec2-3-140-33-120.us-east-2.compute.amazonaws.com` |
| Destination ports | `9001`, `9003` |
| HTTP request | `GET /admin/get.php` |
| HTTP host | `3.140.33.120:9001` |

The recovered HTTP request data included session cookie information and a browser-style user-agent string.

The destination hostname follows an AWS EC2 hostname format. Together with the HTTP request path and listener-related configuration recovered elsewhere in memory, these artefacts are consistent with suspicious external command-and-control-related activity.

These indicators were recovered from residual memory strings rather than an established connection attributed to a process by `windows.netscan`.

![Recovered external network and HTTP request indicators](screenshots/09-Network%20Indicators%20(C2%20Communication).png)

## Findings

| Finding | Evidence | Significance |
|---|---|---|
| Encoded PowerShell execution | Hidden PowerShell command with `-enc` argument | Evidence of concealed command execution |
| Registry persistence configuration | `Updater` value under the current user's Run key | Indicates an attempt to establish persistence |
| Listener configuration | Reference to the `Debug` registry path and port `9003` | Supports the persistence and remote communication findings |
| External network indicator | `3.140.33.120` and associated EC2 hostname | Identifies infrastructure associated with suspicious activity |
| HTTP request artefact | `GET /admin/get.php` | Provides an application-level communication indicator |
| Endpoint identification | `192.168.0.104` and `Client2.BCS.local` | Correlates recovered network artefacts with CLIENT2 |

## Conclusion

Memory analysis provided evidence that was not fully visible through the initial structured process and network plugins.

The process tree and command-line analysis exposed Windows processes, browser activity and security monitoring components, but did not directly reveal the malicious PowerShell command content.

Raw memory string analysis uncovered a hidden encoded PowerShell command, registry persistence-related command content and network request artefacts associated with `3.140.33.120`. The registry Run-key reference is distinct from the `Updater` scheduled task creation command documented in the SIEM stage; the evidence does not establish whether either persistence mechanism was successfully configured.

The recovered HTTP request to `/admin/get.php`, together with the AWS EC2 hostname and listener configuration references, provides additional evidence supporting the compromise investigation.

These findings strengthen the existing PCAP and SIEM investigation by adding memory-resident evidence of execution, persistence configuration and suspicious external communications.

## Limitations

- Memory artefacts represent the state and residual contents available at acquisition time.
- Process and network reconstruction may be incomplete.
- The absence of a process or connection in a Volatility plugin does not prove that it never existed.
- Some network artefacts were recovered from raw memory strings and could not be directly attributed to a process through `windows.netscan`.
- Registry persistence was identified through recovered command strings. Direct registry hive validation was not established by the screenshots documented here.
- The encoded PowerShell payload was identified, but its complete decoded behaviour is not documented in this stage.

Original memory and pagefile evidence were not committed to the repository.
