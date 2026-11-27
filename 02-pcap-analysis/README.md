# PCAP Analysis

## Objective

Examine the network capture for activity associated with the suspected compromise of CLIENT2. The investigation focused on identifying the workstation's external communications, tracing the suspicious download, and examining the retrieved HTA file to understand the activity it initiated.

## Evidence Reviewed

The analysis was performed against the working copy of `traffic.pcapng` in Wireshark. The capture contains 81,049 packets.

The following views were used:

1. Packet overview and protocol hierarchy
2. IPv4 conversations
3. DNS queries and responses
4. HTTP requests and server responses
5. Exported HTTP objects
6. HTA source inspection
7. Base64 decoding and PowerShell script review

## Network Overview

The capture contains 81,049 packets and approximately 53.1 MB of captured traffic. IPv4 accounts for the majority of the traffic, with TCP representing the largest transport protocol in the hierarchy.

The IPv4 conversation statistics show a prominent connection between CLIENT2, at `192.168.0.104`, and the external address `3.140.33.120`. Wireshark records 30,260 packets and approximately 20 MB of traffic for this conversation.

This volume makes the external host a priority for further investigation. The conversation statistics alone do not establish that the traffic was malicious or that data was exfiltrated. The DNS and HTTP evidence provides the context for the connection.

![PCAP packet overview](screenshots/01-pcap-overview.png)

![Protocol hierarchy](screenshots/02-Protocol%20Hierarchy.png)

![IPv4 conversations](screenshots/03-IPv4%20Conversations.png)

## DNS Investigation

DNS traffic was filtered using:

```
dns.qry.name contains "w1ndowsupdate.com"
```

The capture shows CLIENT2 querying the internal DNS server at `192.168.0.10` for `w1ndowsupdate.com`. The DNS response returned the IPv4 address `3.140.33.120`.

This establishes a direct link between the suspicious domain and the external address observed in the IPv4 conversation statistics.

![Suspicious domain DNS resolution](screenshots/04-Suspicious%20Domain%20Resolution.png)

## HTTP Request Analysis

The HTTP traffic was examined using the domain and host filters shown in the screenshot evidence.

CLIENT2 subsequently communicated with `3.140.33.120` over TCP port `8000`. The requests visible in the capture include:

1. `GET /`
2. `GET /favicon.ico`
3. A further `GET /`
4. `GET /update.exe.hta`

The request for `update.exe.hta` is particularly significant because it corresponds with the suspicious file identified in the case scenario.

The HTTP request identifies the host as `w1ndowsupdate.com:8000` and shows a browser user agent reporting Windows 10, Win64, and Firefox 127.0.

![HTTP request discovery](screenshots/05-HTTP%20Request%20Discovery.png)

## Server Response

The response to the request for `/update.exe.hta` was successful.

The captured response contains the following details:

| Field | Observed value |
| --- | --- |
| Source | `3.140.33.120` |
| Destination | `192.168.0.104` |
| HTTP status | `200 OK` |
| Server | `SimpleHTTP/0.6 Python/3.11.9` |
| Content type | `application/hta` |
| Content length | `2898 bytes` |
| Response date | 30 August 2024, 22:56:17 GMT |
| Requested resource | `/update.exe.hta` |

The response confirms that the external server delivered the HTA file to CLIENT2. The successful HTTP status and matching content type support the conclusion that the file was transferred, rather than merely requested.

![HTTP server response](screenshots/06-Server%20Response%20Evidence.png)

## Exported HTA File

The HTTP object export feature in Wireshark identified an object named `update.exe.hta`. Its recorded content type was `application/hta`, and its size was 2,898 bytes.

The exported object was saved to the analysis workspace and inspected as text. The HTA contains an embedded script that launches PowerShell through `WScript.Shell`.

The PowerShell command uses the `-NoP`, `-sta`, `-w 1`, and `-enc` options. The encoded command is Base64 content, which required decoding before its behaviour could be examined.

![Exported HTTP object](screenshots/07-Object%20Identification.png)

![HTA source containing the encoded command](screenshots/08-Base64%20Payload%20Contents.png)

## PowerShell Payload Analysis

The Base64 content was decoded using CyberChef. Review of the decoded PowerShell revealed several behaviours of interest.

The script creates a .NET `System.Net.WebClient` object and configures a browser user agent. It also uses the system's default web proxy and default network credentials.

The script sets a request path of `/login/process.php`, adds a Cookie header, and retrieves remote content using the WebClient download function. The retrieved data is then processed by a custom routine before being passed to PowerShell's `IEX` execution operator.

The custom routine uses a key based transformation to decode the downloaded content. The script separates the first four bytes from the retrieved data before processing the remaining content. This indicates that the HTA acts as an initial loader rather than containing the complete follow on payload itself.

The decoded script also contains a reference to the external address on port `9001`. CyberChef decoding of the relevant encoded value produced:

```
http://3.140.33.120:9001
```

This provides an additional network indicator for correlation with endpoint and other available evidence.

![Decoded PowerShell output](screenshots/09-Decoded%20Script%20Analysis.png)

![Decoded PowerShell script](screenshots/10-full%20decrypted%20script%20analysis.png)

![Decoded external URL](screenshots/11-malicious%20url.png)

## Findings

The PCAP evidence supports the following findings:

1. CLIENT2, identified as `192.168.0.104`, queried the internal DNS server for `w1ndowsupdate.com`.
2. The DNS response resolved the domain to `3.140.33.120`.
3. CLIENT2 established HTTP communication with the external host over port `8000`.
4. The workstation requested `/update.exe.hta` and received an HTTP `200 OK` response containing a 2,898 byte HTA file.
5. The HTA contains an encoded PowerShell command that launches through `WScript.Shell`.
6. The decoded PowerShell retrieves additional content from `/login/process.php`, applies a custom decoding routine, and passes the resulting content to `IEX`.
7. The decoded script references `http://3.140.33.120:9001`, identifying another port associated with the external host for further investigation.

## Assessment

The network evidence establishes that CLIENT2 resolved the suspicious domain, communicated with the resulting external IP address, and downloaded the HTA file successfully. Static inspection of the downloaded file reveals an encoded PowerShell launcher. Decoding the command exposes follow on network retrieval and in memory execution behaviour.

Taken together, these observations are consistent with a staged malware delivery process. The HTA file appears to serve as an initial execution mechanism that retrieves and executes additional PowerShell content.

The PCAP analysis alone does not establish the complete outcome of the payload execution, persistence on the workstation, or successful data exfiltration. Those questions require correlation with the endpoint, memory, disk, and event log evidence collected in the remaining investigation stages.

## Indicators for Correlation

| Indicator | Value | Context |
| --- | --- | --- |
| Internal host | `192.168.0.104` | CLIENT2 |
| Internal DNS server | `192.168.0.10` | DNS resolution |
| Suspicious domain | `w1ndowsupdate.com` | DNS query and HTTP Host |
| External IP | `3.140.33.120` | DNS response and HTTP server |
| HTTP port | `8000` | HTA delivery |
| Additional port | `9001` | URL recovered from decoded script |
| Downloaded file | `update.exe.hta` | HTTP object |
| Follow on URI | `/login/process.php` | Referenced in decoded PowerShell |

## Limitations

This stage focused on the available packet capture and static inspection of the exported HTA and decoded script. It does not independently confirm that every instruction in the downloaded script executed successfully. The larger conversation volume also requires further examination before any conclusion about data exfiltration can be made.

The findings will be correlated with Windows event logs, endpoint artefacts, memory analysis, and disk forensics during the subsequent investigation stages.

## Evidence Handling

The original PCAP remains unchanged. Analysis was performed using a working copy, and the exported HTA was stored separately in the analysis workspace. The original packet capture and extracted payload are not included in this repository.
