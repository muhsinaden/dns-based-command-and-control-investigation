# DNS-Based Command-and-Control Investigation Using Wireshark

A practical network threat-hunting investigation using Wireshark to examine suspicious DNS TXT traffic and identify patterns associated with potential DNS-based command-and-control (C2) communication.

## Project Overview

This project investigates suspicious DNS activity in the Active Countermeasures `sample-200.pcap` training dataset.

The investigation focuses on repeated DNS TXT queries, changing subdomain labels, DNS responses and communication involving an internal DNS forwarder and an external DNS server.

The objective was to analyse network evidence, document indicators of interest and assess whether the observed behaviour is consistent with DNS-based command-and-control activity.

## Lab Environment

- **Analyst:** Muhsin Mohamed Aden
- **Operating System:** Windows 11
- **Primary Tool:** Wireshark 4.4.9
- **Supporting Tool:** Microsoft Excel
- **Dataset:** Active Countermeasures `sample-200.pcap`

## Investigation Highlights

- Analysed DNS queries and responses, with particular attention to TXT records.
- Identified repeated queries involving `dnsc.r-1x.com`.
- Observed changing subdomain labels and hexadecimal-looking TXT values.
- Examined communication involving `192.168.88.2` and `165.227.88.15`.
- Reviewed selected TCP reset and ICMP traffic for additional context.
- Documented indicators and mapped the observed behaviour to MITRE ATT&CK.

## Wireshark Display Filters

The following display filters were used during the investigation:

| Filter | Purpose |
|---|---|
| `dns.flags.response == 0` | Display DNS queries |
| `dns.flags.response == 0 && dns.qry.type == 16` | Isolate DNS TXT queries |
| `dns.qry.name contains "dnsc.r-1x.com"` | Focus on the suspicious domain |
| `tcp.flags.reset == 1` | Identify TCP reset packets |
| `ip.addr == 165.227.88.15 && !dns` | Inspect non-DNS traffic involving the external IP |

## Key Findings

- Repeated DNS TXT queries were observed under `dnsc.r-1x.com`.
- Query labels changed across requests.
- TXT responses contained hexadecimal-looking values.
- The traffic involved internal DNS forwarder `192.168.88.2` and external DNS server `165.227.88.15`.
- The observed pattern is consistent with the DNS-based C2 behaviour documented in the dataset's published training exercise.

## Indicators of Interest

| Indicator | Description |
|---|---|
| `dnsc.r-1x.com` | Suspicious DNS subdomain |
| `r-1x.com` | Parent domain |
| `165.227.88.15` | External DNS server |
| `192.168.88.2` | Internal DNS forwarder |
| DNS TXT | Record type involved in the observed query pattern |

## MITRE ATT&CK Mapping

- **Tactic:** Command and Control
- **Technique:** T1071.004 — Application Layer Protocol: DNS

The mapping reflects the observed DNS communication pattern and the behaviour documented in the training exercise.

## Tools and Skills Demonstrated

- Wireshark packet and protocol analysis
- DNS query and response investigation
- DNS TXT record analysis
- Network endpoint inspection
- IOC documentation
- Microsoft Excel supporting analysis
- MITRE ATT&CK mapping
- Technical investigation reporting

## Important Limitations

- The internal address `192.168.88.2` represents a DNS forwarder; the originating client was not identified.
- The investigation does not establish successful data exfiltration.
- No specific malware family or infected workstation was confirmed.
- Published training-exercise statistics are reference figures and are not presented as independently generated Zeek or RITA results.

## Dataset Reference

Active Countermeasures — DNS Threat Hunting Lab:

https://activecm.github.io/threat-hunting-labs/dns/

## Project Status

Investigation and technical report completed.

This project was conducted for cybersecurity learning and portfolio demonstration using a training PCAP dataset.

## Investigation Documentation

Detailed supporting documents for this investigation:

1. [Investigation Findings](Documentation/Investigation-Findings.txt)
2. [IOC Inventory](Documentation/IOC-Inventory.txt)
3. [MITRE ATT&CK Mapping](Documentation/MITRE-ATTACK-Mapping.txt)
## Investigation Evidence

Selected Wireshark screenshots supporting the investigation:

1. [Repeated DNS TXT Queries](Screenshots/04-Repeated-DNS-TXT-Queries.png)
2. [DNS TXT Query Overview](Screenshots/05-DNS-TXT-Query-Overview.png)
3. [DNS TXT Response Analysis](Screenshots/13-DNS-TXT-Response-Analysis.png)
4. [DNS Endpoint Analysis](Screenshots/DNS_Endpoint_Analysis.png)
5. [TCP Reset and BIG-IP Observation](Screenshots/16-TCP-Reset-Cause-BIG-IP.png)
6. [TCP Reset Packet Details](Screenshots/17-TCP-Reset-Packet-Details.png)

## Final Investigation Report

[View DNS C2 Investigation Report (PDF)](DNS%20C2%20Investigation%20Report.pdf)

## Supporting Analysis Workbook

[Download DNS TXT Analysis Workbook](Investigation-Evidence/DNS_TXT_Analysis.xlsx)

This workbook contains supporting analysis of DNS TXT query data from the training PCAP. The results are exploratory and are not presented as independently verified detection statistics.
