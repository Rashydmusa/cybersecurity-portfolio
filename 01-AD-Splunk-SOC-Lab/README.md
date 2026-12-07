# Active Directory & Splunk SOC Home Lab

## Table of Contents
- [1. Project Overview](#1-project-overview)
- [2. Lab Architecture & Network Topology](#2-lab-architecture--network-topology)
- [3. Environment Setup & Telemetry](#3-environment-setup--telemetry)
- [4. Attack Simulations & Detection Engineering](#4-attack-simulations--detection-engineering)
  - [Scenario 1: Brute Force / Password Spraying (MITRE T1110)](#scenario-1-brute-force--password-spraying-mitre-t1110)
  - [Scenario 2: Unauthorized Local Admin Creation (MITRE T1136.001)](#scenario-2-unauthorized-local-admin-creation-mitre-t1136001)
  - [Scenario 3: Kerberoasting Attack (MITRE T1558.003)](#scenario-3-kerberoasting-attack-mitre-t1558003)
- [5. Custom Splunk SOC Dashboard](#5-custom-splunk-soc-dashboard)
- [6. Troubleshooting & Lessons Learned](#6-troubleshooting--lessons-learned)
- [7. Future Improvements](#7-future-improvements)

---
## 1. Project Overview
This project documents an end-to-end **Active Directory & Splunk SOC Home Lab** built to simulate enterprise Windows infrastructure, execute real-world adversary techniques, and develop actionable SIEM detections. 

Operating inside an isolated VirtualBox subnet (`192.168.10.0/24`), the environment connects a **Windows Server Active Directory Domain Controller** (`192.168.10.7`) and a domain-joined **Windows 10 endpoint** to a centralized **Ubuntu Splunk Enterprise SIEM** (`192.168.10.10`). Using **Atomic Red Team** and **Kali Linux** (`192.168.10.250`), I emulated realistic post-exploitation and credential access attacks, analyzed the resulting **Windows Security** and **Sysmon** telemetry, and built custom **SPL (Search Processing Language)** queries and dashboards mapped to the **MITRE ATT&CK** framework.

### Key Objectives
* **Enterprise Lab Architecture:** Provisioned and segmented a multi-VM Active Directory domain (`rashyd`) with strict host-isolation controls.
* **Endpoint Telemetry & Log Ingestion:** Deployed **Microsoft Sysmon** (with custom XML filtering) and **Splunk Universal Forwarders** to stream real-time security logs to Splunk Enterprise.
* **Adversary Emulation & Threat Hunting:** Executed Atomic Red Team test cases and offensive enumeration to observe attacker footprints across Windows Event IDs and process trees.
* **Detection Engineering:** Authored high-signal SPL detection queries and visual SOC dashboards to identify brute-force attempts, privilege escalation, and credential dumping.

## 2. Lab Architecture & Network Topology
All lab machines communicate over an isolated VirtualBox Internal Network (`AD-Project` — `192.168.10.0/24`) for the `rashyd` Active Directory domain, safely containing attack simulations away from the host network.

<img width="640" height="621" alt="AD-Project-Page-1" src="https://github.com/user-attachments/assets/fcbb9358-8f69-4713-9703-302c4041a1cb" />


### Virtual Machine Specifications

| Hostname / Role | OS | IP Address | Installed Agents / Tools |
| :--- | :--- | :--- | :--- |
| **Active Directory (DC)** | Windows Server | `192.168.10.7` | AD DS, DNS, Sysmon, Splunk Universal Forwarder |
| **Target Workstation** | Windows 10 | `DHCP` (`192.168.10.x`) | Domain-joined, Sysmon, Splunk Universal Forwarder, Atomic Red Team |
| **Splunk Server (SIEM)** | Ubuntu Linux | `192.168.10.10` | Splunk Enterprise (Web UI `:8000`, Log Receiver `:9997`) |
| **Attacker Machine** | Kali Linux | `192.168.10.250` | Offensive security & enumeration toolkit |

## 3. Environment Setup & Telemetry

### Phase 1: VirtualBox Network Segmentation
To prevent attack traffic from reaching the host machine while maintaining full visibility across lab nodes, all virtual machines were placed on an isolated VirtualBox Internal Network (`AD-Project` — `192.168.10.0/24`):
* **Domain Controller (`192.168.10.7`):** Configured with a static IP and set as the primary DNS server for all domain-joined endpoints.
* **Splunk Server (`192.168.10.10`):** Configured with a static IP on `AD-Project` to receive forwarder traffic on TCP port `9997`, alongside a secondary NAT adapter with local loopback port forwarding (`127.0.0.1:8000`) for safe host browser management.
* **Windows 10 Target (`DHCP`) & Kali Attacker (`192.168.10.250`):** Isolated strictly inside the `192.168.10.0/24` subnet with no external host bridges.

### Phase 2: Active Directory & Audit Policy Configuration
* Installed **Active Directory Domain Services (AD DS)** and **DNS** on Windows Server and promoted it to Domain Controller for the `rashyd` domain.
* Structured Organizational Units (OUs) and provisioned standard domain user accounts alongside administrative accounts to simulate realistic privilege boundaries.
* Configured **Advanced Audit Policy** settings via Group Policy (GPO) to ensure high-value security events are generated locally:
  * *Account Logon & Logon/Logoff* (tracking successful/failed authentications and Kerberos ticket requests)
  * *Account Management* (tracking user creation and security group modifications)
  * *Detailed Tracking* (capturing process creation events with full command-line arguments)

### Phase 3: Splunk Enterprise SIEM Deployment
* Deployed **Splunk Enterprise** on Ubuntu Linux (`192.168.10.10`), configured it to start automatically on boot, and transitioned to the **Splunk Free** license group (`500 MB/day` ingestion capacity).
* Enabled receiving on **TCP Port `9997`** (*Settings > Forwarding and receiving > Receive data*) and created dedicated indexes (`wineventlog` and `sysmon`) to separate standard Windows logs from granular endpoint telemetry.

### Phase 4: Sysmon & Splunk Universal Forwarder
To gain deep endpoint visibility beyond native Windows logs, **Microsoft Sysmon** was installed on both the Domain Controller (`192.168.10.7`) and the Windows 10 target machine using a community-tuned XML configuration (SwiftOnSecurity / Olaf Hartong) to capture process creation (`Event ID 1`), network connections (`Event ID 3`), and registry modifications (`Event ID 13`) while filtering out benign OS noise.

Installed the **Splunk Universal Forwarder** on both Windows machines, pointed `outputs.conf` to `192.168.10.10:9997`, and configured `inputs.conf` to stream logs in real time:

```ini
[WinEventLog://Security]
disabled = 0
index = wineventlog
renderXml = true

[WinEventLog://System]
disabled = 0
index = wineventlog
renderXml = true

[WinEventLog://Application]
disabled = 0
index = wineventlog
renderXml = true

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = sysmon
renderXml = true
```

*Verification:* Confirmed active log ingestion in Splunk Web by querying `index=wineventlog OR index=sysmon | stats count by host, index` to verify both Windows hosts were actively reporting telemetry.

![Splunk Telemetry Verification](images/02-splunk-ingestion.png)

