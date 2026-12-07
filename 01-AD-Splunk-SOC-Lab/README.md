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

