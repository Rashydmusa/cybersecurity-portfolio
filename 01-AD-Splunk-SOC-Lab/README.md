# Active Directory & Splunk SOC Home Lab

## Table of Contents
- [1. Project Overview](#1-project-overview)
- [2. Lab Architecture & Network Topology](#2-lab-architecture--network-topology)
- [3. Environment Setup & Telemetry](#3-environment-setup--telemetry)
- [4. Attack Simulations & Detection Engineering](#4-attack-simulations--detection-engineering)
  - [Scenario 1: RDP Brute-Force Attack (MITRE ATT&CK T1110.001)](#scenario-1-RDP-Brute-Force-Attack-(MITRE-ATT&CK-T1110.001))
  - [Scenario 2: Unauthorized Local Admin Creation (MITRE T1136.001)](#scenario-2-unauthorized-local-admin-creation-mitre-t1136001)
  - [Scenario 2: Adversary Emulation with Atomic Red Team (Target Endpoint)](#Scenario-2-Adversary-Emulation-with-Atomic-Red-Team-(Target-Endpoint))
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

## 4. Attack Simulations & Detection Engineering

### Scenario 1: RDP Brute-Force Attack (MITRE ATT&CK T1110.001)

#### 1. Attacker Preparation & Execution (Kali Linux — `192.168.10.250`)
To simulate an external brute-force attack against Remote Desktop Protocol (RDP) services on the Windows target machine, I prepared a dedicated workspace and custom password wordlist on the Kali Linux attacker node:

```bash
# Create project working directory
mkdir -p ~/Desktop/ad-project && cd ~/Desktop/ad-project

# Install Crowbar brute-forcing tool
sudo apt-get update && sudo apt-get install -y crowbar

# Extract the rockyou wordlist and copy it to the project directory
sudo gunzip /usr/share/wordlists/rockyou.txt.gz
cp /usr/share/wordlists/rockyou.txt ~/Desktop/ad-project/

# Generate a targeted 20-password wordlist (including the valid target password)
head -n 20 rockyou.txt > passwords.txt
```

With **Remote Desktop (RDP)** enabled on the Windows 10 target machine, I executed a targeted RDP brute-force attack using `crowbar`:

```bash
crowbar -b rdp -s <TARGET-IP>/32 -u <TARGET-USERNAME> -C passwords.txt
```

#### 2. Splunk Telemetry & Investigation
Querying Splunk immediately surfaced the authentication spike across the Windows Security logs:
* **20x Event ID `4625`** (*An account failed to log on*) corresponding to the 19–20 failed password attempts from the wordlist.
* **1x Event ID `4624`** (*An account was successfully logged on*) with Logon Type `10` (RemoteInteractive) / `3` (Network) once `crowbar` matched the valid credential.
* **Source Host Attribution:** Inspecting the network fields inside the event telemetry (`WorkstationName` and `IpAddress`) directly identified the source workstation (`Rashyd-VM` / `192.168.10.250`), confirming unauthorized remote access from the attacker machine.

#### 3. Splunk Detection Query (SPL)
This SPL query detects rapid failed authentication attempts followed by a successful logon from the same source host (indicative of a successful brute-force compromise):

```spl
index=wineventlog (EventCode=4625 OR EventCode=4624)
| eval Status=if(EventCode=4625, "Failed Logon", "Successful Logon")
| stats count(eval(EventCode=4625)) as Failed_Attempts, count(eval(EventCode=4624)) as Successful_Logons, values(WorkstationName) as Source_Workstation, values(IpAddress) as Source_IP by host, TargetUserName
| where Failed_Attempts >= 5
| sort - Failed_Attempts
```

<img width="959" height="498" alt="RDP-Brute-Force-Detection" src="https://github.com/user-attachments/assets/7931abd2-e2a7-4deb-b8ee-d1df76ce5467" />
<img width="959" height="499" alt="RDP-Brute-Force-Detection2" src="https://github.com/user-attachments/assets/47b0f215-559c-4482-8664-8af73df7264a" />


---

### Scenario 2: Adversary Emulation with Atomic Red Team (Target Endpoint)

#### 1. Atomic Red Team Installation
To test endpoint detection coverage against post-exploitation techniques without relying solely on manual commands, I installed **Invoke-AtomicRedTeam** and the Atomics folder on the domain-joined **Windows 10 target machine** via an elevated PowerShell session:

```powershell
IEX (IWR 'https://githubusercontent.com' -UseBasicParsing);
Install-AtomicRedTeam -getAtomics -Force
```

*(Add your specific Atomic Red Team test runs—such as `Invoke-AtomicTest T1059.001` or `T1003.001`—and their matching Sysmon/Splunk queries right below once executed!)*
<img width="482" height="369" alt="Screenshot 2026-12-08 102745" src="https://github.com/user-attachments/assets/43673515-90f5-4253-86ae-4f5391074c68" />

### 2. Local Account Creation Simulation (T1136.001)
To validate whether the endpoint telemetry pipeline could detect adversary persistence via local account creation, I executed the **T1136.001 (Create Account: Local Account)** test suite on `target-PC` (`target-PC.rashyd.local`) from an elevated PowerShell session:

```powershell
Invoke-AtomicTest T1136.001
```

* **Test 4 (Command Prompt):** Failed (`Exit code: 2`) because the default test password did not meet the local Windows password complexity and length policy.
* **Test 5 (PowerShell):** Succeeded (`Exit code: 0`), creating the local user `T1136.001_PowerShell`.
* **Test 8 (Windows Admin User):** Succeeded (`Exit code: 0`), creating a new local administrator account.
* **Test 9 (.NET Method):** Succeeded (`Exit code: 0`), creating `NewLocalUser`, adding it to the `Administrators` group, and immediately deleting the account as part of its cleanup phase.

*(Attach Screenshot 1: PowerShell `Invoke-AtomicTest T1136.001` output here)*

---

### 3. Telemetry Analysis & Noise Filtering in Splunk
Next, I queried the `endpoint` index in Splunk Enterprise to verify log ingestion across **Sysmon** (`XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`) and **Windows Security Event Logs** (`WinEventLog:Security`).

#### False Positive Identification (`powershell` Query)
Running a broad search (`index="endpoint" powershell`) returned 265 events, highlighting a significant source of false-positive noise from the Splunk Universal Forwarder itself:
* **Sysmon Event ID 7 (Image Loaded):** `splunk-powershell.exe` routinely loads `dbgcore.dll` and `dbghelp.dll`, which mapped to `technique_id=T1003` (`OS Credential Dumping`). Any production detection rule targeting PowerShell activity must exclude `splunk-powershell.exe` to prevent alert fatigue.

*(Attach Screenshot 2: Splunk `index="endpoint" powershell` noise results here)*

#### True Positive Validation (`NewLocalUser` Query)
Narrowing the search to `index="endpoint" NewLocalUser` confirmed high-fidelity visibility across both log sources (28 events):
* **Windows Security (`WinEventLog:Security`):** Captured the full account lifecycle—account creation (**EventCode 4720**), addition to the local `Administrators` group (**EventCode 4732**), and account deletion (**EventCode 4726**).
* **Sysmon (`Microsoft-Windows-Sysmon/Operational`):** Captured `lsass.exe` modifying and deleting the SAM registry key `HKLM\SAM\SAM\Domains\Account\Users\Names\NewLocalUser` (`EventType: DeleteKey`, mapped to `technique_id=T1003.002`).

*(Attach Screenshot 3: Splunk `index="endpoint" NewLocalUser` telemetry results here)*

---

### 4. Detection Engineering (SPL Queries)
Based on the validated telemetry, I built two Splunk detection queries to alert on local account creation and privilege escalation while filtering out forwarder noise:

#### Query 1: Windows Security Account Lifecycle
```spl
index="endpoint" source="WinEventLog:Security" (EventCode=4720 OR EventCode=4732 OR EventCode=4726)
| stats count min(_time) as first_seen max(_time) as last_seen values(EventCode) as EventCodes by host, Account_Name, Account_Domain
| convert ctime(first_seen) ctime(last_seen)
| table first_seen, last_seen, host, Account_Domain, Account_Name, EventCodes
```

#### Query 2: Sysmon SAM Registry Account Modification
```spl
index="endpoint" source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" TargetObject="*\\SAM\\SAM\\Domains\\Account\\Users\\Names\\*"
| where NOT match(Image, "(?i)splunk-powershell\.exe")
| table _time, host, User, Image, EventType, TargetObject
```
.exe")
| table _time, host, User, Image, EventType, TargetObject
```
