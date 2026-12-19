# 🛡️ Incident Response Report: Possible Logon Breach (`mts-dc`)

![Severity: High](https://img.shields.io/badge/Severity-High-red)
![Classification: True Positive](https://img.shields.io/badge/Classification-True_Positive-critical)
![Platform: Microsoft Defender XDR](https://img.shields.io/badge/Platform-Microsoft_Defender_XDR-blue)
![MITRE ATT&CK: T1110](https://img.shields.io/badge/MITRE_ATT&CK-T1110-orange)

---

## 📋 Findings & Key Indicators

* **Alert ID:** `dacab16505-731f-4f79-9c2d-5305499452e7_1`
* **Incident Name:** Possible logon breach
* **Classification:** True Positive (`Credential Access` / `Brute Force`)
* **Affected Device:** `mts-dc.mts.local` (Windows Server 2022 Domain Controller)
  * **Private IP:** `192.168.10.8`
  * **Public IP:** `20.97.179.236`
* **Compromised Accounts:** `mts\administrator`, `mts\guest`
* **Primary Attacker IP:** `94.26.88.52`
* **Secondary Scanning IP:** `92.118.57.209`
* **Key Alert Timestamps (UTC):**
  * `2026-12-13 03:20:51.811 AM UTC` — Successful network logon (`mts\administrator`)
  * `2026-12-13 03:20:52.187 AM UTC` — Defender EDR alert triggered



## 🌐 Threat Intelligence Enrichment (`94.26.88.52`)

* **Source:** VirusTotal Reputation Lookup
* **Assessment:** Flagged as malicious infrastructure associated with automated brute-force and scanning campaigns.

<img width="951" height="427" alt="IP-lookup" src="https://github.com/user-attachments/assets/71fa2767-2094-44f0-a4b6-a71daa28e2e2" />

---

## 🔍 Investigation Summary

## 🔍 Investigation Summary

On **December 13, 2026**, Microsoft Defender XDR triggered high-severity alerts (*Possible brute force activity* and *Possible logon breach*) on Domain Controller **`mts-dc.mts.local`**.

Device timeline and Advanced Hunting (KQL) analysis revealed that management ports (**RDP `3389`** and **SMB `445`**) on `mts-dc` were exposed directly to the public internet, attracting automated reconnaissance and brute-force attempts from multiple external IPs. At **`03:20:50 UTC`**, threat actor IP **`94.26.88.52`** successfully guessed credentials and authenticated over the network (`LogonType: Network`) using the privileged **`mts\administrator`** account. *(Note: A network logon for the built-in **`mts\guest`** account also occurred within the same second, though `DeviceLogonEvents` recorded a blank `RemoteIP` field, indicating an internal/local session event rather than a confirmed direct connection from `94.26.88.52`.)*

Investigation of subsequent device activity confirmed that only standard Windows session initialization processes (`smss.exe`, `csrss.exe`, `winlogon.exe`) executed following the login, indicating the attacker did not deploy post-exploitation payloads, move laterally, or establish persistence.


<img width="946" height="366" alt="image" src="https://github.com/user-attachments/assets/60cfc3ab-ada9-4ad8-ae92-614f0016848f" />

---

## 🧩 5 Ws & How Analysis

### **Who?**
* **Threat Actor:** External IP `94.26.88.52` (primary attacker), alongside secondary probing IP `92.118.57.209`.
* **Compromised Accounts:** `mts\administrator` (Domain Admin).

### **What?**
* A remote threat actor executed a network brute-force attack (**MITRE ATT&CK `T1110`**) against `mts-dc.mts.local`, resulting in unauthorized successful network logons for `mts\administrator`. No post-exploitation commands or backdoors were deployed afterward.

### **When?**
* **Initial Probing:** December 13, 2026, at `03:17:54 UTC`
* **Successful Compromise:** December 13, 2026, at `03:20:50 UTC` (alerts triggered at `03:20:52`–`03:20:53 UTC`)
* **Status:** Active compromise ceased after `03:20:51 UTC`; automated internet port scanning persists until perimeter firewall rules are applied.

### **Where?**
* On **`mts-dc.mts.local`** (Private IP: `192.168.10.8` / Public IP: `20.97.179.236`), a Windows Server 2022 Active Directory Domain Controller.

### **Why?**
* Administrative and file-sharing ports (**TCP `3389` / RDP** and **TCP `445` / SMB**) on the Domain Controller were exposed directly to the public internet without perimeter firewall restrictions.
* The **`mts\administrator`** account lacked strong credential and account lockout protections against brute-force guessing.

### **How?**
* After automated scanners discovered open ports (`80`, `445`, and `3389`) on `mts-dc`, external IP `94.26.88.52` performed rapid network password-guessing attempts against SMB/network authentication (`T1110`) until it successfully authenticated as `mts\administrator`.

---

## ⏱️ Chronological Attack Timeline

| Timestamp (UTC) | Event Description | Source IP | Target / Account |
| :--- | :--- | :--- | :--- |
| `03:17:54` | Inbound RDP (`TCP 3389`) connection initiated | `92.118.57.209` | `mts-dc` (`192.168.10.8`) |
| `03:20:11` | Inbound internet scan detected on `TCP 80` | `18.97.19.225` | `mts-dc` (`192.168.10.8`) |
| `03:20:50.385` | Successful network logon (`LogonType: Network`) | `94.26.88.52` | `mts\administrator` |
| `03:20:51.811` | Successful network logon (`LogonType: Network`) | `94.26.88.52` | `mts\administrator` |
| `03:20:52.187` | Defender XDR triggers `Possible logon breach` alert | `94.26.88.52` | `mts-dc.mts.local` |

---

## 🔎 Threat Hunting Queries (KQL)

The following Microsoft Defender Advanced Hunting queries were used to scope attacker activity and verify exposed ports:

### 1. Scope Attacker IP Activity
```kusto
union DeviceNetworkEvents, DeviceLogonEvents
| where Timestamp between (datetime(2026-12-13 00:00:00) .. datetime(2026-12-13 23:59:59))
| where RemoteIP == "94.26.88.52"
| project Timestamp, DeviceName, ActionType, AccountName, LogonType, RemotePort, LocalPort
| sort by Timestamp asc
```

<img width="914" height="314" alt="image" src="https://github.com/user-attachments/assets/d265b6fa-b314-4a6f-b8a5-2381d497abbf" />


### 2. Verify Post-Exploitation Process Execution
```kusto
DeviceProcessEvents
| where Timestamp between (datetime(2026-12-13 03:20:00) .. datetime(2026-12-13 05:00:00))
| where AccountName in ("administrator", "guest")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| sort by Timestamp asc
```

<img width="910" height="296" alt="image" src="https://github.com/user-attachments/assets/38c470a7-da7a-44c8-85a2-766624b31d6a" />
---

### 3. Audit Publicly Exposed Ports
```kusto
DeviceNetworkEvents
| where DeviceName has "mts-dc"
| where ActionType == "InboundConnectionAccepted"
| where not(ipv4_is_private(RemoteIP))
| summarize ConnectionCount = count(), SampleIPs = make_set(RemoteIP, 5) by LocalPort, InitiatingProcessFileName
| sort by ConnectionCount desc
```

<img width="958" height="229" alt="Screenshot 2026-12-17 001230" src="https://github.com/user-attachments/assets/50bc964f-392b-4ee4-8a4f-8195886a3496" />

---
## ⚠️ Evidence Gaps & Telemetry Limitations

* **Unattributed `mts\guest` Logon (`Blank RemoteIP`):** A `LogonSuccess` (`LogonType: Network`) event for the built-in `mts\guest` account was recorded at `03:20:50.373 UTC`—12ms prior to the `mts\administrator` breach. However, `DeviceLogonEvents` did not populate the `RemoteIP` field, preventing direct attribution to external threat actor `94.26.88.52` and indicating an internal/local session check or lab simulation artifact.
* **Unpopulated Destination Port on Logon Events:** `DeviceLogonEvents` recorded `LocalPort` as empty (`0` for `RemotePort`) on the `94.26.88.52` authentication rows. While `DeviceNetworkEvents` confirmed public exposure of TCP `3389` (RDP) and TCP `445` (SMB) via inbound connections from external scanning IPs, the exact destination port used during the `94.26.88.52` authentication handshake could not be directly verified from logon telemetry alone.

<img width="2993" height="685" alt="image" src="https://github.com/user-attachments/assets/7cfe5c11-7371-4802-804a-1dc8105541dd" />

---
## 🛠️ Recommendations

* **Block Malicious IP:** Add `94.26.88.52` to Microsoft Defender custom IP block indicators (*Settings > Endpoints > Rules > Indicators*).
* **Reset Compromised Credentials:** Immediately execute a password reset for `mts\administrator` and revoke all active sign-in sessions.
* **Enforce Strong Password Policy:** Implement complex password requirements across all domainS and privileged accounts.
* **Configure Account Lockout Policies:** Enforce account lockout thresholds to mitigate automated brute-force login attempts.
* **Restrict Perimeter Firewall Ports:** Block all inbound internet access to **TCP `3389` (RDP)** and **TCP `445` (SMB)** on `mts-dc` at the perimeter firewall/NSG, enforcing VPN or a secure jump host/Bastion for administrative access.
---
