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

---

## 🔍 Investigation Summary

On **December 13, 2026**, Microsoft Defender XDR triggered high-severity alerts (*Possible brute force activity* and *Possible logon breach*) on Domain Controller **`mts-dc.mts.local`**. 

Device timeline and Advanced Hunting (KQL) analysis revealed that external management ports (**RDP `3389`** and **SMB `445`**) on `mts-dc` were exposed directly to the public internet, attracting automated reconnaissance and brute-force attempts. At **`03:20:50 UTC`**, threat actor IP **`94.26.88.52`** successfully guessed credentials and authenticated over the network using both the built-in **`mts\guest`** account and the privileged **`mts\administrator`** account. 

Investigation of subsequent device activity confirmed that only standard Windows session initialization processes (`smss.exe`, `csrss.exe`, `winlogon.exe`) executed following the login, indicating the attacker did not deploy post-exploitation payloads, move laterally, or establish persistence.

---

## 🧩 5 Ws & How Analysis

### **Who?**
* **Threat Actor:** External IP `94.26.88.52` (primary attacker), alongside secondary probing IP `92.118.57.209`.
* **Compromised Accounts:** `mts\administrator` (Domain Admin) and `mts\guest` (built-in Guest account).

### **What?**
* A remote threat actor executed a network brute-force attack (**MITRE ATT&CK `T1110`**) against `mts-dc.mts.local`, resulting in unauthorized successful network logons for `mts\guest` and `mts\administrator`. No post-exploitation commands or backdoors were deployed afterward.

### **When?**
* **Initial Probing:** December 13, 2026, at `03:17:54 UTC`
* **Successful Compromise:** December 13, 2026, at `03:20:50 UTC` (alerts triggered at `03:20:52`–`03:20:53 UTC`)
* **Status:** Active compromise ceased after `03:20:51 UTC`; automated internet port scanning persists until perimeter firewall rules are applied.

### **Where?**
* On **`mts-dc.mts.local`** (Private IP: `192.168.10.8` / Public IP: `20.97.179.236`), a Windows Server 2022 Active Directory Domain Controller.

### **Why?**
* Administrative and file-sharing ports (**TCP `3389` / RDP** and **TCP `445` / SMB**) on the Domain Controller were exposed directly to the public internet without perimeter firewall restrictions.
* The default **`mts\guest`** account was left enabled.
* The **`mts\administrator`** account lacked strong credential and account lockout protections against brute-force guessing.

### **How?**
* After automated scanners discovered open ports (`80`, `445`, and `3389`) on `mts-dc`, external IP `94.26.88.52` performed rapid network password-guessing attempts against SMB/network authentication (`T1110`) until it successfully authenticated as `mts\guest` and `mts\administrator`.

---

## ⏱️ Chronological Attack Timeline

| Timestamp (UTC) | Event Description | Source IP | Target / Account |
| :--- | :--- | :--- | :--- |
| `03:17:54` | Inbound RDP (`TCP 3389`) connection initiated | `92.118.57.209` | `mts-dc` (`192.168.10.8`) |
| `03:20:11` | Inbound internet scan detected on `TCP 80` | `18.97.19.225` | `mts-dc` (`192.168.10.8`) |
| `03:20:50.373` | Successful network logon (`LogonType: Network`) | `94.26.88.52` | `mts\guest` |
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


### 2. Verify Post-Exploitation Process Executiony
```kusto
DeviceProcessEvents
| where Timestamp between (datetime(2026-12-13 03:20:00) .. datetime(2026-12-13 05:00:00))
| where AccountName in ("administrator", "guest")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| sort by Timestamp asc

### 3. Audit Publicly Exposed Ports
```kusto
DeviceNetworkEvents
| where DeviceName has "mts-dc"
| where ActionType == "InboundConnectionAccepted"
| where not(ipv4_is_private(RemoteIP))
| summarize ConnectionCount = count(), SampleIPs = make_set(RemoteIP, 5) by LocalPort, InitiatingProcessFileName
| sort by ConnectionCount desc
