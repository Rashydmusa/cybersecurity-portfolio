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
* **Compromised Account:** `mts\administrator`
* **Attacker IP:** `94.26.88.52`
* **Key Alert Timestamps (UTC):**
  * `2026-12-12 07:30:40.103 PM UTC` — Inbound RDP Connection
  * `2026-12-13 03:20:51.811 AM UTC` — Successful network logon (`mts\administrator`)
  * `2026-12-13 03:20:52.187 AM UTC` — Defender EDR alert triggered



## 🌐 Threat Intelligence Enrichment (`94.26.88.52`)

* **Source:** VirusTotal Reputation Lookup
* **Assessment:** Flagged as malicious infrastructure associated with automated brute-force and scanning campaigns.

<img width="951" height="427" alt="IP-lookup" src="https://github.com/user-attachments/assets/71fa2767-2094-44f0-a4b6-a71daa28e2e2" />

---


## 🔍 Investigation Summary

On **December 13, 2026**, Microsoft Defender XDR triggered high-severity alerts (*Possible brute force activity* and *Possible logon breach*) on Domain Controller **`mts-dc.mts.local`**.

Device timeline and Advanced Hunting (KQL) analysis revealed that management ports (**RDP 3389**) on `mts-dc.mts.local` were exposed directly to the public internet, attracting automated reconnaissance and brute-force attempts from multiple external IPs. Tracing the primary threat actor IP (**`94.26.88.52`**) revealed that the attack began on **December 12, 2026, at 19:30 UTC** with an initial inbound TCP/RDP connection, followed by over seven hours of automated credential stuffing (`pc`, `user`, `admin`, `Administrator`) and a direct RDP reconnection at **23:31:40 UTC**.

At **03:20:50 UTC on December 13**, `94.26.88.52` successfully guessed valid credentials and authenticated over the network (`LogonType: Network`) using the privileged **`mts\administrator`** account. *(Note: A network logon for the built-in `mts\guest` account also occurred within the same second, though `DeviceLogonEvents` recorded a blank `RemoteIP` field, indicating an internal/local session event rather than a confirmed direct connection from `94.26.88.52`.)* A follow-up `RemoteDesktopConnection` from `94.26.88.52` was also observed later that morning at **10:34:02 UTC**.

Investigation of subsequent device activity confirmed that only standard Windows session initialization processes (`smss.exe`, `csrss.exe`, `winlogon.exe`) executed following the initial login, indicating the attacker did not deploy post-exploitation payloads, move laterally, or establish persistence during that session.


<img width="946" height="366" alt="image" src="https://github.com/user-attachments/assets/60cfc3ab-ada9-4ad8-ae92-614f0016848f" />

---

## 🧩 5 Ws & How Analysis

* **Who?**
  * **Threat Actor:** External IP `94.26.88.52` (primary attacker). *(Note: Secondary probing IPs `92.118.57.209` and `18.97.19.225` were observed conducting ambient internet port scans, unrelated to the primary compromise).*
  * **Compromised Accounts:** `mts\administrator` (Domain Admin). *(An internal/local network logon event for `mts\guest` with a blank `RemoteIP` was also recorded at the same timestamp).*

* **What?**
  * A remote threat actor executed a sustained network brute-force / password-spraying attack (MITRE ATT&CK `T1110` / `T1021.001`) against `mts-dc.mts.local`, resulting in unauthorized successful network logons (`LogonType: Network`) for `mts\administrator`. No post-exploitation payloads, lateral movement, or persistence mechanisms were deployed afterward.

* **When?**
  * **Attack Start (Initial Contact):** December 12, 2026, at `19:30 UTC` (first inbound TCP/RDP connection from `94.26.88.52`, followed by over seven hours of failed logon attempts and a direct RDP reconnection at `23:31:40 UTC`).
  * **Successful Compromise:** December 13, 2026, at `03:20:50.385 UTC` (`LogonSuccess` for `mts\administrator`; Defender XDR alerts triggered between `03:20:51` and `03:20:53 UTC`).
  * **Follow-up Activity:** December 13, 2026, at `10:34:02 UTC` (`RemoteDesktopConnection` initiated by `94.26.88.52`).
  * **Status:** No malicious execution observed post-login; however, the host remains vulnerable to automated internet scanning and unauthorized access until perimeter firewall rules and credential resets are applied.

* **Where?**
  * On **`mts-dc.mts.local`** (Private IP: `192.168.10.8` / Public IP: `20.97.179.236`), a Windows Server Active Directory Domain Controller.

* **Why?**
  * Administrative and remote access port (`TCP 3389` / RDP) on the Domain Controller were exposed directly to the public internet without perimeter firewall or NSG restrictions.
  * The `mts\administrator` account lacked sufficient credential complexity and account lockout thresholds to prevent sustained brute-force guessing.

* **How?**
  * Following initial TCP/RDP reconnaissance on December 12 (`19:30 UTC`), external IP `94.26.88.52` executed prolonged network password-guessing attempts against `mts-dc.mts.local` (`T1110`) across common usernames (`pc`, `user`, `admin`, `Administrator`) until successfully authenticating over the network as `mts\administrator` on December 13 (`03:20:50 UTC`).


---

## ⏱️ Chronological Attack Timeline

| Timestamp (UTC) | Event Description | Source IP | Target / Account |
| :--- | :--- | :--- | :--- |
| `Dec 12 19:30` | Inbound RDP (`TCP 3389`) connection initiated (Attack Start) | `94.26.88.52` | `mts-dc` (`192.168.10.8`) |
| `Dec 12 19:34 – 23:15` | Automated credential stuffing / brute-force attempts (`LogonFailed`) | `94.26.88.52` | `pc`, `user`, `admin`, `Administrator` |
| `Dec 12 23:31:40` | Direct RDP reconnection initiated (`TCP 3389`) | `94.26.88.52` | `mts-dc` (`192.168.10.8`) |
| `Dec 13 03:17:54` | Unrelated inbound RDP (`TCP 3389`) probe observed | `92.118.57.209` | `mts-dc` (`192.168.10.8`) |
| `Dec 13 03:20:11` | Unrelated inbound web scan detected on `TCP 80` | `18.97.19.225` | `mts-dc` (`192.168.10.8`) |
| `Dec 13 03:20:50.373` | Internal/local network logon event recorded (`RemoteIP` blank) | `N/A (Local)` | `mts\guest` |
| `Dec 13 03:20:50.385` | Successful network logon (`LogonType: Network`) | `94.26.88.52` | `mts\administrator` |
| `Dec 13 03:20:51.811` | Successful network logon (`LogonType: Network`) | `94.26.88.52` | `mts\administrator` |
| `Dec 13 03:20:52.187` | Defender XDR triggers `Possible brute force activity` / `Possible logon breach` alerts | `94.26.88.52` | `mts-dc.mts.local` |
| `Dec 13 03:20:52.695` | Standard Windows session initialization (`smss.exe`, `csrss.exe`, `winlogon.exe`) | `Local` | `mts-dc.mts.local` |
| `Dec 13 10:34:02` | Follow-up inbound RDP connection (`RemoteDesktopConnection`) | `94.26.88.52` | `mts-dc` (`192.168.10.8`) |


---

## 🔎 Threat Hunting Queries (KQL)

The following Microsoft Defender Advanced Hunting queries were used to scope attacker activity and verify exposed ports:

### 1. Attacker IP Historical Pivot
```kusto
search in (DeviceLogonEvents, DeviceNetworkEvents, DeviceEvents, AlertEvidence)
"94.26.88.52"
| where Timestamp between (datetime(2026-12-12T00:00:00Z) .. datetime(2026-12-14T00:00:00Z))
| project Timestamp, $table, DeviceName, ActionType, AccountName, RemoteIP, AdditionalFields
| order by Timestamp asc
```
<img width="908" height="311" alt="Screenshot 2026-12-30 150418" src="https://github.com/user-attachments/assets/19dd1482-a0ae-4949-a22a-01c40fc4b5f2" />

<img width="869" height="239" alt="Screenshot 2026-12-30 144411" src="https://github.com/user-attachments/assets/17fa56ed-3981-4a32-b4b7-c1a3fe1f9a86" />


<img width="862" height="220" alt="Screenshot 2026-12-30 143849" src="https://github.com/user-attachments/assets/49846b56-78ff-4369-9b7f-dbfcd45bd9be" />


### 2. Scope Attacker IP Activity
```kusto
union DeviceNetworkEvents, DeviceLogonEvents
| where Timestamp between (datetime(2026-12-13 00:00:00) .. datetime(2026-12-13 23:59:59))
| where RemoteIP == "94.26.88.52"
| project Timestamp, DeviceName, ActionType, AccountName, LogonType, RemotePort, LocalPort
| sort by Timestamp asc
```

<img width="914" height="314" alt="image" src="https://github.com/user-attachments/assets/d265b6fa-b314-4a6f-b8a5-2381d497abbf" />


### 3. Verify Post-Exploitation Process Execution
```kusto
DeviceProcessEvents
| where Timestamp between (datetime(2026-12-13 03:20:00) .. datetime(2026-12-13 05:00:00))
| where AccountName in ("administrator", "guest")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| sort by Timestamp asc
```

<img width="910" height="296" alt="image" src="https://github.com/user-attachments/assets/38c470a7-da7a-44c8-85a2-766624b31d6a" />
---

### 4. Audit Publicly Exposed Ports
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
* **Unpopulated Destination Port on Logon Events:** `DeviceLogonEvents` recorded `LocalPort` as empty (and `0` for `RemotePort`) on the `94.26.88.52` authentication rows. While `DeviceNetworkEvents` and `DeviceEvents` confirmed that `94.26.88.52` connected via `TCP 3389` (RDP) alongside broader public exposure of Active Directory ports (`636`, `53`, `389`, `139`, `135`, `3268`, `49668`), the exact destination port used during the authentication handshake could not be verified from logon telemetry alone.

<img width="2993" height="685" alt="image" src="https://github.com/user-attachments/assets/7cfe5c11-7371-4802-804a-1dc8105541dd" />

---
## 🛠️ Recommendations

* **Block Malicious IP:** If applicable add `94.26.88.52` to Microsoft Defender custom IP block indicators (*Settings > Endpoints > Rules > Indicators*).
* **Reset Compromised Credentials:** Immediately execute a password reset for `mts\administrator` and revoke all active sign-in sessions. However do keep in mind it may disrupt availability services.
* **Enforce Strong Password Policy:** Implement complex password requirements across all domainS and privileged accounts.
* **Configure Account Lockout Policies:** Enforce account lockout thresholds to mitigate automated brute-force login attempts.
* **Restrict Perimeter Firewall Ports:** Block all inbound internet access to **TCP `3389` (RDP)** on `mts-dc` at the perimeter firewall/NSG, enforcing VPN or a secure jump host/Bastion for administrative access.
---
