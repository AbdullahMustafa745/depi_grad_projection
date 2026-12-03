# MITRE ATT&CK Mapping in Wazuh

**SOC Project Report**  
**Date:** December 3, 2026  
**Scope:** Windows and Ubuntu custom rules

## 1. Overview

MITRE ATT&CK is a public knowledge base of attacker behavior. A **tactic** describes the attacker's goal (why), while a **technique** describes how the attacker achieves that goal. For example, Brute Force (`T1110`) is a technique under the Credential Access tactic.

## 2. How Detection Works in Wazuh

1. The Wazuh Agent collects logs from the endpoint and sends them to the Wazuh Manager.
2. The Manager decodes each event and compares it with the configured rules.
3. When a rule matches, Wazuh generates an alert containing a rule ID, level, and description.
4. If the rule contains a `<mitre>` tag, the technique ID is added to the alert.
5. The MITRE ATT&CK dashboard automatically groups these alerts by tactic and technique.

The technique ID is added inside the rule using a MITRE tag. Example from the report:

```xml
<rule id="100202" level="12">
  <if_group>windows</if_group>
  <field name="win.system.eventID">^1102$</field>
  <description>UC2: Security audit log cleared</description>
  <mitre><id>T1070.001</id></mitre>
  <group>defense_evasion,</group>
</rule>
```

<img width="907" height="514" alt="MITRE tags inside Windows_Rules xml" src="https://github.com/user-attachments/assets/8de1fa32-bb5d-4a06-a618-8c087ae3e166" />
                
                 Figure 1: MITRE tags inside Windows_Rules.xml.


## 3. Windows Rule Mapping

| Rule ID | Level | Detection | MITRE Technique | Tactic |
|---|---:|---|---|---|
| `100200` | 5 | Failed logon (Event 4625) | `T1110` | Credential Access |
| `100201` | 10 | UC1: Brute force, 6 failures in 2 min | `T1110` | Credential Access |
| `100202` | 12 | UC2: Security audit log cleared (Event 1102) | `T1070.001` | Defense Evasion |
| `100203` | 8 | UC3: New local user account (Event 4720) | `T1136.001` | Persistence |
| `100205` | 9 | UC5: New service installed (Event 7045) | `T1543.003` | Persistence, Privilege Escalation |
| `100206` | 10 | UC6: PowerShell download command | `T1059.001`, `T1105` | Execution; Command and Control |
| `100207` | 10 | UC7: Suspicious PowerShell URL | `T1059.001`, `T1105` | Execution; Command and Control |
| `100208` | 8 | UC8: Security and user discovery | `T1518.001`, `T1087.001`, `T1016` | Discovery |

## 4. Ubuntu Rule Mapping

| Rule ID | Level | Detection | MITRE Technique | Tactic |
|---|---:|---|---|---|
| `100100` | 10 | UC1: SSH brute force, 6 failures in 2 min | `T1110.001` | Credential Access |
| `100115` | 10 | UC1: SSH brute force with invalid users | `T1110.001` | Credential Access |
| `100102` | 14 | UC2: SSH login success after brute force | `T1078` | Initial Access, Persistence, Privilege Escalation, Defense Evasion |
| `100114` | 9 | UC5: Possible exfiltration tool (`rclone`, `scp`, `nc`, `ftp`, `sftp`) | `T1048` | Exfiltration |
| `100120` | 11 | UC4: Write to cron location | `T1053.003` | Execution, Persistence, Privilege Escalation |

## 5. Detection Examples from the Wazuh Dashboard

The source report includes screenshots from the Windows lab showing alerts mapped automatically in the MITRE ATT&CK **Framework** tab.

### 5.1 Failed Logon – T1110 Brute Force

A wrong password creates Windows Event ID `4625`. The report shows **35 alerts** under `T1110` (Credential Access) over the last 90 days.

Dashboard filter:

```text
rule.id: "100200" AND rule.mitre.id: *
```

<img width="1107" height="570" alt="1" src="https://github.com/user-attachments/assets/d40de049-0357-475a-b9a7-95956f7a4dc0" />

*Figure 2 (page 2) shows Rule `100200` mapped to `T1110` in the Framework tab.*

### 5.2 Security Log Clearing – T1070.001

Clearing the Windows Security log creates Event ID `1102`. The report shows **4 alerts** under `T1070.001` (Defense Evasion).

Dashboard filter:

```text
rule.id: "100202" AND rule.mitre.id: *
```
<img width="840" height="433" alt="image" src="https://github.com/user-attachments/assets/276cbad7-dd85-4ce5-8677-57e2e34acfcd" />

*Figure 3 (page 3) shows Rule `100202` mapped to `T1070.001`.*

### 5.3 PowerShell – T1059.001 and T1105

A PowerShell script block containing a suspicious URL or file name triggers the rule. The report shows:

- **115 alerts** under `T1059.001` (Execution).
- **1 alert** under `T1105` (Command and Control).

Dashboard filter:

```text
rule.id: "100207" AND rule.mitre.id: *
```

<img width="840" height="442" alt="image" src="https://github.com/user-attachments/assets/2a0d4fa4-4e03-4ead-9530-84d4ba0bd64d" />

*Figure 4 (page 3) shows Rule `100207` mapped to `T1059.001` and `T1105`.*

### 5.4 Alert Details

Selecting a technique in the Framework tab opens its associated alerts. The report notes that the alert details include the time, agent, tactic, level, and rule ID. Alerts from both PowerShell rules (`100206` and `100207`) appear under the PowerShell technique.

<img width="810" height="504" alt="image" src="https://github.com/user-attachments/assets/8f63259d-5d5b-4511-ae47-876ea38973ec" />

*Figure 5 (page 4) shows the alerts listed under the PowerShell technique.*

## 6. Summary

Adding MITRE technique IDs to custom Wazuh rules allows Wazuh to classify alerts automatically. This helps analysts understand the behavior represented by an alert, prioritize investigations, and identify which ATT&CK techniques are covered by the configured detection rules.

---

**Source:** `MITRE_Mapping_Wazuh_Report.docx` (4 pages, December 3, 2026).
