# Windows PowerShell Logging and Wazuh Detection Rules

## 1. Overview

This document describes the PowerShell logging requirements and the two Wazuh detection rules used to identify suspicious PowerShell download activity.

The rules cover:
- **Module Logging** — PowerShell Event ID `4103`.
- **Script Block Logging** — PowerShell Event ID `4104`.

## 2. PowerShell Logging Requirements

Both logging features must be enabled on the Windows endpoint.

### 2.1 Enable Module Logging

Module Logging records pipeline execution details from PowerShell modules. The supplied Wazuh rule uses Event ID `4103`.

Enable it through Group Policy:

1. Open `gpedit.msc`.
2. Navigate to:

   `Computer Configuration > Administrative Templates > Windows Components > Windows PowerShell`

3. Open **Turn on Module Logging**.
4. Set it to **Enabled**.
5. Under **Options**, enable logging for the required modules. To log all modules, use `*`.
6. Apply the policy.

### 2.2 Enable Script Block Logging

Script Block Logging records the contents of PowerShell script blocks. The supplied Wazuh rule uses Event ID `4104`.

Enable it through Group Policy:

1. Open `gpedit.msc`.
2. Navigate to:

   `Computer Configuration > Administrative Templates > Windows Components > Windows PowerShell`

3. Open **Turn on PowerShell Script Block Logging**.
4. Set it to **Enabled**.
5. Apply the policy.

### 2.3 Verify the PowerShell Operational Log

On the Windows endpoint, open:

`Event Viewer > Applications and Services Logs > Microsoft > Windows > PowerShell > Operational`

Confirm that PowerShell events are being recorded, including:
- Event ID `4103` — Module Logging.
- Event ID `4104` — Script Block Logging.

The Wazuh agent must collect the `Microsoft-Windows-PowerShell/Operational` channel.
<img width="467" height="216" alt="image" src="https://github.com/user-attachments/assets/7e7f345e-f042-47c0-aa5c-80e7a3b23a76" />


## 3. Wazuh Detection Rules

The following rules detect suspicious download-related activity in PowerShell logs.

### 3.1 Rule 100206 — Suspicious PowerShell Download Command

| Property | Value |
|---|---|
| Rule ID | `100206` |
| Level | `10` |
| Use case | UC6 |
| Event ID | `4103` |
| Logging type | Module Logging |
| MITRE ATT&CK | `T1059.001`, `T1105` |

**Detection logic:** The rule checks the PowerShell event payload for any of these patterns:

- `Invoke-WebRequest`
- `Start-BitsTransfer`
- `DownloadString`
- `DownloadFile`
- `Net.WebClient`

**Rule definition:**

```xml
<rule id="100206" level="10">
  <if_sid>60009, 91801</if_sid>
  <field name="win.system.eventID">^4103$</field>
  <field name="win.eventdata.payload" type="pcre2">(?i)(Invoke-WebRequest|Start-BitsTransfer|DownloadString|DownloadFile|Net\.WebClient)</field>
  <description>UC6: Suspicious PowerShell download command detected through Module Logging</description>
  <mitre>
    <id>T1059.001</id>
    <id>T1105</id>
  </mitre>
  <group>powershell,module_logging,suspicious_download,</group>
</rule>
```

### 3.2 Rule 100207 — Suspicious PowerShell Script Block

| Property | Value |
|---|---|
| Rule ID | `100207` |
| Level | `10` |
| Use case | UC7 |
| Event ID | `4104` |
| Logging type | Script Block Logging |
| MITRE ATT&CK | `T1059.001` |

**Detection logic:** The rule checks the script block text for any of these patterns:

- `http://` or `https://`
- `Invoke-WebRequest`
- `DownloadString`
- `EncodedCommand`
- `Net.WebClient`

**Rule definition:**

```xml
<rule id="100207" level="10">
  <if_sid>60009, 91802, 91816, 91820</if_sid>
  <field name="win.system.eventID">^4104$</field>
  <field name="win.eventdata.scriptBlockText" type="pcre2">(?i)(https?://|Invoke-WebRequest|DownloadString|EncodedCommand|Net\.WebClient)</field>
  <description>UC7: PowerShell Script Block containing a suspicious URL or download cradle detected</description>
  <mitre>
    <id>T1059.001</id>
  </mitre>
  <group>powershell,script_block,url_detection,</group>
</rule>
```

## 4. Rule Summary

| Rule ID | Level | What it detects |
|---|---:|---|
| `100206` | 10 | Module Logging (Event ID 4103): download-related commands such as `Invoke-WebRequest`, `DownloadString`, or BITS transfer. |
| `100207` | 10 | Script Block Logging (Event ID 4104): URLs, download cradles, or encoded commands inside a script block. |

## 5. Requirements Checklist

- [ ] PowerShell Module Logging is enabled.
- [ ] PowerShell Script Block Logging is enabled.
- [ ] The Windows PowerShell Operational channel is enabled and recording events.
- [ ] The Wazuh agent collects `Microsoft-Windows-PowerShell/Operational`.
- [ ] Rules `100206` and `100207` are added to the Wazuh custom rules configuration.
- [ ] The rules are tested against representative PowerShell events.

## 6. Notes

- These rules depend on the specified PowerShell logging features and event channel being available to Wazuh.
- Rule `100206` inspects `win.eventdata.payload` in Event ID `4103`.
- Rule `100207` inspects `win.eventdata.scriptBlockText` in Event ID `4104`.
- The supplied rule definitions are reproduced as provided. Confirm that the parent rule IDs and decoded field names match the events in your Wazuh environment before deployment.
