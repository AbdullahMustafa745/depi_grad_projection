# Windows PowerShell Logging and Detection Engineering Using Wazuh

**SOC Project Report**  
**Date:** December 3, 2026  
**Wazuh version:** 4.14.11  
**Endpoint:** DESKTOP-D91IKCJ

## 1. Use Case Summary

| Use Case | Detection | Log Source | Rule ID | Level |
|---|---|---|---:|---:|
| UC6 | Suspicious PowerShell download commands | Module Logging (Event ID 4103) | `100206` | 10 |
| UC7 | Suspicious URLs and file names in script blocks | Script Block Logging (Event ID 4104) | `100207` | 10 |
| UC8 | Security and user discovery | Transcription (TXT files) | `100208` | 8 |

## 2. Test Matrix

| Test | Test commands | Expected result | Status |
|---|---|---|---|
| T-UC6 | `Invoke-WebRequest -Uri "https://example.com" -OutFile "$env:TEMP\test.html"`<br>`Start-BitsTransfer -Source "https://example.com" -Destination "$env:TEMP\bits.html"`<br>`(New-Object Net.WebClient).DownloadString("https://example.com")` | Alert `100206`, level 10 | Passed |
| T-UC7 | `Invoke-WebRequest -Uri "https://bit.ly/test"`<br>`Invoke-WebRequest -Uri "http://192.168.1.10:8080/file"`<br>`Start-Process "installer.exe"` | Alert `100207`, level 10 | Passed |
| T-UC8 | `Get-MpPreference`<br>`Get-LocalUser`<br>`Get-NetIPAddress` | Alert `100208`, level 8 | Passed |

## 3. Project Overview

This implementation monitors PowerShell activity on a Windows 10 endpoint with a Wazuh Agent and uses custom rules to detect potentially suspicious behavior. Logs are forwarded to the Wazuh Manager, and the rules alert on specific activities instead of every PowerShell command.

### Lab environment

| Component | Configuration |
|---|---|
| SIEM platform | Wazuh 4.14.11 |
| Wazuh Manager | Wazuh VM |
| Endpoint | Windows 10 Pro VM |
| Wazuh Agent ID | `003` |
| Endpoint name | `DESKTOP-D91IKCJ` |
| Agent IP | `192.168.67.139` |
| PowerShell logging | Module Logging, Script Block Logging, Transcription |

## 4. Enabling PowerShell Logging

All three mechanisms were enabled through the Windows Local Group Policy Editor.

### 4.1 Open Local Group Policy Editor

1. Press **Win + R**.
2. Type `gpedit.msc` and press Enter.
3. Navigate to:

   `Computer Configuration → Administrative Templates → Windows Components → Windows PowerShell`

### 4.2 Module Logging

Module Logging records module and pipeline activity, including command invocations and parameter binding. It generates Event ID `4103` in the `Microsoft-Windows-PowerShell/Operational` channel.

1. Open **Turn on Module Logging**.
2. Select **Enabled**.
3. Configure the module names to log. Use `*` to log all modules.
4. Apply the changes.

### 4.3 Script Block Logging

Script Block Logging records the contents of script blocks processed by PowerShell. It generates Event ID `4104` in the same Operational channel.

1. Open **Turn on PowerShell Script Block Logging**.
2. Select **Enabled**.
3. Apply the changes.

### 4.4 PowerShell Transcription

Transcription records PowerShell session input and output in text files.

1. Open **Turn on PowerShell Transcription**.
2. Select **Enabled**.
3. Set the output directory to `C:\PSTranscripts`.
4. Enable **Include invocation headers**.
5. Click **Apply** and **OK**.

Create the output directory:

```powershell
New-Item -ItemType Directory -Path "C:\PSTranscripts" -Force
```

Open a new PowerShell session and run several commands. Transcript files should appear in date-based folders, such as `C:\PSTranscripts\20261201\`, confirming that transcription is working.

<img width="1016" height="585" alt="image" src="https://github.com/user-attachments/assets/72cea794-f6e7-45a3-af59-6ff2276629df" />

*Figure 1 in the source report (page 2) shows Module Logging, Script Block Logging, and Transcription enabled in Group Policy.*

## 5. Wazuh Log Collection

### 5.1 Open the Agent Configuration

Open Command Prompt as Administrator and run:

```cmd
notepad "C:\Program Files (x86)\ossec-agent\ossec.conf"
```

### 5.2 Collect the PowerShell Operational Channel

Add the following block inside the existing `<ossec_config>` element:

```xml
<localfile>
  <location>Microsoft-Windows-PowerShell/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

### 5.3 Collect Transcript Files

This block collects TXT files from the date-based subfolders:

```xml
<localfile>
  <location>C:\PSTranscripts\*\*.txt</location>
  <log_format>syslog</log_format>
</localfile>
```

### 5.4 Restart the Wazuh Agent

Run PowerShell as Administrator:

```powershell
Restart-Service -Name WazuhSvc
Get-Service -Name WazuhSvc
```

The expected service status is `Running`.

## 6. Log Verification

### 6.1 Verify Transcript Files

Check the generated files under `C:\PSTranscripts`. A transcript should contain session information and the commands executed in that session.

### 6.2 Verify Events in Wazuh

1. Open **Wazuh Dashboard → Threat Hunting → Events**.
2. Search for the following queries.
3. Inspect the JSON fields in the document details panel.

```text
agent.id: "003" AND data.win.system.eventID: 4103
agent.id: "003" AND data.win.system.eventID: 4104
```

## 7. Custom Detection Rules

Add the rules on the Wazuh Manager in:

`/var/ossec/etc/rules/local_rules.xml`

Place them inside a `<group>` element, then restart the manager:

```bash
sudo systemctl restart wazuh-manager
```

### 7.1 UC6 – Suspicious PowerShell Download Activity

**Objective:** Detect commands associated with downloading files or transferring tools from external sources.

The rule matches Event ID `4103` content against `Invoke-WebRequest`, `Start-BitsTransfer`, `DownloadString`, `DownloadFile`, and `Net.WebClient`.

```xml
<rule id="100206" level="10">
  <if_group>windows</if_group>
  <field name="win.system.channel">^Microsoft-Windows-PowerShell/Operational$</field>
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

**Test commands:**

```powershell
Invoke-WebRequest -Uri "https://example.com" -OutFile "$env:TEMP\test.html"
Start-BitsTransfer -Source "https://example.com" -Destination "$env:TEMP\bits.html"
(New-Object Net.WebClient).DownloadString("https://example.com")
(New-Object Net.WebClient).DownloadFile("https://example.com", "$env:TEMP\file.html")
```

**Expected result:** Alert `100206` when the event contains one of the listed patterns.

### 7.2 UC7 – Suspicious PowerShell URL Detection

**Objective:** Detect suspicious URLs and file names in Script Block Logging events (Event ID `4104`), including:

- Shortened URLs such as `bit.ly`, `tinyurl.com`, `t.co`, and `is.gd`.
- URLs containing an IP address.
- `installer.exe`.
- Script or executable-related extensions: `.ps1`, `.bat`, `.cmd`, `.vbs`, `.js`, `.hta`, and `.dll`.

```xml
<rule id="100207" level="10">
  <if_group>windows</if_group>
  <field name="win.system.channel">^Microsoft-Windows-PowerShell/Operational$</field>
  <field name="win.system.eventID">^4104$</field>
  <field name="win.eventdata.scriptBlockText" type="pcre2">(?i)(https?://[a-z0-9-]*\.?(?:bit\.ly|tinyurl\.com|t\.co|is\.gd)(?:/[^\s"'&lt;&gt;]*)?|installer\.exe|\.ps1|\.bat|\.cmd|\.vbs|\.js|\.hta|\.dll|https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/[^\s"'&lt;&gt;]*)?)</field>
  <description>UC7: Suspicious PowerShell URL detected</description>
  <mitre>
    <id>T1059.001</id>
    <id>T1105</id>
  </mitre>
  <group>powershell,script_block,suspicious_url,</group>
</rule>
```

**Test commands:**

```powershell
Invoke-WebRequest -Uri "https://bit.ly/test"
Invoke-WebRequest -Uri "http://192.168.1.10:8080/file"
Start-Process "installer.exe"
.\test.ps1
```

**Expected result:** Alert `100207` when `scriptBlockText` contains one of the listed patterns.

### 7.3 UC8 – PowerShell Security and User Discovery

**Objective:** Detect discovery of security settings, local users and groups, and network configuration.

The rule searches for the listed cmdlets only in logs whose location contains `PSTranscripts`.

```xml
<rule id="100208" level="8">
  <location type="pcre2">PSTranscripts</location>
  <match type="pcre2">(?i)\b(Get-MpPreference|Get-MpComputerStatus|Get-LocalUser|Get-LocalGroupMember|Get-LocalGroup|Get-NetFirewallProfile|Get-NetIPAddress)\b</match>
  <description>UC8: PowerShell Transcription - Security and User Discovery detected</description>
  <mitre>
    <id>T1518.001</id>
    <id>T1087.001</id>
    <id>T1016</id>
  </mitre>
  <group>powershell,discovery,transcription,</group>
</rule>
```

**Test commands:**

```powershell
Get-MpPreference
Get-MpComputerStatus
Get-LocalUser
Get-LocalGroup
Get-LocalGroupMember -Group "Administrators"
Get-NetFirewallProfile
Get-NetIPAddress
```

**Expected result:** Alert `100208` when a log from a transcript file contains one of the listed cmdlets.

## 8. Detection Results

The updated rules were tested on `DESKTOP-D91IKCJ`, and the test commands in Section 2 generated alerts. The source report's dashboard screenshot (page 6) shows UC7 alerts for Rule `100207` at Level 10 on December 3, 2026.

| Rule ID | Detection | Level | Visible alert times (Dec 3) |
|---:|---|---:|---|
| `100207` | Suspicious PowerShell URL | 10 | `21:30:44`, `21:30:48`, `21:32:50` |

<img width="960" height="200" alt="image" src="https://github.com/user-attachments/assets/93d111ca-70d3-4738-8f6a-0d47d449e392" />

*Figure 2 in the source report (page 6) shows the UC7 alerts in the Wazuh Dashboard after the rule update.*

## 9. Summary

Module Logging, Script Block Logging, and PowerShell Transcription were enabled and integrated with Wazuh. Custom rules for suspicious downloads, suspicious URLs and file names, and security and user discovery generated alerts during testing. This approach demonstrates how PowerShell logs can support behavior-focused detections.

---

**Source:** `PowerShell_Detection_Wazuh_Report.docx` (6 pages, December 3, 2026).
