# Windows Detection Rules – Test Cases

These test cases validate the custom Wazuh Windows rules for failed logons, brute-force activity, account creation, service installation, and Security event-log clearing.

> **Lab safety:** Run these tests only on a Windows VM or other system you are authorized to administer. Use an elevated PowerShell session where indicated. Run the Security log-clearing test (`100202`) last because it removes the current Security event log.

## Rule 100200 / 100201 – Failed Logons and Windows Brute Force

**Objective:** Generate repeated failed network logons and verify that Wazuh detects individual failures and correlates repeated failures from the same source IP.

**Run in PowerShell:**

```powershell
1..8 | ForEach-Object {
    net use \\localhost\IPC$ /user:fakeuser WrongPass123 2>$null
}
```

**Expected behavior:**

- The attempts may generate Windows Security event ID `4625` (failed logon).
- Rule `100200` should alert on matching failed-logon events (Level 5).
- Rule `100201` should alert after six matching failures within 120 seconds from the same IP address (Level 10).

**Validation notes:**

- Confirm that Windows is auditing failed logon events.
- Check that the Security log is being collected by the Wazuh agent.
- Inspect the decoded `win.eventdata.ipAddress` field. The rule `100201` depends on this field being present and consistent across the events.
- A local `IPC$` attempt may be represented differently depending on the Windows configuration. If no event `4625` appears, inspect the Windows Security log and use a controlled failed network logon that produces the required event.

## Rule 100203 – New Local User Account

**Objective:** Detect creation of a local Windows user account.

**Run in an elevated PowerShell or Command Prompt:**

```powershell
net user testuser P@ssw0rd123! /add
```

**Expected behavior:**

- Windows should create the local account if the command succeeds.
- Windows Security event ID `4720` should be generated.
- Wazuh should trigger rule `100203` (Level 8).

**Cleanup:**

```powershell
net user testuser /delete
```

## Rule 100205 – New Windows Service Installed

**Objective:** Detect installation of a new Windows service.

**Run in an elevated Command Prompt or PowerShell:**

```powershell
sc.exe create TestSvc binPath= "C:\Windows\System32\cmd.exe"
```

**Expected behavior:**

- The service should be created if the command succeeds.
- Windows System event ID `7045` should be generated.
- Wazuh should trigger rule `100205` (Level 9).

**Note:** This test creates the service but does not need to start it. The specified executable is for a lab detection test; service startup may fail because `cmd.exe` is not a proper Windows service executable.

**Cleanup:**

```powershell
sc.exe delete TestSvc
```

## Rule 100202 – Security Audit Log Cleared

**Objective:** Verify detection when the Windows Security event log is cleared.

**Run this test LAST in an elevated PowerShell or Command Prompt:**

```powershell
wevtutil cl Security
```

**Expected behavior:**

- The Security event log is cleared.
- Windows should generate event ID `1102` to record that the audit log was cleared.
- Wazuh should trigger rule `100202` (Level 12), provided the event is collected and decoded.

> **Warning:** Clearing the Security log removes its existing entries. Export or otherwise preserve any evidence you need before running this test. Perform it only in a disposable lab VM.

## Test Results Checklist

| Rule ID | Test case | Expected Windows event ID | Expected Wazuh level |
|---|---|---:|---:|
| `100200` | Failed Windows logon | 4625 | 5 |
| `100201` | Six failed logons from the same IP within 120 seconds | 4625 (correlated) | 10 |
| `100203` | Local user account created | 4720 | 8 |
| `100205` | New service installed | 7045 | 9 |
| `100202` | Security audit log cleared | 1102 | 12 |

## Verification

For each test, verify the following in the Windows Event Viewer and Wazuh dashboard:

1. The expected Windows event ID was generated.
2. The Wazuh agent collected the relevant event channel (Security or System).
3. The event was decoded with the fields expected by the custom rule.
4. The alert contains the expected custom rule ID and severity.

**Important:** A command completing successfully does not guarantee that Wazuh will generate an alert. Confirm Windows audit policy, event-channel collection, decoded field names, and rule correlation behavior in your lab.
