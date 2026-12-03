# UC03 – Windows Account Creation

## Use case overview

| Attribute | Details |
|---|---|
| Use Case ID | UC03 |
| Name | New Windows User Account Created |
| Objective | Detect creation of a Windows user account that may be used for persistence or unauthorized access |
| Platform | Windows |
| Log source | Windows Security event log |
| Windows Event ID | `4720` |
| Wazuh rule | `100203` |
| MITRE ATT&CK | T1136.001 – Create Account: Local Account |
| Severity | Medium |

## Scenario

A new Windows user account is created on an endpoint. Account creation may be legitimate administrative work or an attempt to establish an additional account for continued access.

## Detection logic

Rule `100203` matches Windows events in the `windows` group where `win.system.eventID` is `4720`.

## Relevant evidence

- Windows Event ID (`4720`)
- Account name and account details available in the event
- Subject account that performed the creation
- Endpoint/agent name
- Event timestamp
- Wazuh rule ID (`100203`)

## False positives

- Authorized IT staff creating employee accounts.
- Software or provisioning workflows creating accounts.
- Lab or test account creation.

## Testing

Run the following command in an elevated PowerShell or Command Prompt on a lab Windows machine:

```powershell
net user testuser P@ssw0rd123! /add
```

Verify that Windows records Event ID `4720` and that Wazuh generates rule `100203`.

Cleanup after testing:

```powershell
net user testuser /delete
```

See the project's Windows detection test cases for additional validation notes.

## Expected result

Wazuh generates a Level 8 alert under rule `100203` when the account-creation event is collected and matches the rule.

## SOC triage guidance

1. Identify the newly created account.
2. Identify the subject account that created it.
3. Confirm whether the change was approved through the organization's account-management process.
4. Determine whether the account has administrative privileges or unusual group memberships.
5. Escalate unauthorized account creation for investigation.

## Limitations

Event ID `4720` indicates that an account was created. The event source and details should be reviewed to determine whether the account is local or domain-related. The mapped MITRE technique in this project's rule is T1136.001; validate that classification against the environment and event context.
