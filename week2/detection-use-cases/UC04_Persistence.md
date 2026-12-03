# UC04 – Persistence Detection

## Use case overview

| Attribute | Details |
|---|---|
| Use Case ID | UC04 |
| Name | Cron and Windows Service Persistence |
| Objective | Detect changes that may establish persistence through scheduled tasks or services |
| Platforms | Linux and Windows |
| Log sources | Linux Auditd events; Windows System event log |
| Wazuh rules | `100120`, `100205` |
| MITRE ATT&CK | T1053.003 – Cron; T1543.003 – Windows Service |
| Severity | High |

## Scenario

An intruder may attempt to maintain access by configuring a scheduled cron job on Linux or installing a new service on Windows. Both mechanisms are also used legitimately by administrators and software installers.

## Detection logic

### Linux – Cron activity

Rule `100120` matches events in the `audit` group where `audit.key` equals `persistence_cron`.

The Linux endpoint must have Auditd monitoring configured for the relevant cron locations, with the audit key `persistence_cron`. Wazuh must receive and decode the event.

### Windows – Service installation

Rule `100205` matches Windows events in the `windows` group where `win.system.eventID` is `7045`, indicating a service was installed.

## Relevant evidence

**Linux:**
- Auditd event and `audit.key`
- File path associated with the cron change
- User/process responsible, if available
- Event timestamp

**Windows:**
- Event ID `7045`
- Service name and service image path, if available
- Account or subject details, if available
- Endpoint and event timestamp

## False positives

- Legitimate cron configuration changes by administrators.
- Software installation or updates that create services.
- Approved system-management and deployment tools.

## Testing

### Linux

Create a temporary cron file and add a harmless command:

```bash
sudo touch /etc/cron.d/test2
echo "* * * * * root id" | sudo tee /etc/cron.d/test
```

Verify that Auditd records the activity with the expected `persistence_cron` key and that Wazuh generates rule `100120`.

Cleanup:

```bash
sudo rm -f /etc/cron.d/test /etc/cron.d/test2
```

### Windows

Run in an elevated Command Prompt or PowerShell on a lab VM:

```powershell
sc.exe create TestSvc binPath= "C:\Windows\System32\cmd.exe"
```

Verify that Windows generates System event ID `7045` and Wazuh generates rule `100205`.

Cleanup:

```powershell
sc.exe delete TestSvc
```

The test service is for event-generation testing; it is not intended to be a functional Windows service.

## Expected result

- Linux cron activity triggers rule `100120` (Level 11) when the expected Auditd event and key are present.
- Windows service installation triggers rule `100205` (Level 9) when Event ID `7045` is collected and matches the rule.

## SOC triage guidance

1. Identify the affected host and the user/process responsible for the change.
2. Review the cron entry or service name and executable path.
3. Determine whether the change was authorized.
4. Check the executable's location, signature, ownership, and surrounding activity as appropriate.
5. Escalate suspicious persistence changes and follow the organization's containment procedure.

## Limitations

These rules detect specific audit-key activity and service-installation events. They do not detect every persistence technique. An event alone does not establish malicious intent; validate the change against approved administration and software-deployment activity.
