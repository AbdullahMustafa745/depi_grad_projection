# UC05 – Possible Data Exfiltration Tool Execution

## Use case overview

| Attribute | Details |
|---|---|
| Use Case ID | UC05 |
| Name | Possible Data Exfiltration Utility Execution |
| Objective | Identify execution of selected command-line utilities that could be used to transfer data |
| Platform | Linux |
| Log source | Auditd command execution events |
| Wazuh rule | `100114` |
| MITRE ATT&CK | T1048 – Exfiltration Over Alternative Protocol |
| Severity | Medium–High |

## Scenario

An attacker may use command-line utilities to move data from a compromised host to another system. Utilities such as `rclone`, `scp`, `nc`, `ncat`, `ftp`, and `sftp` also have legitimate administrative uses.

## Detection logic

Rule `100114` is designed to match events in the `audit_command` group where the decoded field `audit.command` exactly matches one of the configured utility names:

- `rclone`
- `scp`
- `nc`
- `ncat`
- `ftp`
- `sftp`

The event must be collected and decoded by Wazuh with the expected group and field.

## Relevant evidence

- Executed command (`audit.command`)
- User and process information, when available
- Source/destination information, if captured by other telemetry
- Host and event timestamp
- Wazuh rule ID (`100114`)

## False positives

- Administrators using `scp` or `sftp` for approved file transfers.
- Network troubleshooting using `nc` or `ncat`.
- Approved backup or synchronization jobs using `rclone`.
- Routine FTP activity in legacy environments.

## Testing

Run a connection-check command in an authorized lab:

```bash
nc -zv 192.168.56.102 443
```

Replace the destination with a test host you control.

Verify that:

1. Auditd records execution of `nc`.
2. Wazuh receives and decodes the event into the `audit_command` group.
3. The decoded `audit.command` field is exactly `nc`.
4. Rule `100114` is generated.

## Expected result

Wazuh generates a Level 9 alert under rule `100114` when the command-execution event satisfies the configured group and field conditions.

## SOC triage guidance

1. Identify the user and host that executed the utility.
2. Review the full command line and process context if available.
3. Determine the destination and amount/type of data transferred using relevant network and endpoint telemetry.
4. Check whether the activity is associated with an approved administrative or backup task.
5. Escalate unexplained or unauthorized transfers for investigation.

## Limitations

Execution of a listed utility is not proof of data exfiltration. The `nc -zv` test performs a connection check and does not transfer file contents. Rule `100114` is a utility-execution detection; confirming exfiltration requires additional evidence such as network flow, proxy, firewall, or endpoint telemetry. The MITRE mapping should be reviewed against the observed behavior before treating the alert as confirmed T1048 activity.
