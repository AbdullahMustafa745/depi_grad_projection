# UC01 – SSH Brute Force

## Use case overview

| Attribute | Details |
|---|---|
| Use Case ID | UC01 |
| Name | SSH Brute Force |
| Objective | Detect repeated SSH authentication failures that may indicate password guessing |
| Platform | Linux |
| Log source | SSH authentication logs (`/var/log/auth.log` or `/var/log/secure`, depending on distribution) |
| Wazuh rules | `100100`, `100101` |
| MITRE ATT&CK | T1110.001 – Password Guessing |
| Severity | High |

## Scenario

An attacker repeatedly attempts to authenticate to a Linux host over SSH. The attempts may target an existing username or use invalid usernames.

## Detection logic

- Rule `100100` correlates SSH authentication failures matching parent rule `5760`.
- Rule `100101` correlates invalid-user SSH authentication failures matching parent rule `5710`.
- Both rules use source-IP correlation and a frequency/time window.
- The tuned threshold documented for this project is 12 matching failures from the same source IP within 120 seconds. Confirm that the deployed Wazuh rules use this threshold.

## Relevant evidence

- Source IP address (`srcip`)
- Target username, when available
- Event timestamp
- Parent rule match (`5760` or `5710`)
- Custom alert rule ID (`100100` or `100101`)

## False positives

- A legitimate user repeatedly mistyping a password.
- An administrator testing credentials.
- An application or automation using an outdated SSH password.

## Testing

1. Generate repeated failed SSH attempts against the lab host.
2. Test an existing username and a nonexistent username separately.
3. Confirm that the expected parent rules match the generated events.
4. Confirm that the custom correlation rule fires when the configured threshold is reached.
5. Record the alert, source IP, username, and timestamps.

See the project's Linux detection test cases for the command examples.

## Expected result

Wazuh generates an alert under rule `100100` for repeated failures involving the normal SSH failure path, or rule `100101` for the invalid-user failure path, when the configured correlation conditions are met.

## SOC triage guidance

1. Identify the source IP and target account.
2. Determine whether the source is a known administrator, scanner, or authorized system.
3. Review surrounding authentication events for successful logins.
4. Check whether multiple accounts or hosts are being targeted.
5. Escalate or contain according to the organization's incident-response procedure if activity is unauthorized.

## Limitations

An alert indicates repeated authentication failures; it does not by itself prove that an account was compromised. Validate the actual decoded events and parent-rule matches in the deployed Wazuh version.
