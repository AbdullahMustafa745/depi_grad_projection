# UC02 – Successful SSH Login After Brute Force

## Use case overview

| Attribute | Details |
|---|---|
| Use Case ID | UC02 |
| Name | Successful SSH Login After Brute Force |
| Objective | Identify a successful SSH authentication following detected brute-force activity |
| Platform | Linux |
| Log source | SSH authentication logs |
| Wazuh rule | `100102` |
| MITRE ATT&CK | T1078 – Valid Accounts |
| Severity | Critical |

## Scenario

A source IP generates repeated SSH authentication failures and subsequently authenticates successfully. This sequence may indicate that password guessing succeeded, although legitimate explanations are possible.

## Detection logic

Rule `100102` is designed to correlate:

- A successful SSH login matching parent rule `5715`.
- A prior brute-force alert matching rule `100100`.
- The same source IP for both events.
- The configured correlation timeframe of 300 seconds.

## Relevant evidence

- Source IP address (`srcip`)
- Username associated with the successful login
- Timestamp of the brute-force alert
- Timestamp of the successful login
- Matching rule IDs (`100100` and `100102`)

## False positives

- A legitimate user mistyping a password before successfully logging in.
- An administrator troubleshooting SSH access.
- Shared or NATed source addresses where multiple users appear to originate from one IP.

## Testing

1. Generate enough SSH failures to trigger rule `100100`.
2. From the same source IP, perform a successful SSH login within five minutes.
3. Verify that the successful event matches parent rule `5715`.
4. Confirm that rule `100102` is generated.
5. Record both events and compare their source IPs and timestamps.

See the project's Linux detection test cases for the command examples.

## Expected result

Wazuh generates a Level 14 alert under rule `100102` when the successful login satisfies the configured correlation conditions.

## SOC triage guidance

1. Confirm the successful login's username, source IP, and destination host.
2. Review the failed attempts immediately preceding the login.
3. Determine whether the account owner recognizes the activity.
4. Check for unusual commands, privilege escalation, or other activity after login.
5. Escalate suspected account compromise and follow the organization's containment procedure.

## Limitations

A successful login after failed attempts is suspicious but is not definitive proof of compromise. The rule depends on the successful event matching rule `5715`, the prior brute-force event being available for correlation, and both events having the same decoded source IP.
