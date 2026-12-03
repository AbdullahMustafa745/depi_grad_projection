# Linux Detection Rules – Test Cases

These test cases validate the custom Wazuh Linux rules for SSH brute-force attempts, successful logins after brute force, cron-based persistence, and possible use of data-transfer utilities.

> **Lab safety:** Run these tests only on a Linux VM or another system you are authorized to administer. Use a disposable lab environment where possible.

## Rule 100100 – SSH Brute Force

**Objective:** Generate at least six SSH authentication failures from the same source IP within 120 seconds.

**Run in a Linux terminal:**

```bash
for i in {1..5}; do
    ssh "$USER"@localhost
done
```

**Test procedure:**

1. Enter an incorrect password during the SSH prompts.
2. Generate at least six failed authentication events within two minutes.
3. If necessary, repeat the attempts until six matching failures are recorded.

**Expected behavior:**

- SSH authentication failures should be recorded.
- Wazuh should trigger rule `100100` (Level 10) when six events matching parent rule `5760` are correlated from the same source IP within 120 seconds.

**Validation notes:**

- Confirm that SSH authentication logs are collected by the Wazuh agent.
- Verify that the events match rule `5760`.
- Check that the decoded `srcip` field is populated consistently.

## Rule 100115 – SSH Brute Force Using Invalid Users

**Objective:** Detect repeated SSH authentication attempts using a nonexistent username.

**Run in a Linux terminal:**

```bash
for i in {1..5}; do
    ssh fakeuser@localhost
done
```

**Test procedure:**

1. Attempt to connect using the nonexistent username `fakeuser`.
2. Generate at least six matching authentication failure events within 120 seconds.

**Expected behavior:**

- SSH should reject authentication for the nonexistent account.
- Wazuh should trigger rule `100115` (Level 10) when six events matching parent rule `5710` are correlated from the same source IP within 120 seconds.

**Validation notes:**

- Verify that the events match rule `5710`.
- Confirm that the same source IP is present in the decoded events.

## Rule 100102 – Successful SSH Login After Brute Force

**Objective:** Detect a successful SSH login from the same source IP after a brute-force detection.

**Test procedure:**

1. Run the Rule `100100` test first and confirm that it triggers.
2. Within five minutes, connect using a valid username:

```bash
ssh "$USER"@localhost
```

3. Enter the correct password and complete the login.

**Expected behavior:**

- Wazuh should trigger rule `100102` (Level 14) when a successful login matching rule `5715` follows rule `100100` within the configured correlation window and comes from the same source IP.

**Validation notes:**

- Confirm that the successful login matches rule `5715`.
- Confirm that both events have the same decoded `srcip`.
- Check that the brute-force alert is available to the correlation rule during the configured timeframe.

## Rule 100120 – Cron Persistence

**Objective:** Test detection of writes to cron locations that may be used to establish scheduled execution.

**Run in a Linux terminal:**

Create a test file:

```bash
sudo touch /etc/cron.d/test2
```

Add a harmless scheduled command:

```bash
echo "* * * * * root id" | sudo tee /etc/cron.d/test
```

**Expected behavior:**

- A file is created under `/etc/cron.d/`.
- Auditd records the relevant file activity if the appropriate audit watch or rule is configured.
- Wazuh should trigger rule `100120` (Level 11) if the decoded event belongs to group `audit` and contains `audit.key=persistence_cron`.

**Validation notes:**

- Confirm that Auditd is installed and running.
- Confirm that an Auditd rule watches the relevant cron path and uses the key `persistence_cron`.
- Verify that Wazuh receives the event and decodes the `audit.key` field.

**Cleanup:**

```bash
sudo rm -f /etc/cron.d/test /etc/cron.d/test2
```

## Rule 100114 – Possible Data Exfiltration Utility

**Objective:** Test detection of execution of a network utility included in the custom rule's command list.

**Run in a Linux terminal:**

```bash
nc -zv 192.168.56.102 443
```

Replace the destination IP with the intended test host in your lab.

**Expected behavior:**

- Netcat executes a connection check.
- Auditd records the command execution.
- Wazuh should trigger rule `100114` (Level 9) if the event belongs to group `audit_command` and the decoded field `audit.command` contains exactly `nc`.

**Validation notes:**

- Confirm that Auditd command execution monitoring is configured.
- Verify that the event is decoded into group `audit_command`.
- Check that the `audit.command` field contains the executable name expected by the rule.

> **Important:** The `nc -zv` command performs a connection check; it does not transfer file contents. This test validates command-execution detection, not actual data exfiltration.

## Test Results Checklist

| Rule ID | Test case | Expected Wazuh level |
|---|---|---:|
| `100100` | SSH brute force: six failures in 120 seconds | 10 |
| `100115` | SSH brute force using invalid usernames | 10 |
| `100102` | Successful SSH login after brute force | 14 |
| `100120` | Cron persistence file activity | 11 |
| `100114` | Execution of a possible exfiltration utility | 9 |

## Verification

For each test, verify the following in the Wazuh dashboard:

1. The expected source event was generated on the Linux endpoint.
2. The Wazuh agent collected the relevant log or Auditd event.
3. The event was decoded into the expected rule, group, and fields.
4. The custom rule ID and severity appeared in the alert.
5. The alert contains useful evidence, such as source IP, username, command, or audit key.

**Important:** A command completing successfully does not guarantee that Wazuh will generate an alert. Validate the parent rule IDs (`5760`, `5710`, and `5715`), Auditd configuration, decoded fields, and correlation behavior against your installed Wazuh version and actual lab events.
