# SOAR Automation Test Cases

This document describes the test cases for the SOAR automation workflow using Wazuh, Ollama, and Ansible.

## Test 1: SSH Brute Force (Rule 100102)

### Test procedure

Run the test from a separate test VM that is **not on the allowlist**.

The failed login attempts must:
- Use a real Ubuntu user.
- Come from the same source IP as the final successful login.
- Be followed by a successful login, because rule `100102` detects the brute-force-then-success sequence.

Run the following commands, replacing the placeholders with the actual Ubuntu username and agent IP:

```bash
for i in $(seq 1 15); do ssh -o StrictHostKeyChecking=no UBUNTU_USER@UBUNTU_AGENT_IP; done
# Enter an incorrect password for each attempt.

ssh UBUNTU_USER@UBUNTU_AGENT_IP
# Log in using the correct password.
```

### Expected result

On the Ubuntu agent, run:

```bash
sudo iptables -S INPUT
```

The output should contain a rule similar to:

```text
-A INPUT -s ATTACKER_IP/32 -m comment --comment "SOAR block 100102" -j DROP
```

A new case report for rule `100102` should also appear on the Wazuh Manager.

### AI triage note

The source report shows that the model returned an invalid MITRE ID, `TA2021_02_01-BRUTEForce`. The correct technique for SSH brute force is `T1110`.

A small language model may generate incorrect details. AI triage is advisory for the analyst and must not trigger response actions. The response action is selected from the Wazuh rule ID.

## Test 2: New Windows Service (Rule 100205)

### Test procedure

Run on the Windows agent:

```cmd
sc.exe create TestSvc binPath= "C:\Windows\System32\cmd.exe"
```

### Expected result

1. Windows records the new service.
2. Wazuh fires rule `100205`.
3. The integration script runs the Windows Ansible playbook.
4. The playbook stops and disables the service.

Check the service configuration on Windows:

```cmd
sc.exe qc TestSvc
```

The start type should show:

```text
4  DISABLED
```

A case report for rule `100205` with `Action: remove_service` should appear on the Wazuh Manager.

## Test 3: New Windows User Account (Rule 100203)

### Test procedure

Run on the Windows agent:

```cmd
net user soartest P@ssw0rd123! /add
```

### Expected result

1. Windows logs event `4720` (user account created).
2. Wazuh fires rule `100203`.
3. The Windows Ansible playbook disables the newly created account.

Check the account status:

```cmd
net user soartest
```

The output should show:

```text
Account active: No
```

The source report states that this behavior was confirmed for the test accounts `soartest` and `soartest2`.

A case report for rule `100203` with `Action: disable_user` should appear on the Wazuh Manager.

## Evidence and case reports

The source PDF includes example case-report screenshots:
- **Page 15 / Figure 2:** Rule `100102`, action `block_ip`.
- **Page 16 / Figure 3:** Rule `100205`, action `remove_service`. The figure notes that AI triage timed out.
- **Page 17 / Figure 4:** Rule `100203`, action `disable_user`. The figure notes that AI triage timed out.

These examples show that the response action is recorded in the case report even when AI triage times out.

## Important safety and testing notes

- Run these tests only in an isolated lab environment on systems you own or are authorized to test.
- Use a separate test VM for the SSH brute-force test, and ensure its IP is not on the allowlist.
- Replace all placeholders, such as `UBUNTU_USER`, `UBUNTU_AGENT_IP`, and `ATTACKER_IP`, with the values from your lab.
- AI-generated triage should be reviewed by an analyst. It is not the authority for executing containment actions.
