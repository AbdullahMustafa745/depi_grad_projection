# Ubuntu Atomic Red Team Attack Simulation and Wazuh Detection

This document describes three Ubuntu attack simulations, the corresponding Wazuh detection logic, and the evidence to collect.

## 1. Prepare Atomic Red Team in PowerShell Core

The attacks are simulated on the Ubuntu machine using Bash and Atomic Red Team in PowerShell Core.

Run the following setup once per terminal session:

```powershell
sudo pwsh
```

Then, inside PowerShell:

```powershell
ln -sfn /home/amr/AtomicRedTeam /root/AtomicRedTeam

$env:PSModulePath = "/home/amr/.local/share/powershell/Modules:" + $env:PSModulePath

Import-Module "/home/amr/AtomicRedTeam/invoke-atomicredteam/Invoke-AtomicRedTeam.psd1" -Force
```

## 2. Ubuntu Use Case 1: SSH Password Brute Force

**MITRE ATT&CK:**
- `T1110.001` — Password Guessing
- `T1110.004` — Credential Stuffing

**Wazuh rules:** `100100`, `100101` — Level 10

### Simulated attack

**Option A: Atomic Red Team**

Run the test and press `Ctrl+C` after approximately 20 seconds, once more than six attempts have run:

```powershell
Invoke-AtomicTest T1110.004 -TestNumbers 1
```

**Option B: Bash alternative**

```bash
for i in {1..8}; do sshpass -p "WrongPass123" ssh -o StrictHostKeyChecking=no fakeuser$i@127.0.0.1 2>/dev/null; done
```

### Attack vector path

<img width="752" height="134" alt="image" src="https://github.com/user-attachments/assets/8c2183e6-496a-4e67-8b7a-25c7cf7614eb" />


The script sends repeated SSH login attempts with incorrect credentials to the local SSH service. The SSH daemon logs each failed attempt, and the Wazuh agent forwards these logs to the Wazuh server.

### Detection use case and logic

**Use case:** Detect brute-force activity against the SSH service.

- Rule `100101` fires on six matches of built-in rule `5710` (non-existent user) within 120 seconds. Option B uses fake usernames, so it is intended to trigger this rule.
- Rule `100100` fires on six matches of built-in rule `5760` (authentication failed) within 120 seconds. This covers incorrect passwords for existing users.

### Evidence to capture

- Command screenshot: Ubuntu Use Case 1 — test execution.
  
<img width="383" height="200" alt="image" src="https://github.com/user-attachments/assets/614e1452-9ff7-48cd-b06a-0ada5d70cefa" />

- alert screenshot: Ubuntu Use Case 1 — test execution.
  
<img width="389" height="155" alt="image" src="https://github.com/user-attachments/assets/d4ae80af-db29-4fe4-92e0-9b7915ea021e" />

- ollama response screenshot: Ubuntu Use Case 1 — test execution.

<img width="376" height="167" alt="image" src="https://github.com/user-attachments/assets/ad16a965-3b46-4432-8f2f-c34c77fc1ad4" />


## 3. Ubuntu Use Case 2: Successful SSH Login After Brute Force

**MITRE ATT&CK:** `T1078` — Valid Accounts

**Wazuh rule:** `100102` — Level 14 (correlation)

### Simulated attack

Run this within five minutes after Use Case 1 and enter the valid password:

```bash
ssh amr@127.0.0.1
```

### Attack vector path

<img width="607" height="126" alt="image" src="https://github.com/user-attachments/assets/c30a8b08-20ce-413e-81d8-0b7ecb7fc754" />


This scenario represents an attacker who guesses the correct password after multiple failed attempts and then logs in using a valid account.

### Detection use case and logic

**Use case:** Detect a probable account compromise, which is more serious than failed login attempts alone.

The correlation requires both conditions:

1. A brute-force alert in the `ssh_bf_detected` group must occur first.
2. A successful login matching built-in rule `5715` or `5501` must follow within 300 seconds from the same log location.

When both conditions are met, Wazuh raises a level 14 alert.

### Evidence to capture

- Alert screenshot: Ubuntu Use Case 2 — Wazuh alert.

<img width="416" height="72" alt="image" src="https://github.com/user-attachments/assets/082cedff-0f2a-4738-8afa-352e58b9d1e1" />


## 4. Ubuntu Use Case 3: Persistence via Cron Job

**MITRE ATT&CK:** `T1053.003` — Cron

**Wazuh rules:** `100110`, `100120` — Level 11

### Simulated attack

Run the test with `sudo pwsh`:

```powershell
# Run test
Invoke-AtomicTest T1053.003 -TestNumbers 2

# Cleanup
Invoke-AtomicTest T1053.003 -TestNumbers 2 -Cleanup
```

### Attack vector path

<img width="421" height="83" alt="image" src="https://github.com/user-attachments/assets/887ac8d6-0c12-41f2-b3ec-8246257786cb" />


With root privileges, the test places a script named `persistevil` in cron folders (hourly, daily, weekly, and monthly). Cron can then execute it automatically according to its schedule, providing a persistence mechanism.

### Detection use case and logic

**Use case:** Detect changes to scheduled-task locations.

- Rule `100110` uses File Integrity Monitoring (FIM). It detects a file added or modified in a path containing `cron`, `authorized_keys`, or the systemd folder.
- Rule `100120` uses `auditd`. It detects a write event tagged with the key `persistence_cron`.

### Evidence to capture

- Command screenshot: Ubuntu Use Case 3 — test execution.

<img width="420" height="105" alt="image" src="https://github.com/user-attachments/assets/b06ec184-768f-49e7-b1a3-35d15dac683c" />

- Alert screenshot: Ubuntu Use Case 3 — Wazuh alert.

  <img width="422" height="268" alt="image" src="https://github.com/user-attachments/assets/c2991d1a-6119-4cef-b66a-c87f26c30a3f" />


## 5. Wazuh Dashboard Filter

Use the following filter to display alerts for the Ubuntu rules:

```text
rule.id:(100100 OR 100101 OR 100102 OR 100110 OR 100120)
```

## 6. Summary

| Use case | Detection objective | MITRE ATT&CK | Wazuh rule(s) | Level |
|---|---|---|---|---:|
| UC1 | SSH password brute force | `T1110.001`, `T1110.004` | `100100`, `100101` | 10 |
| UC2 | Successful SSH login after brute force | `T1078` | `100102` | 14 |
| UC3 | Cron-based persistence | `T1053.003` | `100110`, `100120` | 11 |

## 7. Testing Notes

- Run simulations only in an isolated lab on systems you own or are authorized to test.
- Use the Atomic Red Team setup commands at the start of each new PowerShell terminal session.
- The Atomic Red Team brute-force test is stopped manually after the required number of attempts has run.
- For Use Case 2, perform the successful SSH login within five minutes after the brute-force activity so the correlation window is met.
- For Use Case 3, run the cleanup command after collecting the required evidence.
- Confirm that the expected events reach Wazuh and that the custom rules match before treating a test as successful.
