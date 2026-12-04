# Windows Detection Use Cases and Attack Simulation

This document describes four Windows security detection use cases, their MITRE ATT&CK mappings, simulation commands, attack paths, and Wazuh detection logic.

## Windows Use Case 1: Password Brute Force

**MITRE ATT&CK:** `T1110` — Brute Force

**Wazuh rules:**
- `100200` — Level 5
- `100201` — Level 10

### Simulated attack

Run the following PowerShell command:

```powershell
1..14 | ForEach-Object { net use \\127.0.0.1\IPC$ /user:fakeuser WrongPass123! 2>$null }
```

### Attack vector path

The script attempts to connect 14 times to the local machine's `IPC$` share using an invalid username and password. Each attempt is intended to generate a failed network logon event. Windows records failed logons as Event ID `4625` in the Security log, which the Wazuh agent forwards to the Wazuh server.

<img width="554" height="94" alt="image" src="https://github.com/user-attachments/assets/0010da6b-c611-49db-8ef1-3c061256c123" />


### Detection use case and logic

**Use case:** Detect password guessing against a Windows account.

- Rule `100200` matches Event ID `4625` and records the target user and source IP.
- Rule `100201` fires when rule `100200` matches 12 times within 120 seconds from the same source IP.
- The supplied simulation runs 14 attempts, which is intended to exceed the configured threshold.

### Evidence

- **Alert screenshot:** Windows Use Case 1 — Wazuh alert.

## Windows Use Case 2: Persistence via New Service

**MITRE ATT&CK:** `T1543.003` — Windows Service

**Wazuh rule:**
- `100205` — Level 9

### Simulated attack

Run the Atomic Red Team test:

```powershell
# Run test
Invoke-AtomicTest T1543.003 -TestNumbers 2

# Cleanup
Invoke-AtomicTest T1543.003 -TestNumbers 2 -Cleanup
```

### Attack vector path

With administrator rights, the Atomic Red Team test installs a new service. An attacker could use a service to keep a program running or have it start again after a reboot. Windows records service installation as Event ID `7045` in the System log.

<img width="565" height="110" alt="image" src="https://github.com/user-attachments/assets/b97ac625-1032-4a41-b159-fa922d12bac0" />


### Detection use case and logic

**Use case:** Detect a new service that could be used for persistence.

- Rule `100205` matches Event ID `7045`.
- The alert shows the service name and executable path so the analyst can investigate whether the service is expected.

### Evidence

- **Command screenshot:** Windows Use Case 2 — test execution.
  <img width="520" height="184" alt="image" src="https://github.com/user-attachments/assets/66842896-d0af-4523-a39a-8483f83d2161" />

- **Alert screenshot:** Windows Use Case 2 — Wazuh alert.
- <img width="562" height="199" alt="image" src="https://github.com/user-attachments/assets/001d478b-d05c-4d86-a68d-73b8a09f7d23" />


## Windows Use Case 3: Local Account Creation

**MITRE ATT&CK:** `T1136.001` — Create Account: Local Account

**Wazuh rule:**
- `100203` — Level 8

### Simulated attack

Run the Atomic Red Team test:

```powershell
# Run test
Invoke-AtomicTest T1136.001 -TestNumbers 4

# Cleanup
Invoke-AtomicTest T1136.001 -TestNumbers 4 -Cleanup
```

### Attack vector path

The Atomic Red Team test creates a new local user. An attacker could use an additional account to regain access to a machine later, even if the initial access method is closed. Windows records local account creation as Event ID `4720`.

<img width="568" height="104" alt="image" src="https://github.com/user-attachments/assets/3b7a1ed8-2cb6-42f3-8753-0f6b8ccd4f71" />


### Detection use case and logic

**Use case:** Detect unexpected creation of local accounts.

- Rule `100203` matches Event ID `4720`.
- The alert shows the new account name and the user who created it.

### Evidence

- **Command screenshot:** Windows Use Case 3 — test execution.

  <img width="384" height="92" alt="image" src="https://github.com/user-attachments/assets/667756bd-97be-4697-b9bc-b382310084df" />

- **Alert screenshot:** Windows Use Case 3 — Wazuh alert.

  <img width="563" height="149" alt="image" src="https://github.com/user-attachments/assets/5264b235-d30d-488f-b244-b2e143fcf901" />


## Windows Use Case 4: PowerShell Scripted Download

**MITRE ATT&CK:**
- `T1059.001` — PowerShell
- `T1105` — Ingress Tool Transfer

**Wazuh rules:**
- `100206` — Level 10
- `100207` — Level 10

### Simulated attack

Run the following command in PowerShell:

```powershell
powershell -NoProfile -Command { $u = 'https://example.com'; Invoke-WebRequest -Uri $u -UseBasicParsing | Out-Null }
```

The test uses the benign address `example.com`.

### Attack vector path

A new PowerShell process requests a web page using `Invoke-WebRequest`, similar to how an attacker might download a tool or payload. PowerShell logging records the command and script block.
<img width="577" height="146" alt="image" src="https://github.com/user-attachments/assets/4e8cf650-c18a-4fbc-85aa-75add75e55a8" />


### Detection use case and logic

**Use case:** Detect PowerShell being used to download content from the internet.

- Rule `100206` checks Module Logging (Event ID `4103`) for download commands such as `Invoke-WebRequest`.
- Rule `100207` checks Script Block Logging (Event ID `4104`) for URLs, download cradles, or encoded commands.

### Evidence

- **Alert screenshot:** Windows Use Case 4 — Wazuh alert.

---

## Summary

| Use case | Detection | Event ID | Wazuh rule(s) | Level |
|---|---|---:|---|---:|
| UC1 | Password brute force | `4625` | `100200`, `100201` | 5, 10 |
| UC2 | New service persistence | `7045` | `100205` | 9 |
| UC3 | Local account creation | `4720` | `100203` | 8 |
| UC4 | PowerShell scripted download | `4103`, `4104` | `100206`, `100207` | 10 |

## Testing and evidence notes

- Run simulations only in an isolated lab on systems you own or are authorized to test.
- The Atomic Red Team tests require the relevant test framework and appropriate privileges.
- For UC1, the provided command contains 14 attempts (`1..14`), while the narrative describes 15 attempts. The command and threshold are reproduced as provided; verify the intended count during testing.
- For UC4, Module Logging and Script Block Logging must be enabled, and the Wazuh agent must collect the `Microsoft-Windows-PowerShell/Operational` channel.
- Capture both test-execution evidence and the corresponding Wazuh alerts where indicated above.
