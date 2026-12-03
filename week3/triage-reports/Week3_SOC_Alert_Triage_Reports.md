# Week 3 – SOC Alert Triage Reports

Three alerts triggered by custom Week 2 detection rules on November 19, 2026 were triaged using a standard Tier 1 workflow:

1. Review raw log evidence.
2. Check asset and timeline context.
3. Enrich indicators.
4. Classify True Positive vs. Benign Positive.
5. Document containment or escalation.

---

## INC-2026-W3-001 – SSH Login Success After Brute Force

<badge>TRUE POSITIVE – ESCALATE TO TIER 2</badge>

### Incident details

| Attribute | Details |
|---|---|
| Timestamp | Nov 19, 2026 @ 13:08:13.694 |
| Wazuh Alert ID | `1795111693.191420` |
| Rule & Level | Rule `100102` — Level 14 (High) |
| MITRE ATT&CK | T1078 (Valid Accounts) after T1110.001 |
| Target Asset | MyUbuntu (`192.168.56.130` \| Agent ID: `001`) |
| Source IP / Port | `192.168.56.1 : 55723` |
| Target Account | `amr` (Ubuntu Linux user) |
| MTTD / MTTR | ~1 min / ~10 min |

### Raw log evidence

```text
Nov 19 18:08:12 1stVM sshd[6733]: Accepted password for amr from 192.168.56.1 port 55723 ssh2
```

### Tier 1 investigation and context

- Sequence correlation confirmed that `192.168.56.1` triggered SSH brute force (Rule `100100` at 13:06:33), followed less than two minutes later by a successful password login for user `amr` (SID `5715` → Rule `100102`).
- Earlier alerts on the same host (Rule `100115` at 12:28–12:39) also showed invalid-user SSH probing from `192.168.56.1`, establishing a clear attack progression.
- **Asset context:** `192.168.56.1` is an internal RFC1918 IP belonging to host machine VICTUS on the isolated SOC LAN. Because no authorized change ticket existed, this is treated as a confirmed unauthorized access event.

### Recommended action and outcome

Terminate active SSH sessions on MyUbuntu (`192.168.56.130`), force a password reset for `amr`, review post-login bash/sudo history, and escalate immediately to Tier 2 IR (see the Tier 1 to Tier 2 escalation communication).

---

## INC-2026-W3-002 – Windows Security Audit Log Cleared

<badge>TRUE POSITIVE – ESCALATE TO TIER 2</badge>

### Incident details

| Attribute | Details |
|---|---|
| Timestamp | Nov 19, 2026 @ 15:04:55.736-0500 |
| Wazuh Alert ID | `1795118695.9741581` |
| Rule & Level | Rule `100202` — Level 12 (High) |
| MITRE ATT&CK | T1070.001 (Clear Windows Event Logs) |
| Target Asset | DESKTOP-D4JRLMM (`192.168.56.103` \| Agent ID: `003`) |
| Event ID / Channel | Event `1102` / Security (RecID: `144541`) |
| Acting Account | `DESKTOP-D4JRLMM\admin` (PID: `6356`) |
| MTTD / MTTR | <1 min / ~12 min |

### Raw log evidence

```text
EventID: 1102
Computer: DESKTOP-D4JRLMM.TSHOOT.com
Message: "The audit log was cleared."
SubjectUserName: admin
SID: S-1-5-21-3626893676-3971283728-1763440029-1001
LogonID: 0x9c1e59
```

### Tier 1 investigation and context

- Timeline correlation on DESKTOP-D4JRLMM revealed a multi-stage attack chain right before the log was wiped:
  1. New service `TestSvc` installed pointing to `cmd.exe` at 14:57 (Rule `100205`).
  2. Local user `testuser` created by `admin` at 15:01 (Rule `100203`).
  3. Local brute-force attempts at 15:02 (Rule `100201`).
  4. Security log cleared at 15:04 (Rule `100202`).
- Clearing the Security log immediately after persistence creation is a textbook anti-forensics indicator (Defense Evasion — T1070.001).
- **SIEM resilience:** Although the local Windows Security log was erased, all preceding events remain safely archived on WZH-Server (`192.168.56.102`).

### Recommended action and outcome

Preserve prior Wazuh logs for DESKTOP-D4JRLMM, verify with IT whether `admin` had maintenance approval, disable the unauthorized `testuser` account, remove the `TestSvc` service, and escalate to Tier 2 for host isolation.

### Detection engineering tuning note

In Wazuh Dashboard, the alert text displayed `cleared by` with a blank username because Event 1102 stores the actor under `win.logFileCleared.subjectUserName` instead of `win.eventdata.subjectUserName`. Updating the rule description variable fixes this display gap.

---

## INC-2026-W3-003 – Linux Cron Directory Activity via Auditd

<badge>FALSE POSITIVE – CLOSED (CLEANUP)</badge>

### Incident details

| Attribute | Details |
|---|---|
| Timestamp | Nov 19, 2026 @ 14:18:26.252-0500 |
| Wazuh Alert ID | `1795115906.9191710` |
| Rule & Level | Rule `100120` — Level 11 (Med-High) |
| MITRE ATT&CK | T1053.003 (Scheduled Task/Job: Cron) |
| Target Asset | MyUbuntu (`192.168.56.130` \| Agent ID: `001`) |
| Auditd Key / Syscall | `persistence_cron` \| `unlinkat` (263) |
| Process / User | `/usr/bin/rm` \| AUID=`amr`, EUID=`root` |
| MTTD / MTTR | ~2 min / ~14 min |

### Raw log evidence

```text
type=SYSCALL ... syscall=263 (unlinkat) success=yes
comm="rm" exe="/usr/bin/rm" key="persistence_cron"
AUID="amr" EUID="root" cwd="/home/amr/Desktop" ...
name="/etc/cron.d/test2" nametype=DELETE
```

### Tier 1 investigation and context

- Rule `100120` monitors all writes/changes inside `/etc/cron.d/` tagged with Auditd key `persistence_cron`. Initial creation of `/etc/cron.d/test2` was logged four minutes earlier at 14:14:02.
- Deep inspection of the raw Auditd syscall for this 14:18:26 alert showed executable `/usr/bin/rm`, syscall `unlinkat`, and `nametype=DELETE` — proving this specific event was administrative cleanup (file deletion), not malicious persistence creation.
- This demonstrates why Tier 1 analysts must verify raw log details instead of escalating purely based on alert title or severity score.

### Recommended action and outcome

Verified `/etc/cron.d/test2` was cleanly removed and no unauthorized cron jobs remain on MyUbuntu. Classified as Benign Positive (cleanup) and closed the ticket.

### Detection engineering tuning note

Future tuning can separate file creation/write syscalls (`openat`/`write`) from deletion syscalls (`unlink`/`unlinkat`) to reduce alert noise during authorized remediation.
