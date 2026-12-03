# Tier 1 to Tier 2 Escalation Communication

Below is the formal Tier 1 escalation email sent to the Tier 2 Incident Response team for the highest-severity confirmed incident (**INC-2026-W3-001**, Rule `100102` — Level 14).

## Escalation Email

**To:** Tier 2 Incident Response Team (`soc-tier2@lab.local`)  
**From:** SOC Analyst — Tier 1  
**Date:** November 19, 2026 — 13:18 (EET)  
**Priority:** P1 — HIGH (Suspected Active Compromise)  
**Subject:** [ESCALATION — P1] INC-2026-W3-001: SSH Login Success After Brute Force on MyUbuntu (192.168.56.130)

---

Hello Tier 2 Team,

### Summary

At 13:08:13 on November 19, 2026, Wazuh SIEM (WZH-Server) generated a Level 14 sequence alert (Rule `100102`) on Ubuntu endpoint MyUbuntu (`192.168.56.130`). Source IP `192.168.56.1` triggered an SSH brute-force alert (Rule `100100` at 13:06:33) and then successfully logged in as user `amr` via SSH (port `55723`).

### Key Evidence & Scope

- **Affected Asset:** MyUbuntu (`192.168.56.130`, Agent ID `001`) | **Compromised Account:** `amr`
- **Source IP:** `192.168.56.1` (Internal host VICTUS — no authorized change ticket on record)
- **MITRE ATT&CK:** T1110.001 (Brute Force) → T1078 (Valid Accounts)
- **Related Alert Note:** A separate high-severity event (INC-2026-W3-002, Rule `100202` — Windows Security Log Cleared) was also detected on DESKTOP-D4JRLMM (`192.168.56.103`) at 15:04:55 and is being tracked for cross-host impact.

### Requested Tier 2 Containment & Investigation Actions

1. Terminate active SSH sessions for `amr` on MyUbuntu and isolate or restrict traffic from `192.168.56.1` via host firewall / FortiGate (`192.168.56.200`).
2. Reset credentials for account `amr` and inspect `~/.ssh/authorized_keys`, cron jobs, and sudo history for persistence.
3. Correlate activity across Windows endpoint DESKTOP-D4JRLMM (`192.168.56.103`) to rule out lateral movement.

Please acknowledge ticket ownership. Full Wazuh JSON evidence and dashboard screenshots are attached.

Regards,

**Tier 1 SOC Analyst**  
DEPI Project 4 SOC Operations Lab
