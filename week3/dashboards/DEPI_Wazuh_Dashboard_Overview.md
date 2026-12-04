# 3.1 DEPI - Wazuh Dashboard

## Overview

A custom Wazuh dashboard named **DEPI - Dashboard** provides a consolidated view of the lab's security alerts.

**Dashboard filter:**

```text
rule.groups: custom_detection or fortigate
```

**Time range:** Last 24 hours

## Overview Panels

### SOC - Total Alerts

The dashboard recorded **365 alerts** matching the dashboard filter.

### Failed Windows Logons

The panel shows **15 failed logon attempts** on the Windows machine.

### Top Attackers (Linux)

This panel displays the source IP addresses associated with Linux alerts.

- `127.0.0.1` appeared **334 times**.
- These attempts originated from the Ubuntu machine itself.

### Top Attackers (Windows)

This panel displays the source IP addresses associated with Windows alerts.

- All **15 alerts** came from `127.0.0.1`, the local machine.

### Top Targets

The panel shows the hosts receiving the alerts:

| Host | Alerts |
|---|---:|
| `MyUbuntu` | 340 |
| `DESKTOP-D4JRLMM` | 25 |

### Alert Volume Over Time

This panel displays alert counts in **30-minute intervals**.

- A spike of approximately **300 alerts around 23:00** indicates a burst of activity.

## Detection Panels

### MITRE ATT&CK Distribution

This panel shows the share of alerts associated with each MITRE ATT&CK technique ID.

The largest technique category is:

1. `T1110.001` — Password Guessing

Other prominent techniques include:

- `T1110`
- `T1059.001`
- `T1053.003`
- `T1098.004`

### High Severity Alerts Timeline

This panel displays serious alerts with their time, host, rule ID, and severity level.

Examples include:

| Rule ID | Host | Description | Level |
|---|---|---|---:|
| `100206` | Windows | PowerShell suspicious download activity | 10 |
| `100207` | Windows | Suspicious PowerShell script block | 10 |
| `100110` | Ubuntu | Linux persistence file change | 11 |

### Top Triggered Rules

The first page of this panel shows the most frequently triggered detection rules:

| Rule ID | Detection | Hits |
|---|---|---:|
| `100101` | SSH brute force with invalid users | 283 |
| `100100` | SSH brute force with valid users | 50 |
| `100102` | Successful SSH login after brute force (level 14) | 3 |
| `100110` | Changes to a file named `persistevil` in cron folders | Not specified |

## Dashboard Summary

The **DEPI - Dashboard** brings together alert volume, source IPs, affected hosts, MITRE ATT&CK technique distribution, high-severity events, and frequently triggered rules.

The recorded data shows that the largest alert activity came from the Ubuntu host, with SSH brute-force detections accounting for the highest rule counts in the displayed top-triggered-rules panel.
