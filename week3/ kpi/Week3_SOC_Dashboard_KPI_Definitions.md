# Week 3 – SOC Dashboard KPI Definitions and Lab Results

Because Wazuh is a SIEM focused on detection rather than case ticketing, time-based analyst KPIs (MTTD, MTTR, and Closure Rate) are calculated from actual alert timestamps and Tier 1 triage completion logs, then displayed inside the dashboard via a Markdown widget.

## KPI Summary

| KPI Name | Plain-English Definition | Formula / Source | Lab Result |
|---|---|---|---|
| **MTTD (Mean Time to Detect)** | Average time between when an attack starts and when Wazuh triggers an alert. | `Sum(Alert Time - Attack Start) / Total Incidents` | **~1.2 minutes** (average across 3 triaged alerts) |
| **MTTR (Mean Time to Respond)** | Average time from alert generation until Tier 1 completes triage, enrichment, and escalation/closure. | `Sum(Action Time - Alert Time) / Total Incidents` | **~12 minutes** (`(10m + 12m + 14m) / 3`) |
| **Alert Volume** | Total count of security alerts generated within a time window, segmented by severity and rule. | `COUNT(wazuh-alerts-*)` over 24 hours | **Tracked live via Metric & Line Chart** |
| **Closure / Action Rate** | Percentage of triaged alerts that reached a documented outcome (resolved, closed, or escalated). | `(Closed or Escalated Alerts / Triaged Alerts) × 100` | **100% (3 / 3)** — 2 escalated, 1 closed |
| **Top Attackers & Targets** | Most frequent attacking source IPs and most targeted monitored endpoints. | Top-N terms on `data.srcip` and `agent.name` | **Attacker:** `192.168.56.1`  <br> **Targets:** MyUbuntu, DESKTOP-D4JRLMM |

## KPI Interpretation

- **MTTD:** Approximately 1.2 minutes across the three triaged alerts.
- **MTTR:** Approximately 12 minutes, based on the three recorded response durations: 10, 12, and 14 minutes.
- **Alert Volume:** Monitored live using a Metric visualization and a Line Chart over the selected 24-hour window.
- **Closure / Action Rate:** All three triaged alerts reached a documented outcome: two were escalated and one was closed.
- **Top Attackers & Targets:** The most frequent source IP shown is `192.168.56.1`; the listed targets are MyUbuntu and DESKTOP-D4JRLMM.

## Data Sources and Calculation Notes

- Wazuh alert timestamps provide the alert-generation time.
- Attack-start times and Tier 1 triage completion/action times are taken from the lab's attack and analyst activity records.
- Since Wazuh does not provide a full case-management workflow, analyst response and closure outcomes are calculated from the documented triage records rather than inferred from alert severity.
- The alert-volume calculation uses the `wazuh-alerts-*` index pattern over a 24-hour window.
- Top attacker and target values are based on aggregations of `data.srcip` and `agent.name`.

> **Note:** These are the lab results supplied for this report. The KPI values are presented as recorded; the underlying raw timestamp calculations and dashboard query configuration are not included here.
