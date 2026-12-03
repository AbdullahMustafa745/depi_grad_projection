# Wazuh Detection Rule Tuning – Linux and Windows

This document records the brute-force detection tuning for the Linux and Windows custom Wazuh rules, the false-positive considerations, and the validation steps.

## 1. False-positive considerations

Potential false positives for authentication-failure detections include:

- A legitimate user mistyping a password several times.
- A service, scheduled task, or application continuing to use an outdated password.

These events should be reviewed with their source IP, username, host, and authentication context before being treated as malicious.

## 2. Linux SSH brute-force rules

### Rules reviewed

| Rule ID | Detection |
|---|---|
| `100100` | SSH brute force based on repeated failures matching parent rule `5760` |
| `100115` | SSH brute force involving invalid users, matching parent rule `5710` |

### Tuning change

The frequency threshold for the Linux SSH brute-force rules is increased from **6 failures to 12 failures within 120 seconds**.

Apply the threshold to both rules:

```xml
<rule id="100100" level="10" frequency="12" timeframe="120">
  <if_matched_sid>5760</if_matched_sid>
  <same_srcip />
  <description>UC1: SSH brute force from $(srcip) - 12 failures in 2 min</description>
  <mitre><id>T1110.001</id></mitre>
  <group>brute_force,authentication_failures,</group>
</rule>

<rule id="100115" level="10" frequency="12" timeframe="120">
  <if_matched_sid>5710</if_matched_sid>
  <same_srcip />
  <description>UC1: SSH brute force (invalid users) from $(srcip)</description>
  <mitre><id>T1110.001</id></mitre>
  <group>brute_force,authentication_failures,</group>
</rule>
```

### Linux validation

- [ ] Generate fewer than 12 matching SSH failures from one source IP within 120 seconds and confirm that the tuned brute-force rule does not fire.
- [ ] Generate at least 12 matching failures from the same source IP within 120 seconds and confirm that the relevant rule fires.
- [ ] Test valid usernames and invalid usernames separately to validate rules `100100` and `100115`.
- [ ] Confirm that the events match parent rules `5760` and `5710`, respectively.
- [ ] Review the source IP and username in the resulting alert.

## 3. Windows brute-force rule

### Rule reviewed

| Rule ID | Detection |
|---|---|
| `100200` | Individual Windows failed logon event (Event ID `4625`) |
| `100201` | Correlation of repeated failed logons from the same IP |

### Tuning change

The Windows brute-force correlation threshold is increased from **6 failures to 12 failures within 120 seconds**.

Update rule `100201` as follows:

```xml
<rule id="100201" level="10" frequency="12" timeframe="120">
  <if_matched_sid>100200</if_matched_sid>
  <same_field>win.eventdata.ipAddress</same_field>
  <description>UC1: Windows brute force - 12 failures in 2 min</description>
  <mitre><id>T1110</id></mitre>
  <group>brute_force,authentication_failures,</group>
</rule>
```

Rule `100200` remains the individual failed-logon detection rule. The frequency change applies to the correlation rule `100201`.

### Windows validation

- [ ] Generate fewer than 12 matching failed logons from one source IP within 120 seconds and confirm that rule `100201` does not fire.
- [ ] Generate at least 12 matching failed logons from the same source IP within 120 seconds and confirm that rule `100201` fires.
- [ ] Confirm that the individual failed-logon events trigger rule `100200`.
- [ ] Verify that `win.eventdata.ipAddress` is populated and consistent across the events.
- [ ] Review the source IP, target username, host, and event timestamps.

### Windows evidence

The screenshot below shows the Wazuh Events view with failed-logon alerts from rule `100200` and a brute-force correlation alert from rule `100201`. The displayed alert description reports 12 failures in two minutes.

![Wazuh Events showing Windows brute-force detection after threshold tuning](windows_bruteforce_tuning.webp)

## 4. Summary

| Platform | Rule IDs | Previous threshold | Tuned threshold |
|---|---|---:|---:|
| Linux – SSH failures | `100100`, `100115` | 6 in 120 seconds | 12 in 120 seconds |
| Windows – failed logons | `100201` | 6 in 120 seconds | 12 in 120 seconds |

## 5. Deployment and verification notes

1. Back up the existing custom rules before editing them.
2. Update the relevant rule definitions in the Wazuh manager's custom rules file.
3. Validate the XML and restart the Wazuh manager according to your lab procedure.
4. Confirm that the underlying events match the expected parent rules and decoded fields.
5. Run both below-threshold and above-threshold tests.
6. Record the resulting alerts and timestamps as evidence.

> **Important:** The screenshot is Windows evidence only. It does not demonstrate Linux rule behavior. Capture a separate Linux Events screenshot after validating rules `100100` and `100115`. Also verify the rule correlation behavior in your installed Wazuh version; a threshold change should be confirmed by testing, not inferred from the configuration or screenshot alone.
