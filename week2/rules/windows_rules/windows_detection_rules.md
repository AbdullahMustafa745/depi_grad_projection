# Custom Wazuh Windows Detection Rules

This file contains custom Wazuh rules for Windows authentication failures, brute-force attempts, security log clearing, local account creation, and service installation.

## Detection rules

```xml
<group name="local,custom_detection,windows,">

  <rule id="100200" level="5">
    <if_group>windows</if_group>
    <field name="win.system.eventID">^4625$</field>
    <description>Windows: failed logon for $(win.eventdata.targetUserName)</description>
    <mitre><id>T1110</id></mitre>
    <group>authentication_failures,</group>
  </rule>

  <rule id="100201" level="10" frequency="6" timeframe="120">
    <if_matched_sid>100200</if_matched_sid>
    <same_field>win.eventdata.ipAddress</same_field>
    <description>UC1: Windows brute force - 6 failures in 2 min</description>
    <mitre><id>T1110</id></mitre>
    <group>brute_force,authentication_failures,</group>
  </rule>

  <rule id="100202" level="12">
    <if_group>windows</if_group>
    <field name="win.system.eventID">^1102$</field>
    <description>UC2: Security audit log cleared</description>
    <mitre><id>T1070.001</id></mitre>
    <group>defense_evasion,</group>
  </rule>

  <rule id="100203" level="8">
    <if_group>windows</if_group>
    <field name="win.system.eventID">^4720$</field>
    <description>UC3: New local user account created</description>
    <mitre><id>T1136.001</id></mitre>
    <group>persistence,</group>
  </rule>

  <rule id="100205" level="9">
    <if_group>windows</if_group>
    <field name="win.system.eventID">^7045$</field>
    <description>UC5: New service installed</description>
    <mitre><id>T1543.003</id></mitre>
    <group>persistence,</group>
  </rule>

</group>
```

## Rule summary

| Rule ID | Windows event ID | Detection | Level |
|---|---:|---|---:|
| `100200` | 4625 | Failed Windows logon | 5 |
| `100201` | 4625 (correlated) | Six failures from the same IP within 120 seconds | 10 |
| `100202` | 1102 | Security audit log cleared | 12 |
| `100203` | 4720 | New local user account created | 8 |
| `100205` | 7045 | New service installed | 9 |

## Deployment notes

1. Add the rules to the Wazuh manager's custom rules file, commonly `/var/ossec/etc/rules/local_rules.xml`.
2. Confirm that the Windows events are being collected and decoded by the Wazuh agent and manager.
3. Verify the field names in the decoded events, especially `win.eventdata.ipAddress` and `win.eventdata.targetUserName`.
4. Restart the Wazuh manager after saving the rules.
5. Generate controlled test events and confirm that the corresponding alerts appear in the Wazuh dashboard.

## Validation notes

- Event ID `4625` represents a failed logon. The IP address field may be empty or unavailable for some logon types, so verify it in your actual event data.
- The frequency rule relies on Wazuh's event correlation behavior. Test that repeated events from one source IP trigger the expected alert.
- Event ID `1102` indicates that the Windows Security audit log was cleared.
- Event ID `4720` indicates that a user account was created; verify the event's channel and source system to distinguish local and domain account creation.
- Event ID `7045` indicates that a service was installed. It is useful for persistence monitoring but can also occur during legitimate software installation.

> **Important:** Validate rule syntax, field names, event channels, and correlation behavior against your installed Wazuh version and actual decoded Windows events before using these rules in production.
