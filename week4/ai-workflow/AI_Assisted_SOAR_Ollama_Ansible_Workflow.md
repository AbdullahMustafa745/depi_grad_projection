# AI-Assisted SOAR Workflow with Ansible and Ollama

## 1. Overview

This workflow connects Wazuh detection with automated response actions using a custom SOAR integration script, Ansible, and Ollama.

When an event happens on a monitored Windows or Ubuntu endpoint, the Wazuh Manager generates an alert. The custom SOAR Python script receives the alert and calls the response integration. Ansible runs the selected playbook on the target machine first. After the response action, Ollama is used for AI-assisted triage. Finally, the workflow stores the incident report and supporting evidence as case files.

**Pipeline:**

```text
Target Agent
    |
    v
Wazuh Manager
    |  Alert JSON / rule match
    v
custom-soar Python integration
    |  Calls the response integration
    v
Ansible
    |  Runs the playbook on the target first
    v
Ollama
    |  AI-assisted triage added afterwards
    v
Case Files
       report.md + evidence.txt
```

*Figure 1: Flow of one alert through the SOAR pipeline, based on the supplied architecture diagram.*

## 2. Lab Components and Responsibilities

| Machine | Role | What runs on it |
|---|---|---|
| Wazuh Manager | SOAR host | Ollama, Ansible, `custom-soar` script, playbooks, custom rules, and case files |
| Ubuntu agent | Linux target | SSH key, sudo, iptables, and Syscheck monitoring |
| Windows agent | Windows target | WinRM and audit policy |
| Any other VM | Attacker/test machine | Generates failed SSH logins; it must not be on the allowlist |

## 3. Workflow Stages

### Stage 1 – Event occurs on a target agent

An event occurs on a monitored Windows or Ubuntu endpoint. For example, the test machine can generate repeated failed SSH logins against the Ubuntu agent.

The endpoint's Wazuh Agent collects the relevant event and forwards it to the Wazuh Manager.

### Stage 2 – Wazuh Manager generates an alert

The Wazuh Manager decodes the event and evaluates it against the configured detection rules. When a rule matches, Wazuh creates an alert containing the rule information and event data.

The custom SOAR integration uses the alert JSON as the input for the response workflow.

### Stage 3 – Custom SOAR integration receives the alert

The `custom-soar` Python script runs on the Wazuh Manager. It acts as the integration layer between Wazuh and the response automation.

Its responsibilities in this workflow are to:

- Receive the Wazuh alert.
- Read the alert fields needed to identify the event and target.
- Determine which response action is associated with the matching rule.
- Call the relevant Ansible playbook or response integration.
- Pass the alert context to the later AI triage step.
- Help associate the generated report and evidence with the incident.

### Stage 4 – Ansible executes the response playbook

Ansible runs the selected playbook on the target machine first. The playbook performs the configured response action on the affected endpoint.

The supplied architecture identifies these rule-to-action mappings:

| Wazuh rule ID | Response action |
|---:|---|
| `100102` | Block IP |
| `100110` | Quarantine file |
| `100203` | Disable user |
| `100205` | Disable service |

The exact implementation of each action depends on the corresponding Ansible playbook and target operating system.

#### Target connectivity

- **Ubuntu target:** SSH key authentication and sudo are used for remote administration. The diagram also identifies iptables and Syscheck monitoring on this machine.
- **Windows target:** WinRM is used for remote management, with audit policy enabled.

The attacker/test VM generates the failed SSH logins and must not be included in the allowlist.

### Stage 5 – Ollama performs AI-assisted triage

After Ansible has run the response playbook, Ollama is used for the AI-assisted triage step.

The role of Ollama in this workflow is to help an analyst understand the alert and the response evidence. It can be used to produce a readable triage summary based on the alert details and the evidence collected during the response.

The AI step is downstream of the Ansible response in the supplied design. It is described as **AI triage added afterwards**; the diagram does not show Ollama choosing or executing the containment action.

### Stage 6 – Case files are generated

The workflow stores incident artifacts in case files:

- `report.md` – human-readable incident report.
- `evidence.txt` – supporting event and response evidence.

These files provide a record of the alert, the response workflow, and the AI-assisted triage output.

## 4. End-to-End Sequence

1. An event occurs on a Windows or Ubuntu target.
2. The Wazuh Agent forwards the event to the Wazuh Manager.
3. A Wazuh detection rule matches and generates an alert.
4. The `custom-soar` Python integration receives the alert JSON.
5. The integration invokes the relevant Ansible response playbook.
6. Ansible executes the response action on the target machine.
7. Ollama performs AI-assisted triage after the Ansible step.
8. The workflow saves the incident artifacts as `report.md` and `evidence.txt`.

## 5. Separation of Responsibilities

| Component | Primary responsibility |
|---|---|
| Wazuh | Collect events, apply detection rules, and generate alerts |
| `custom-soar` | Connect Wazuh alerts to the response and triage workflow |
| Ansible | Execute the configured response playbook on the target |
| Ollama | Provide AI-assisted alert and evidence triage after the response |
| Case files | Preserve the incident report and supporting evidence |

## 6. Important Lab Notes

- Keep the attacker/test VM off the allowlist so that its failed SSH login activity can be detected during testing.
- Ensure the Ubuntu target is configured for SSH key authentication and the required sudo access.
- Ensure the Windows target is configured for WinRM and the required audit policy.
- The supplied workflow places Ansible response before Ollama triage.
- Treat the AI-generated triage as analyst assistance. The diagram does not specify autonomous approval or execution of response actions by Ollama.
- Verify that the case files are created for each tested incident.

## 7. Expected Output

For each alert processed through the workflow, the expected artifacts are:

```text
case-files/
├── report.md
└── evidence.txt
```

- `report.md` contains the readable incident report.
- `evidence.txt` contains the supporting evidence collected during the workflow.

## 8. Summary

The workflow combines Wazuh detection, Ansible response automation, and Ollama-assisted triage:

- **Wazuh** detects suspicious activity and generates the alert.
- **The custom SOAR integration** connects the alert to the response workflow.
- **Ansible** runs the response playbook on the target machine first.
- **Ollama** provides AI-assisted triage afterwards.
- **Case files** preserve the report and evidence.

This design separates detection, automated response, AI-assisted analysis, and incident documentation into distinct stages.
