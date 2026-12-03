# SOAR Lab Installation and Initial Setup

This guide covers installation and initial configuration of the SOAR lab components: Wazuh Manager, Ansible, Ollama, and the Ubuntu target.

It does **not** cover custom detection rules, the `custom-soar` integration code, playbook implementation, Windows WinRM setup, or workflow testing. Those belong in separate documentation.

## 1. Lab Environment

| Machine | Role | IP address | Main purpose |
|---|---|---|---|
| Wazuh Manager | SOAR host | `192.168.67.134` | Hosts Ansible, Ollama, and SOAR files |
| Ubuntu agent | Linux target | `192.168.67.133` | Linux response target |
| Windows agent | Windows target | `192.168.67.139` | Windows response target |
| Test VM | Attacker/test machine | Set according to your lab | Generates test activity |

### Prerequisites

- All VMs must be connected to a network that allows the required communication.
- The Wazuh Manager should have at least 8 GB RAM and 4 CPUs, as recommended by the lab guide.
- Wazuh Manager, Indexer, and Dashboard should be installed.
- Both Ubuntu and Windows Wazuh agents should be installed and registered.
- Confirm that both agents appear as **Active** in the Wazuh Dashboard.

Check the manager listener:

```bash
sudo ss -tlnp | grep 1514
```

## 2. Install Ansible and Dependencies on the Wazuh Manager

Run on the Wazuh Manager:

```bash
sudo apt update
sudo apt install -y ansible python3-winrm curl
```

Install the Windows Ansible collection:

```bash
ansible-galaxy collection install ansible.windows
```

Verify Ansible:

```bash
ansible --version
```

## 3. Install Ollama

Run on the Wazuh Manager:

```bash
curl -fsSL https://ollama.com/install.sh | sh
```

Download the model used by the lab:

```bash
ollama pull llama3.2:3b
```

Verify the downloaded model:

```bash
ollama list
```

Test Ollama:

```bash
ollama run llama3.2:3b "hi"
```

The first request may take longer while the model loads.

## 4. Create the SOAR Working Directories

Run on the Wazuh Manager:

```bash
sudo mkdir -p /var/ossec/integrations/soar/{playbooks,cases}
```

The directory structure will be:

```text
/var/ossec/integrations/soar/
├── playbooks/
└── cases/
```

## 5. Generate an SSH Key for the Ubuntu Agent

Generate an RSA key pair on the Wazuh Manager:

```bash
sudo ssh-keygen -t rsa -b 4096 \
  -f /var/ossec/integrations/soar/soar_key -N ""
```

Copy the public key to the Ubuntu agent. Replace the placeholders with the actual Ubuntu username and IP:

```bash
sudo ssh-copy-id \
  -o KexAlgorithms=ecdh-sha2-nistp256,ecdh-sha2-nistp384 \
  -i /var/ossec/integrations/soar/soar_key.pub \
  UBUNTU_USER@UBUNTU_AGENT_IP
```

The RSA key and ECDH key exchange settings are used by the source lab for FIPS compatibility.

Test SSH access:

```bash
sudo ssh -i /var/ossec/integrations/soar/soar_key \
  -o KexAlgorithms=ecdh-sha2-nistp256,ecdh-sha2-nistp384 \
  UBUNTU_USER@UBUNTU_AGENT_IP
```

## 6. Configure the Ubuntu Agent

Run on the Ubuntu agent.

### 6.1 Install required packages

```bash
sudo apt update
sudo apt install -y iptables openssh-server
```

### 6.2 Configure sudo for Ansible

Replace `UBUNTU_USER` with the actual Ubuntu username:

```bash
echo "UBUNTU_USER ALL=(ALL) NOPASSWD:ALL" | sudo tee /etc/sudoers.d/soar
sudo chmod 440 /etc/sudoers.d/soar
sudo visudo -c
```

The `visudo` command should confirm that the sudoers configuration is valid.

### 6.3 Enable Syscheck monitoring for persistence locations

Open the Ubuntu Wazuh Agent configuration:

```bash
sudo nano /var/ossec/etc/ossec.conf
```

Inside the existing `<syscheck>` block, add:

```xml
<directories realtime="yes">/etc/cron.d,/etc/systemd/system</directories>
```

Restart the Wazuh Agent:

```bash
sudo systemctl restart wazuh-agent
sudo systemctl status wazuh-agent
```

Check the agent log for real-time monitoring:

```bash
sudo grep -i "real time monitoring" /var/ossec/logs/ossec.log | tail -3
```

## 7. Configure Ansible on the Wazuh Manager

Create the Ansible configuration file using the separate [`ansible.cfg`](../config/ansible.cfg) file in the repository.

Place it at:

`/var/ossec/integrations/soar/ansible.cfg`

