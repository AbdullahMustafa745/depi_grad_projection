# SOAR Lab Installation and Initial Setup

This guide covers installation and initial configuration of the SOAR lab components: Wazuh Manager, Ansible, Ollama, and the Ubuntu target.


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

## 7. SOAR Configuration and Implementation Files

The SOAR project also includes the following configuration and implementation files:

- **Linux Ansible playbook (`.yml`)** — contains the response and remediation tasks for the Linux agent.
- **Windows Ansible playbook (`.yml`)** — contains the response and remediation tasks for the Windows agent.
- **`ansible.cfg`** — contains the Ansible configuration settings.
- **Inventory file (`.ini`)** — defines the managed Linux and Windows hosts and their connection details.
- **`custom-soar.py`** — handles Wazuh alerts and triggers the appropriate SOAR response workflow.

The scripts and configuration contents are not included in this installation guide. Each file will be documented separately in its own Markdown (`.md`) file.
