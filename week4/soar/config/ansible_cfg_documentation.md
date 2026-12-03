# Ansible Configuration (`ansible.cfg`)

This file contains the Ansible settings used by the SOAR lab.

## Configuration

Save the following content in a file named `ansible.cfg`:

```ini
[defaults]
host_key_checking = False

[ssh_connection]
ssh_args = -o KexAlgorithms=ecdh-sha2-nistp256,ecdh-sha2-nistp384
```

## Installation path

For this lab, place the configuration file at:

```text
/var/ossec/integrations/soar/ansible.cfg
```

Ansible automatically reads `ansible.cfg` when it is in the current working directory, provided that no higher-precedence configuration source overrides it.

## Settings explained

- `[defaults]`: Contains general Ansible settings.
- `host_key_checking = False`: Disables SSH host-key verification. This is convenient in an isolated lab, but reduces protection against machine-in-the-middle attacks. Do not use this setting in production.
- `[ssh_connection]`: Contains SSH connection settings.
- `ssh_args`: Restricts SSH key exchange to the listed ECDH algorithms for compatibility with the lab's SSH/FIPS configuration.

## Verify the configuration

From the SOAR directory, run:

```bash
cd /var/ossec/integrations/soar
ansible --version
ansible-config view
```

`ansible-config view` displays the configuration file Ansible is using, when one is found.
