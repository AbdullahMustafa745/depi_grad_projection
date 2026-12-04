# Wazuh Custom Rules - Trigger Commands

This document lists the commands used to trigger the custom Wazuh rules
in the lab, grouped by operating system and rule category.

## 1. Ubuntu (Linux) Rules

### Rules 100100 & 100101 - SSH Brute Force (Valid / Invalid Users)

**Bash (recommended):**

``` bash
for i in {1..8}; do
    sshpass -p "WrongPass123" ssh -o StrictHostKeyChecking=no fakeuser$i@127.0.0.1 2>/dev/null
done
```

**Atomic Red Team (in sudo pwsh):**

``` powershell
Invoke-AtomicTest T1110.004 -TestNumbers 1
```

### Rule 100102 - Successful SSH Login After Brute Force

**Bash (run within 5 minutes after Rule 100100/100101 and enter valid
password):**

``` bash
ssh amr@127.0.0.1
```

### Rules 100110 & 100120 - Persistence via Cron Job

**In sudo pwsh (after importing Atomic Red Team module):**

``` powershell
Invoke-AtomicTest T1053.003 -TestNumbers 2

# Cleanup:
Invoke-AtomicTest T1053.003 -TestNumbers 2 -Cleanup
```

## 2. Windows General Rules

### Rules 100200 & 100201 - Windows Password Brute Force

**PowerShell (Administrator):**

``` powershell
1..15 | ForEach-Object { net use \\127.0.0.1\IPC$ /user:fakeuser WrongPass123! 2>$null }
```

### Rule 100202 - Security Audit Log Cleared

**PowerShell / CMD (Administrator):**

``` powershell
wevtutil cl Security
```

### Rule 100203 - Local Account Creation

**Option A - Atomic Red Team (Admin PowerShell):**

``` powershell
Invoke-AtomicTest T1136.001 -TestNumbers 4

# Cleanup:
Invoke-AtomicTest T1136.001 -TestNumbers 4 -Cleanup
```

**Option B - Built-in Command (Admin PowerShell):**

``` powershell
net user soartest P@ssw0rd123! /add

# Cleanup:
net user soartest /delete
```

### Rule 100205 - Persistence via New Service

**Option A - Atomic Red Team (Admin PowerShell):**

``` powershell
Invoke-AtomicTest T1543.003 -TestNumbers 2

# Cleanup:
Invoke-AtomicTest T1543.003 -TestNumbers 2 -Cleanup
```

**Option B - Built-in Command (Admin PowerShell):**

``` powershell
sc.exe create SoarTestSvc binPath= "C:\Windows\System32\cmd.exe" start= demand

# Cleanup:
sc.exe delete SoarTestSvc
```

## 3. Windows PowerShell Rules

### Rule 100206 - Suspicious PowerShell Download (Module Logging - Event 4103)

**PowerShell:**

``` powershell
Invoke-WebRequest -Uri "https://example.com" -OutFile "$env:TEMP\test.html"
```

### Rule 100207 - Suspicious PowerShell URL / File (Script Block Logging - Event 4104)

**PowerShell:**

``` powershell
Invoke-WebRequest -Uri "https://bit.ly/test" -ErrorAction SilentlyContinue
```

### Rule 100208 - Security & User Discovery (Transcription)

**PowerShell (spawns a new session and exits to flush transcript):**

``` powershell
powershell -Command "Get-MpPreference; Get-LocalUser; Get-NetIPAddress"
```

## 4. FIM & VirusTotal Integration Rules (Ubuntu)

### Rules 100300, 100301, 100302 & 100303 - Malicious File Drop & Removal

**Bash (downloads EICAR test file into monitored directory):**

``` bash
curl -Lo /home/amr/Desktop/gello/eicar.com https://secure.eicar.org/eicar.com
```
