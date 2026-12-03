#!/usr/bin/env python3
import sys, os, json, subprocess, urllib.request, datetime

BASE = "/var/ossec/integrations/soar"
OLLAMA = "http://localhost:11434/api/generate"
MODEL = "llama3.2:3b"
ACTIONS = {"100102": "block_ip", "100110": "remove_persistence",
           "100203": "disable_user", "100205": "remove_service"}

alert = json.load(open(sys.argv[1]))
rid = alert["rule"]["id"]
d = alert.get("data", {})
win = d.get("win", {}).get("eventdata", {})
srcip = d.get("srcip", "")
agent = alert["agent"]["name"]
file_path = alert.get("syscheck", {}).get("path", "")
action = ACTIONS.get(rid, "none")
case_id = datetime.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + rid

if rid in ("100203", "100205"):
    playbook, host = "remediate_windows.yml", "win-agent"
else:
    playbook, host = "contain_malware.yml", "ubuntu-agent"

extra = {"target_host": host, "srcip": srcip, "action": action, "rule_id": rid,
         "case_id": case_id, "file_path": file_path,
         "service_name": win.get("serviceName", ""),
         "user_name": win.get("targetUserName", "")}

# 1. Response first: the AI never delays the action
env = {**os.environ, "ANSIBLE_CONFIG": f"{BASE}/ansible.cfg", "HOME": BASE}
subprocess.run(["ansible-playbook", f"{BASE}/playbooks/{playbook}",
                "-e", json.dumps(extra)], timeout=300, env=env)

# 2. AI triage afterwards (short prompt, short answer)
prompt = f"""You are a SOC analyst. Return ONLY JSON with keys:
summary (one sentence), severity (low/medium/high/critical), next_steps (list of 2).
Alert: {alert['rule'].get('description','')} (rule {rid}) agent={agent} srcip={srcip}
Log: {alert.get('full_log','')[:300]}"""

req = urllib.request.Request(OLLAMA, json.dumps({
    "model": MODEL, "prompt": prompt, "stream": False, "format": "json",
    "keep_alive": "30m", "options": {"num_predict": 150}
}).encode(), {"Content-Type": "application/json"})
try:
    triage = json.loads(json.loads(urllib.request.urlopen(req, timeout=300).read())["response"])
except Exception as e:
    triage = {"summary": f"LLM unavailable: {e}"}

open(f"{BASE}/cases/{case_id}_report.md", "w").write(
    f"# Case {case_id}\n- Rule: {rid} - {alert['rule']['description']}\n"
    f"- Agent: {agent}\n- Source IP: {srcip}\n- Action: {action}\n\n"
    f"## AI triage\n```json\n{json.dumps(triage, indent=2)}\n```\n")
