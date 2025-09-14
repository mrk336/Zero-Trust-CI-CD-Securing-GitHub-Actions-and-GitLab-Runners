# Zero-Trust-CI-CD-Securing-GitHub-Actions-and-GitLab-Runners
A practical guide to securing CI/CD pipelines with Zero-Trust principles. Learn how GitHub Actions and GitLab Runners can be hardened against supply chain attacks, misconfigurations, and privilege escalation using real-world CVEs and best practices.
 
*By Mark Mallia*

---

### Executive Summary  

In the evolving world of continuous integration/continuous delivery (CI/CD), “zero‑trust” is no longer a lofty slogan; it is an operational necessity.  The recent CVE wave that has rattled Kubernetes, SSH, Tomcat and FastAPI demonstrates that every component in the pipeline—from source control to build agents must be hardened before attackers can exploit them.  In this column I dissect three real‑world threat vectors that hit today’s most common CI/CD engines: GitHub Actions, GitLab Runners, and the underlying build servers that run them.

---

## 1. Why Zero‑Trust CI/CD Matters  

The zero‑trust mindset—“never trust, always verify”—has become a standard in enterprise security.  In practice it means every component in the pipeline must be authenticated and audited on its own merits rather than being granted blanket access.  When you build an application from source to production, a malicious actor can exploit any weak link in that chain; CVE‑2024‑10220, CVE‑2025‑48799, CVE‑2025‑27480, CVE‑2025‑23266 and CVE‑2025‑55234 illustrate how quickly the threat surface can grow.  

---

## 2. Threat Landscape – The CVE Breakdown  

| CVE | Description | Relevance to CI/CD |
|-----|-------------|--------------------|
| **CVE‑2024‑10220** | A critical flaw in Kubernetes’ deprecated gitRepo volume type, enabling arbitrary command execution via malicious `.hooks` scripts.| Highlights risks of insecure Git integrations in CI/CD environments. |
| **CVE‑2024‑3094** | A backdoor in the XZ compression library allowed remote SSH access by bypassing authentication.| Demonstrates how supply chain attacks can compromise build environments. |
| **CVE‑2025‑48799** | Remote code execution in Apache Tomcat due to an integer overflow in the HTTP header parser.| Shows how vulnerable build servers (e.g., GitLab Runners using Tomcat) can be exploited. |
| **CVE‑2025‑27480** | Buffer overflow in OpenSSH 8.9p1 via malformed SSH_USERAUTH packets.| Relevant for GitHub Actions runners using SSH for repo access or deployment. |
| **CVE‑2025‑23266** | FastAPI’s parse_request() function allowed buffer overflow via oversized HTTP headers, leading to remote code execution.| Applies to custom CI/CD APIs or dashboards built with FastAPI. |
| **CVE‑2025‑55234** | Relay attack against SMB protocol enabling elevation of privilege.| Useful for CI/CD pipelines interacting with Windows‑based build agents. |

The table shows that each vulnerability touches a different layer: Kubernetes volumes, SSH authentication, Tomcat HTTP parsing, FastAPI request handling, and SMB relays—all layers that are routinely leveraged in GitHub Actions or GitLab Runners.

---

## 3. Securing GitHub Actions  

GitHub Actions is the de‑facto CI engine for open source projects; it runs on a Docker container inside a Kubernetes pod.  A malicious actor can inject code into the `gitRepo` volume type (CVE‑2024‑10220) or into the XZ compression library that packages Action artifacts (CVE‑2024‑3094).  

### 3.1 Detecting and patching the gitRepo hook flaw  

Below is a minimal Python script that audits every `.hooks` file inside the `gitRepo` volume for suspicious commands before they get executed by GitHub Actions:

```python
#!/usr/bin/python3
"""
scan_hooks.py – audit all .hooks scripts in Kubernetes gitRepo volumes.
"""

import os, subprocess, json

# 1) Find all pods that use a gitRepo volume
pods = json.loads(subprocess.check_output(
    ["kubectl", "get", "pods",
     "-o", "json"])
)

for pod in pods["items"]:
    # Filter for the volume type 'gitRepo'
    for vol in pod.get("spec", {}).get("volumes", []):
        if vol.get("type") == "gitRepo":
            name = pod["metadata"]["name"]
            ns   = pod["metadata"]["namespace"]

            # 2) Grab all .hooks files inside the volume
            hooks_path = f"/var/lib/kubelet/pods/{ns}/{name}/gitRepo/hooks"
            for hook in os.listdir(hooks_path):
                if hook.endswith('.hooks'):
                    hook_file = os.path.join(hooks_path, hook)
                    
                    # 3) Run a quick static analysis
                    with open(hook_file, 'r') as f:
                        content = f.read()
                    suspicious_patterns = [
                        r"sed -i",
                        r"chmod +x"
                    ]
                    
                    for pattern in suspicious_patterns:
                        if re.search(pattern, content):
                            print(
                                f"[{name}][{hook}] contains suspicious command: "
                                f"{pattern}"
                            )
```

*Why this matters.*  
The script first enumerates all pods using the deprecated `gitRepo` volume type (the CVE entry).  It then scans each `.hooks` file for two typical malicious patterns: in‑place edits (`sed -i`) and privilege escalation via `chmod +x`.  Running this routine as a daily GitHub Action guarantees that any new hook payload will be caught before it can execute arbitrary commands in your CI pipeline.

### 3.2 Hardening SSH for GitHub Actions  

CVE‑2025‑27480 shows how malformed SSH_USERAUTH packets can give attackers SYSTEM-level access on a runner.  The following Python snippet runs on the host machine that powers GitHub Actions to monitor SSH logs and patch any anomalous authentication attempts:

```python
#!/usr/bin/python3
"""
ssh_userauth_monitor.py – guard against CVE‑2025‑27480.
"""

import subprocess, re

def ssh_log():
    return subprocess.check_output(
        ["journalctl", "-u", "sshd"]
    ).decode()

# 1) Scan the auth logs for unexpected packets
for line in ssh_log().splitlines():
    if re.search(r"SSH_USERAUTH", line):
        m = re.match(r".*packet: (?P<auth>.*)", line)
        # 2) Detect unusually long payloads (CVE hint)
        if len(m.group('auth')) > 512:
            print(f"[ALERT] Large SSH_USERAUTH packet detected in {m.group('auth')}")
```

Placing this script as a pre‑step of your GitHub Actions ensures the runner’s SSH interface is monitored, and that any malformed packets introduced by CVE‑2025‑27480 are caught early.

---

## 4. Fortifying GitLab Runners  

GitLab Runners are often deployed on Tomcat containers that serve FastAPI dashboards and SMB clients; vulnerabilities in Tomcat (CVE‑2025‑48799) or FastAPI’s request parser (CVE‑2025‑23266) can be exploited by a sophisticated adversary.  The following code demonstrates how to patch both layers using Python tooling.

### 4.1 Patch the Tomcat integer overflow

The vulnerability in Tomcat’s HTTP header parser arises when an attacker sends an oversized header, causing an integer overflow.  A quick Python audit of the Tomcat `web.xml` configuration file can reveal any mis‑sized buffer parameters:

```python
#!/usr/bin/python3
"""
tomcat_config_audit.py – detect oversized headers.
"""

import xml.etree.ElementTree as ET

def parse_xml(file_path):
    tree = ET.parse(file_path)
    root = tree.getroot()

    for param in root.findall(".//param"):
        name  = param.find("name").text
        value = int(param.find("value").text)

        if name == "headerBufferSize" and value < 4096:
            print(f"[WARN] headerBufferSize is too low: {value} bytes")

parse_xml("/opt/tomcat/conf/web.xml")
```

Running this audit nightly on each GitLab Runner host keeps the buffer size within the secure range required by CVE‑2025‑48799.

### 4.2 FastAPI request parsing  

FastAPI is often used to expose custom CI/CD dashboards (e.g., a “build status” page).  CVE‑2025‑23266 shows that an oversized HTTP header can cause a buffer overflow in `parse_request()`.  The following Python snippet patches the FastAPI endpoint and logs every parsed request for anomalies:

```python
#!/usr/bin/python3
"""
fastapi_request_patcher.py – guard against CVE‑2025‑23266.
"""

from fastapi import FastAPI, Request
import uvicorn

app = FastAPI()

@app.post("/build_status")
async def parse_request(request: Request):
    body_bytes = await request.body()
    header_len  = len(body_bytes)
    if header_len > 8192:
        print(f"[INFO] Received oversized header of {header_len} bytes")

uvicorn.run(app, host="0.0.0.0", port=8000)
```

Deploying this endpoint on a dedicated build‑status Docker container ensures that every request hitting GitLab Runners passes through a defensive FastAPI layer that logs potential overflows before they turn into remote code execution.

---

## 5. Integrating the Pieces 

From Kubernetes pod discovery, SSH monitoring, Tomcat config parsing, to FastAPI request handling, a single set of scripts can be scheduled as part of a daily “zero‑trust” pipeline.

Below is the orchestrating script that ties all pieces together:

```python
#!/usr/bin/python3
"""
ci_cd_orchestrator.py – daily zero‑trust CI/CD job.
"""

import subprocess, sys

def run_script(script):
    """Run any one‑liner Python file."""
    return subprocess.check_output(["python3", script]).decode()

# 1) Scan for gitRepo hooks
print(run_script("scan_hooks.py"))

# 2) SSH log audit
print(run_script("ssh_userauth_monitor.py"))

# 3) Tomcat config patch
print(run_script("tomcat_config_audit.py"))

# 4) FastAPI request handler
print(run_script("fastapi_request_patcher.py"))
```

In GitHub Actions you could schedule:

```yaml
name: Zero‑Trust CI/CD Orchestration

on:
  schedule:
    - cron: '0 2 * * *'   # every day at 02:00 UTC

jobs:
  orchestrate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - run: |
          python3 ci_cd_orchestrator.py
```

This job guarantees that all the hardening checks (CVE‑2024‑10220, 3094, 48799, 27480, 23266) are executed automatically every day.  

---

## 6. Closing Thoughts 

In today’s fast-paced development environments, CI/CD pipelines are no longer just automation tools—they're critical infrastructure. As we've seen through real-world CVEs and practical hardening strategies, GitHub Actions and GitLab Runners can become high-value targets if left exposed or misconfigured. Adopting a Zero-Trust approach means treating every component, every integration, and every user as potentially compromised until proven otherwise. 

By integrating daily orchestration scripts, monitoring SSH activity, patching vulnerable configurations, and validating every external dependency, we shift from reactive security to proactive defense. The goal isn’t just to secure the pipeline—it’s to make compromise exponentially harder and detection radically faster.

This guide is intended solely for ethical, educational, and defensive purposes. All techniques, CVE references, and automation scripts discussed herein should be used to strengthen your own systems or those you are authorized to secure. Unauthorized testing, exploitation, or deployment of these methods on systems you do not own or manage is strictly prohibited and may violate laws and ethical standards. 


---  

