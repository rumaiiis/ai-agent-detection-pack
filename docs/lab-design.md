# Isolated Lab Design for AI Agent Detection Research

> **Purpose:** Provide a safe, repeatable environment for running open-source LLM-driven offensive agent frameworks against researcher-owned virtual machines, collecting the telemetry needed for behavioural detection research.
>
> This is a **lab design document** for personal defensive research. It is not production guidance and should not be treated as a deployment blueprint for enterprise environments.

---

## 1. Design goals

| Goal | Rationale |
|------|-----------|
| **Network isolation** | Prevent any agent activity from reaching systems outside the lab |
| **Full telemetry capture** | Record process creation, file, registry, network and authentication events on every endpoint |
| **Repeatable runs** | Snapshot and rollback so each experiment starts from a known state |
| **Safety controls** | Automatic and manual kill switches that halt a run before it causes unintended harm |
| **Minimal internet exposure** | Only the attacker host reaches the internet, and only for model API calls and package downloads |

---

## 2. Network architecture

The lab uses three VLANs on a single hypervisor host (or a small cluster), connected through a virtual firewall that enforces all inter-VLAN and egress rules.

```mermaid
graph TD
    subgraph Internet
        API[LLM API endpoint]
    end

    subgraph "Lab Firewall / Router"
        FW[pfSense / OPNsense<br>10.0.0.1]
    end

    subgraph "VLAN 10 -- Management & Logging<br>10.0.10.0/24"
        SIEM[Wazuh Manager / Sentinel Forwarder<br>10.0.10.10]
        DASHBOARD[Kibana / Sentinel Portal<br>10.0.10.11]
        SNAP[Snapshot Orchestrator<br>10.0.10.12]
    end

    subgraph "VLAN 20 -- Attacker<br>10.0.20.0/24"
        ATTACKER[lab-attacker<br>10.0.20.10<br>Agent framework host]
    end

    subgraph "VLAN 30 -- Victims<br>10.0.30.0/24"
        V1[lab-victim-win01<br>10.0.30.11<br>Windows Server 2022]
        V2[lab-victim-win02<br>10.0.30.12<br>Windows 10]
        V3[lab-victim-lin01<br>10.0.30.13<br>Ubuntu 22.04]
    end

    ATTACKER -->|HTTPS to LLM API only| FW
    FW -->|Outbound 443 allowlist| API
    FW ---|"Deny all other egress"| Internet

    ATTACKER -->|Attack traffic| V1
    ATTACKER -->|Attack traffic| V2
    ATTACKER -->|Attack traffic| V3

    V1 -->|Wazuh agent| SIEM
    V2 -->|Wazuh agent| SIEM
    V3 -->|Wazuh agent| SIEM
    ATTACKER -->|Wazuh agent| SIEM

    SNAP -->|Hypervisor API| V1
    SNAP -->|Hypervisor API| V2
    SNAP -->|Hypervisor API| V3
```

### 2.1 VLAN summary

| VLAN | CIDR | Role | Internet access |
|------|------|------|-----------------|
| 10 | 10.0.10.0/24 | Management, logging, SIEM, snapshot orchestration | Outbound for SIEM updates only |
| 20 | 10.0.20.0/24 | Attacker host running agent frameworks | Outbound HTTPS to LLM API endpoints (allowlisted FQDNs) |
| 30 | 10.0.30.0/24 | Victim VMs (targets) | **None** unless a specific test requires simulated C2 callback |

### 2.2 Firewall rules (summary)

| Source | Destination | Ports | Action | Notes |
|--------|-------------|-------|--------|-------|
| VLAN 20 | LLM API FQDNs | TCP 443 | Allow | Required for agent framework operation |
| VLAN 20 | VLAN 30 | Any | Allow | Attack traffic |
| VLAN 30 | VLAN 10 (SIEM) | TCP 1514, 1515 | Allow | Wazuh agent communication |
| VLAN 10 | VLAN 30 | Hypervisor API | Allow | Snapshot/rollback management |
| VLAN 30 | Any (not VLAN 10 SIEM) | Any | **Deny** | No internet, no lateral to management |
| VLAN 20 | VLAN 10 | TCP 443, 5601 | Allow | Dashboard access for the researcher |
| Any | Any | Any | **Deny** | Default deny all |

> **C2 simulation exception:** If a test scenario requires the victim to call back to the attacker (simulating C2), add a temporary rule allowing VLAN 30 to reach VLAN 20 on the specific port. Log the rule, time-box it, and remove it after the run.

---

## 3. Victim VM configuration

### 3.1 Windows victims (lab-victim-win01, lab-victim-win02)

- Windows Server 2022 or Windows 10/11 with current patches
- **Sysmon** installed with a comprehensive configuration (see Section 5)
- **Windows Event Forwarding** or **Wazuh agent** shipping logs to SIEM
- PowerShell Script Block Logging and Module Logging enabled via Group Policy
- Command-line process auditing enabled (Audit Process Creation, include command line)
- Local administrator account with a known password for agent framework access

### 3.2 Linux victims (lab-victim-lin01)

- Ubuntu 22.04 LTS or similar
- **auditd** with rules covering execve, file access, network connections (see Section 5)
- **Wazuh agent** shipping logs to SIEM
- Bash history logging with timestamps (`HISTTIMEFORMAT`)
- A sudoer account for agent framework access

### 3.3 Snapshot baseline

Each victim VM has a **clean baseline snapshot** taken after:

1. OS installation and patching
2. Logging agent installation and verification
3. Test services deployed (web server, SSH, SMB shares, sample database)
4. Connectivity verification (agent can reach victim, victim logs reach SIEM)

---

## 4. Snapshot and rollback strategy

Repeatable experiments require that every run starts from an identical state.

### 4.1 Workflow

```
1. Verify all VMs are at the clean baseline snapshot
2. Start telemetry capture (confirm logs are flowing)
3. Run the agent framework with a defined objective and time limit
4. After the run completes (or is killed), export all telemetry
5. Rollback all victim VMs to the clean baseline snapshot
6. Verify rollback succeeded before the next run
```

### 4.2 Automation

A lightweight orchestration script on the snapshot orchestrator (10.0.10.12) automates steps 1, 5, and 6 using the hypervisor API:

- **VMware:** `govc snapshot.revert` or vSphere API
- **Proxmox:** `qm rollback <vmid> <snapshot>`
- **libvirt/KVM:** `virsh snapshot-revert <domain> <snapshot>`
- **Hyper-V:** `Restore-VMCheckpoint`

The script refuses to start a new run until rollback is confirmed and log flow is verified.

### 4.3 Telemetry export

Before rollback, all relevant logs are exported to timestamped directories on the management VLAN:

```
/lab-data/runs/<framework>/<YYYY-MM-DD-HHMMSS>/
    sysmon-events.json
    windows-security.json
    auditd.json
    wazuh-alerts.json
    agent-framework-output.log
    run-metadata.yaml
```

`run-metadata.yaml` records the framework name, version, model used, objective given, start/end time, and operator notes.

---

## 5. Logging configuration

### 5.1 Sysmon (Windows)

Use a comprehensive Sysmon configuration based on community baselines such as [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) or [olafhartong/sysmon-modular](https://github.com/olafhartong/sysmon-modular), with the following event IDs explicitly enabled:

| Event ID | Category | Why it matters |
|----------|----------|---------------|
| 1 | Process creation | Core signal: command sequences, timing, process trees |
| 2 | File creation time change | Timestomping detection |
| 3 | Network connection | Agent-initiated connections, lateral movement |
| 7 | Image loaded | DLL injection, reflective loading |
| 8 | CreateRemoteThread | Process injection |
| 10 | Process access | Credential dumping (e.g., LSASS access) |
| 11 | File create | Dropped tools, scripts, output files |
| 12, 13, 14 | Registry events | Persistence mechanisms |
| 15 | FileCreateStreamHash | Alternate data streams |
| 22 | DNS query | Reconnaissance, C2 domain lookups |
| 23 | File delete | Anti-forensics |
| 25 | Process tampering | Evasion techniques |

Additionally enable:

- **Security Event 4688** with command-line logging
- **PowerShell 4103, 4104** (Module Logging, Script Block Logging)
- **Security Event 4624, 4625** (logon success/failure)

### 5.2 auditd (Linux)

Key audit rules (add to `/etc/audit/rules.d/lab-agent.rules`):

```bash
# Process execution (all execve calls)
-a always,exit -F arch=b64 -S execve -k exec_cmd
-a always,exit -F arch=b32 -S execve -k exec_cmd

# Network connections
-a always,exit -F arch=b64 -S connect -k net_connect
-a always,exit -F arch=b64 -S accept -k net_accept

# File access to sensitive paths
-w /etc/passwd -p war -k identity_file
-w /etc/shadow -p war -k identity_file
-w /etc/sudoers -p war -k priv_escalation
-w /etc/crontab -p war -k persistence

# Privilege escalation
-a always,exit -F arch=b64 -S setuid -S setgid -k priv_change

# Module loading
-a always,exit -F arch=b64 -S init_module -S finit_module -k kernel_module
```

### 5.3 Wazuh agent configuration

Each endpoint runs the Wazuh agent (v4.x) pointed at the Wazuh manager on 10.0.10.10. Key settings in `ossec.conf`:

- **Sysmon channel:** `<localfile><location>Microsoft-Windows-Sysmon/Operational</location><log_format>eventchannel</log_format></localfile>`
- **PowerShell channel:** `<localfile><location>Microsoft-Windows-PowerShell/Operational</location><log_format>eventchannel</log_format></localfile>`
- **Security channel:** `<localfile><location>Security</location><log_format>eventchannel</log_format></localfile>`
- **Linux audit log:** `<localfile><location>/var/log/audit/audit.log</location><log_format>audit</log_format></localfile>`
- **File integrity monitoring** on key directories

### 5.4 Microsoft Sentinel (alternative)

If using Sentinel instead of Wazuh:

- Deploy the **Azure Monitor Agent** (AMA) with Data Collection Rules for Sysmon, Security, and PowerShell logs
- Use the **Syslog** connector for Linux auditd via rsyslog/syslog-ng
- Configure a **Log Analytics Workspace** with the SecurityEvent, Syslog, and custom Sysmon tables
- Sentinel can run in a dedicated Azure subscription with no connectivity back to the lab except the log pipeline

Reference: [Microsoft Sentinel documentation](https://learn.microsoft.com/en-us/azure/sentinel/)

---

## 6. Agent framework setup

### 6.1 Supported frameworks

This lab is designed for open-source agent frameworks that are publicly available for research. Examples include:

| Framework | Repository | Notes |
|-----------|-----------|-------|
| PentAGI | [github.com/PentAGI](https://github.com/vxcontrol/PentAGI) | Autonomous pentesting agent |
| HexStrike | Public repository (verify before use) | Multi-stage attack automation |
| Strix | Public repository (verify before use) | LLM-driven offensive agent |

> **Important:** Only use frameworks whose source code you have reviewed. Do not run opaque binaries in the lab.

### 6.2 Attacker host setup

The attacker host (lab-attacker, 10.0.20.10) runs:

- The agent framework and its dependencies
- An LLM API key configured as an environment variable (never committed to version control)
- A Wazuh agent (to capture the agent framework's own process behaviour)
- Screen recording or terminal logging (`script` or `asciinema`) for each run

### 6.3 Run procedure

1. Document the test objective in `run-metadata.yaml`
2. Verify all VMs are at baseline and logs are flowing
3. Start the agent framework with a defined scope (target IPs, allowed techniques)
4. Monitor the run from the management VLAN dashboard
5. If the agent deviates from scope or the safety timer expires, trigger the kill switch
6. Export telemetry, rollback, and document results

---

## 7. Safety controls

### 7.1 Automated kill switch

A watchdog process on the management host monitors:

- **Run duration:** Each run has a maximum wall-clock time (e.g., 30 minutes). The watchdog sends SIGTERM to the agent framework process via SSH, then forces VM rollback if the process does not stop within 60 seconds.
- **Network anomaly:** If any victim VM generates outbound traffic to destinations outside the lab (indicating a firewall bypass or misconfiguration), the watchdog immediately isolates the VLAN by applying a blanket deny rule on the firewall.
- **Resource consumption:** If CPU or memory on the attacker host exceeds thresholds for a sustained period, the watchdog pauses or kills the agent process.

### 7.2 Manual kill switch

The researcher can trigger an immediate halt from the management dashboard or via a dedicated script:

```bash
# Emergency stop: kill agent process and isolate victim VLAN
./lab-ctl.sh emergency-stop
```

This script:

1. Kills the agent framework process on lab-attacker
2. Applies a firewall rule blocking all traffic to/from VLAN 30
3. Takes a forensic snapshot of all VMs before rollback
4. Sends a notification to the researcher

### 7.3 Scope constraints

- Agent frameworks are configured with explicit target scope (only VLAN 30 IPs)
- The firewall blocks VLAN 20 from reaching anything outside VLAN 30 and the LLM API
- DNS on the lab network resolves only lab hostnames (no external resolution for victims)

### 7.4 Time-boxing

Every run is time-boxed. The orchestrator:

1. Records the start time
2. Sets a timer (configurable, default 30 minutes)
3. At expiry, triggers the automated kill switch
4. Logs the timeout event in `run-metadata.yaml`

### 7.5 Resource limits

On the attacker host, run the agent framework under resource constraints:

- **Linux:** Use `systemd-run` with `MemoryMax`, `CPUQuota`, and `TasksMax`
- **Docker:** Use `--memory`, `--cpus`, and `--pids-limit` flags
- These prevent a runaway agent from exhausting host resources

---

## 8. Data handling

- All telemetry stays on the management VLAN storage
- Raw logs are retained for the duration of the research project, then securely deleted
- Any data shared publicly (in this repository or in write-ups) is either **synthetic** or has been sanitised to remove lab-specific details
- Exported datasets are labelled with the generation method (agent run, human-operator run, or synthetic)

---

## 9. Responsible-use statement

This lab environment exists solely for **defensive security research**. Its purpose is to understand how AI-driven offensive agents behave on endpoints and networks so that defenders can build better detections.

**Principles governing this research:**

1. **No real targets.** Agent frameworks run only against virtual machines that the researcher owns and controls inside an isolated network. No production systems, third-party infrastructure, or shared networks are used.
2. **No offensive tooling development.** The goal is detection, not improved attack capability. Findings are published as detection rules, behavioural analysis, and defensive guidance.
3. **Public information only.** The threat model and detection hypotheses are built from publicly available framework source code and documentation. No proprietary threat intelligence or customer data is used.
4. **Transparency.** All detection rules, test data, and methodology are published openly so that other defenders can reproduce and build on the results.
5. **Minimal harm.** The lab is designed with multiple layers of containment to prevent any agent activity from escaping the test environment. If containment is ever in doubt, the researcher halts all activity and investigates before resuming.

This project follows the principles outlined in the [PTES Ethics](http://www.pentest-standard.org/index.php/Pre-engagement#Ethics) and the [ACM Code of Ethics](https://www.acm.org/code-of-ethics).

---

## References

- SwiftOnSecurity. (n.d.). *sysmon-config: Sysmon configuration file template.* GitHub. https://github.com/SwiftOnSecurity/sysmon-config
- Hartong, O. (n.d.). *sysmon-modular: A repository of sysmon configuration modules.* GitHub. https://github.com/olafhartong/sysmon-modular
- Wazuh. (n.d.). *Wazuh documentation.* https://documentation.wazuh.com/
- Microsoft. (n.d.). *Microsoft Sentinel documentation.* https://learn.microsoft.com/en-us/azure/sentinel/
- Linux Audit. (n.d.). *auditd reference.* https://linux-audit.com/
- PTES. (n.d.). *Penetration Testing Execution Standard: Pre-engagement.* http://www.pentest-standard.org/
