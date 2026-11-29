# Threat Model: LLM-Driven Offensive Security Agent Frameworks

> **Scope:** Public, open-source agent frameworks that automate penetration testing tasks using large language models. This analysis draws only on publicly available documentation, source code and blog posts. It is intended for defensive research.

## 1. Agent Architecture Overview

LLM-driven offensive agents share a common architecture regardless of the specific framework. The core loop has three stages: **planning**, **tool execution** and **output parsing**. The LLM acts as a reasoning engine that receives an objective, breaks it into sub-tasks, invokes tools to carry them out and interprets the results to decide the next action.

### 1.1 Planning Loop

```mermaid
flowchart TD
    A[Objective / Prompt] --> B[LLM Planner]
    B --> C{Decompose into sub-tasks}
    C --> D[Select tool and arguments]
    D --> E[Execute tool]
    E --> F[Capture output]
    F --> G[LLM parses output]
    G --> H{Goal achieved?}
    H -- No --> B
    H -- Yes --> I[Report results]
    G --> J[Update context / memory]
    J --> B
```

**PentAGI** implements this as a multi-agent system written in Go (with a TypeScript frontend) that runs tools inside Docker containers. It uses specialised sub-agents (a searcher, a coder, an installer, a pentester, a reporter) coordinated by a primary agent that delegates tasks and aggregates results. The Docker socket is mounted into the main container, and sandbox containers (using images like `vxcontrol/kali-linux`) execute the actual tools [1].

**HexStrike** uses a two-process Python architecture: a FastMCP stdio client (`hexstrike_mcp.py`) forwards tool calls over HTTP to a Flask server (`hexstrike_server.py`) listening on port 8888. The server exposes API routes such as `/api/command` and `/api/tools/<name>` for tool execution, and tools include nmap, nuclei, gobuster and cloud security scanners [2].

**Strix** is a Python 3.12+ agent (package `strix-agent`) that runs tools inside Docker containers with `NET_ADMIN` and `NET_RAW` capabilities. It includes a Go-based terminal UI (`strix-tui`), uses the OpenAI Agents SDK for orchestration, and writes output to `strix_runs/` directories. Sandbox containers use a keep-alive command (`tail -f /dev/null`) with Caido as the HTTP proxy [3].

### 1.2 Tool Execution

All three frameworks execute operating system commands through a programmatic interface rather than an interactive terminal session. The typical chain is:

1. The LLM generates a command string or structured tool call.
2. The framework's execution layer spawns a subprocess (or container) to run the command.
3. Standard output and standard error are captured as strings.
4. The captured output is fed back to the LLM as context for the next decision.

PentAGI runs tools inside Docker containers, mounting the host Docker socket (`/var/run/docker.sock`) and using sandbox images configured via `DOCKER_DEFAULT_IMAGE` and `DOCKER_DEFAULT_IMAGE_FOR_PENTEST` environment variables [1]. HexStrike executes tools through its Flask server API (`/api/command`, `/api/tools/<name>`), with tool output captured and returned as JSON [2]. Strix uses the OpenAI Agents SDK's `DockerSandboxClient` to manage sandbox containers, binding exposed ports to `127.0.0.1` and mounting local source trees as read-only volumes [3].

### 1.3 Output Parsing

The LLM receives raw tool output (often truncated to fit the context window) and must extract actionable information: IP addresses, open ports, usernames, file paths, error messages. This parsing step is what allows the agent to chain techniques together without human intervention.

A key behavioural difference from human operators is that the agent processes output programmatically and immediately acts on it. There is no pause to read, no scrolling, no copy-paste delay. The time between receiving output and issuing the next command is bounded only by LLM inference latency.

## 2. Attack Lifecycle Through the Agent Lens

Agent frameworks follow a lifecycle that maps to the traditional penetration testing methodology, but with characteristics that differ from manual operation at every phase.

### 2.1 Reconnaissance and Discovery

The agent begins with broad enumeration. Given a target scope (a network range or a single host), it systematically discovers:

- Network services via port scanning (nmap, masscan)
- Operating system and service versions
- User accounts and groups
- File system contents
- Running processes and scheduled tasks
- Network shares and trust relationships

**Agent characteristic:** The enumeration tends to be breadth-first and exhaustive. A human operator typically focuses on the most promising services first; an agent will often scan everything before prioritising, because the LLM plans the full enumeration sequence upfront [1][4].

### 2.2 Exploitation and Privilege Escalation

Based on the reconnaissance data, the agent selects and executes exploitation techniques:

- Known vulnerability exploits (often via tools like Metasploit or searchsploit)
- Credential attacks (brute force, password spraying, credential dumping)
- Misconfiguration abuse (writable directories, weak permissions, SUID binaries)
- Privilege escalation scripts (linpeas, winpeas, PowerUp)

**Agent characteristic:** The agent will often try multiple escalation paths in rapid sequence, moving to the next technique within seconds of a failure, without the deliberation time a human operator would take [4].

### 2.3 Lateral Movement and Persistence

If the objective calls for it, the agent uses obtained credentials or sessions to move to other systems:

- SSH, RDP, WinRM, PSExec
- Pass-the-hash, pass-the-ticket
- Scheduled tasks or services for persistence

**Agent characteristic:** Lateral movement commands appear in tight clusters, often using the same credential material across multiple targets within a short window [1][2].

### 2.4 Data Collection and Reporting

The agent collects evidence (screenshots, files, credential dumps) and compiles a report. Many frameworks have a dedicated reporting sub-agent or function [1].

## 3. MITRE ATT&CK Mapping

The following table maps agent behaviours to ATT&CK techniques. The "Agent Signal" column highlights what distinguishes agent use of the technique from human use.

| Phase | Behaviour | ATT&CK Technique | ID | Agent Signal |
|---|---|---|---|---|
| Execution | Shell commands via subprocess | Command and Scripting Interpreter | T1059 | Rapid sequential commands from a single parent process (Python interpreter) with no interactive shell characteristics |
| Execution | Python-based tool invocation | Command and Scripting Interpreter: Python | T1059.006 | Python parent spawning system utilities in tight loops |
| Discovery | OS and hardware enumeration | System Information Discovery | T1082 | Multiple discovery commands (hostname, uname, systeminfo) issued within seconds |
| Discovery | File system enumeration | File and Directory Discovery | T1083 | Recursive directory listing and file searches across the entire filesystem |
| Discovery | Port and service scanning | Network Service Scanning | T1046 | Full port scans launched immediately after initial access, often with aggressive timing flags |
| Discovery | User and group enumeration | Account Discovery | T1087 | Local and domain account enumeration commands in rapid succession |
| Discovery | Network configuration | System Network Configuration Discovery | T1016 | ipconfig, ifconfig, route, arp commands issued as a batch |
| Discovery | Process listing | Process Discovery | T1057 | ps, tasklist issued alongside other discovery commands in a burst |
| Persistence | Scheduled tasks or cron jobs | Scheduled Task/Job | T1053 | Tasks created programmatically with predictable naming |
| Privilege Escalation | Process injection techniques | Process Injection | T1055 | Injection attempts across multiple processes in sequence |
| Lateral Movement | SSH, RDP, WinRM sessions | Remote Services | T1021 | Connections to multiple hosts using the same credentials in a short window |
| Credential Access | Use of compromised credentials | Valid Accounts | T1078 | Same credential pair used across services within seconds |
| Credential Access | Dumping credentials from memory/registry | OS Credential Dumping | T1003 | Credential dumping tools invoked immediately after privilege escalation |
| Collection | Data staged for exfiltration | Data Staged | T1074 | Output files created in predictable temporary directories |
| Execution | Downloading tools from the internet | Ingress Tool Transfer | T1105 | wget/curl commands for offensive tools issued in sequence from a Python parent |

### 3.1 Technique Chaining

A defining feature of agent-driven attacks is the speed and predictability of technique chaining. Where a human operator might take minutes between reconnaissance and exploitation, an agent transitions in seconds. The chain typically follows this order:

1. **T1082 + T1083 + T1046 + T1087** (Discovery burst)
2. **T1059** (Exploitation via scripting)
3. **T1003 + T1078** (Credential harvesting and reuse)
4. **T1021** (Lateral movement)
5. **T1053** (Persistence)

This deterministic ordering, combined with the timing characteristics, is itself a detection signal.

## 4. Agent Behaviour vs. Human Operators

The following characteristics help distinguish agent-driven activity from human-operated attacks.

### 4.1 Timing and Cadence

| Property | Human Operator | AI Agent |
|---|---|---|
| Inter-command interval | Variable (seconds to minutes), includes reading time | Consistent (bounded by LLM inference, typically 1 to 10 seconds) |
| Burst patterns | Irregular, with long pauses for research or decision-making | Regular bursts followed by inference pauses of consistent duration |
| Session duration | Hours with breaks | Continuous until objective is met or token budget is exhausted |
| Time of day | Correlated with working hours | No time-of-day pattern |

### 4.2 Command Selection and Ordering

- **Determinism:** Given the same reconnaissance output, an agent using the same model and prompt will often produce the same sequence of commands. Human operators are more variable.
- **Breadth-first enumeration:** Agents tend to enumerate all discovery categories before acting on any single finding, while humans focus on the most promising lead first [4].
- **Lack of exploratory behaviour:** Humans use interactive commands (tab completion, manual piping, re-running commands with modified flags). Agents issue complete, well-formed commands on the first attempt.
- **No typographical errors:** Agent-generated commands do not contain typos, misspellings or corrective follow-up commands (unless the LLM hallucinates, which produces different error patterns than human typos).

### 4.3 Process Tree Shape

Agent frameworks produce distinctive process trees:

```
python3 (or node)                    # Framework process
  |-- /bin/sh -c "nmap -sV ..."      # Tool invocation
  |-- /bin/sh -c "cat /etc/passwd"   # Discovery
  |-- /bin/sh -c "whoami"            # Discovery
  |-- /bin/sh -c "find / -perm ..."  # Privilege escalation recon
```

The consistent pattern of a single interpreter parent spawning many short-lived shell children is atypical for human interactive sessions, where the shell itself is usually the top-level process [5].

### 4.4 Output Handling

Agents capture tool output via pipes or redirection and pass it back to the LLM. This means:

- Standard output is frequently redirected to files or captured in variables.
- Output may be truncated to a fixed length (context window limits).
- The agent may re-run commands with different flags to get parseable output (e.g., adding `-oX` to nmap for XML output).

## 5. Framework-Specific Artefacts

The following artefacts are based on publicly available source code and documentation. Their presence on a system is a strong indicator of framework use.

### 5.1 PentAGI

| Artefact Type | Detail | Source File |
|---|---|---|
| Docker images | `vxcontrol/pentagi:latest`, `vxcontrol/pgvector:latest`, `vxcontrol/scraper:latest`, `vxcontrol/kali-linux:test` | docker-compose.yml, .env.example |
| Container names | `pentagi`, `pgvector`, `pgexporter`, `scraper` | docker-compose.yml |
| Docker network | `pentagi-network` | docker-compose.yml |
| Ports | 8443 (web UI), 9443 (scraper), 5432 (PostgreSQL) bound to 127.0.0.1 | docker-compose.yml |
| Environment variables | `PENTAGI_LISTEN_PORT`, `PENTAGI_POSTGRES_PASSWORD`, `PENTAGI_DOCKER_SOCKET`, `DOCKER_INSIDE`, `TENANT_ID`, `INSTALLATION_ID` | .env.example |
| File paths | `/opt/pentagi/data`, `/opt/pentagi/ssl`, `/opt/pentagi/conf/` | docker-compose.yml |
| Database | `pentagidb` (PostgreSQL) | .env.example |
| Update/support domains | `update.pentagi.com`, `support.pentagi.com` | .env.example |

### 5.2 HexStrike

| Artefact Type | Detail | Source File |
|---|---|---|
| Server process | `python3 hexstrike_server.py` (Flask app) | hexstrike_server.py |
| MCP client process | `python3 hexstrike_mcp.py --server http://localhost:8888` | hexstrike_mcp.py |
| Configuration file | `hexstrike-ai-mcp.json` (MCP server config) | hexstrike-ai-mcp.json |
| Log file | `hexstrike.log` in the working directory | hexstrike_server.py |
| Environment variables | `HEXSTRIKE_PORT` (default 8888), `HEXSTRIKE_HOST` (default 127.0.0.1) | hexstrike_server.py |
| API routes | `/health`, `/api/command`, `/api/tools/nmap`, `/api/tools/nuclei`, `/api/telemetry` | hexstrike_mcp.py |
| Port | 8888 (Flask server default) | hexstrike_server.py |
| Temporary directories | `/tmp/autorecon_*`, `/tmp/prowler_*`, `/tmp/scout-suite_*` | hexstrike_mcp.py |

### 5.3 Strix

| Artefact Type | Detail | Source File |
|---|---|---|
| CLI entry point | `strix --target`, `strix view`, `strix auth`, `strix cloud` | pyproject.toml (console_scripts) |
| Python module | `strix.interface.main:main`, package `strix-agent` | pyproject.toml |
| Go TUI binary | `strix-tui` (compiled to `strix/bin/strix-tui`) | Makefile |
| Output directory | `strix_runs/<run-name>` | README.md |
| Config files | `~/.strix/cli-config.json`, `~/.strix/mcp-servers.json` | README.md |
| Environment variables | `STRIX_LLM`, `LLM_API_KEY`, `STRIX_RUN_ID`, `STRIX_RUN_TYPE`, `STRIX_DOCKER_SANDBOX_NETWORK`, `STRIX_SANDBOX_MEM_LIMIT` | docker_client.py, README.md |
| Container labels | `strix-run-id`, `strix-run-type` | strix/runtime/docker_client.py |
| Docker capabilities | `NET_ADMIN`, `NET_RAW` on sandbox containers | strix/runtime/docker_client.py |

### 5.4 Common Artefacts Across Frameworks

Regardless of the specific framework, the following artefacts are common:

- **LLM API traffic:** HTTPS connections to known LLM provider endpoints from the attacking host.
- **Python parent processes:** A long-running Python process that spawns many short-lived child processes.
- **Structured working directories:** Temporary directories containing output files, tool results and state files.
- **Predictable command patterns:** Discovery commands issued in a systematic order that follows the framework's built-in playbook.
- **Environment variables:** API keys for LLM providers present in the process environment.

## 6. Limitations of This Model

- **Framework evolution:** Open-source frameworks change rapidly. New versions may alter command patterns, process trees and artefacts.
- **Model variability:** Different LLMs produce different command sequences and timing patterns. Switching from one model to another changes the behavioural fingerprint.
- **Adversarial adaptation:** Attackers aware of these detection signals can introduce artificial delays, randomise command ordering or obfuscate process trees.
- **Limited public data:** Detailed behavioural studies of these frameworks in realistic environments are scarce. The signals described here are based on code review and documentation rather than large-scale empirical measurement.

## References

[1] PentAGI. GitHub repository. https://github.com/vxcontrol/pentagi. Go backend with TypeScript frontend, Docker-based tool execution, specialised sub-agents. Key source files: docker-compose.yml, .env.example, backend/.

[2] HexStrike AI. GitHub repository. https://github.com/0x4m4/hexstrike-ai. Python Flask server + FastMCP client, tool execution via API routes. Key source files: hexstrike_server.py, hexstrike_mcp.py, hexstrike-ai-mcp.json.

[3] Strix. GitHub repository. https://github.com/usestrix/strix. Python 3.12+ with Go TUI, Docker sandbox via OpenAI Agents SDK. Key source files: pyproject.toml, strix/runtime/docker_client.py, Makefile.

[4] Fang, R., Bindu, R., Gupta, A., & Kang, D. (2024). "LLM Agents can Autonomously Exploit One-day Vulnerabilities." arXiv:2404.08144. https://arxiv.org/abs/2404.08144

[5] Lohn, A. J., & Jackson, K. (2022). "Will AI Make Cyber Swords or Shields?" Center for Security and Emerging Technology. https://cset.georgetown.edu/publication/will-ai-make-cyber-swords-or-shields/

[6] MITRE ATT&CK Framework. https://attack.mitre.org/

---

*This document is part of the AI Offensive Agent Detection Pack. It is defensive research based entirely on public information. No proprietary detection content, organisational data or real infrastructure details are included.*
