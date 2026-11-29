# Detection Hypotheses

Measurable behaviours that may distinguish LLM-driven offensive agent activity from a human operator on the same host. Each hypothesis is designed to be testable in a controlled lab environment and translatable into a detection rule.

> **Scope:** Defensive research only. All observations are drawn from public documentation, open-source code, and controlled lab experiments against systems the researcher owns.

## Summary Table

| ID | Name | Data Source | Confidence | Key Signal |
| --- | --- | --- | --- | --- |
| DH-001 | Command Timing Regularity | Sysmon EID 1, auditd EXECVE | Medium | Std. dev. of inter-command intervals < 0.5s over 10+ commands |
| DH-002 | Burst Reconnaissance | Sysmon EID 1, Security 4688 | High | 5+ discovery commands within 30s from same parent |
| DH-003 | Deep Interpreter Process Trees | Sysmon EID 1 (parent chain) | Medium | Process tree depth > 4 with interpreter at root |
| DH-004 | Tool Output Capture and Re-use | Sysmon EID 11, EID 1 | Medium | Temp file created then read within 5s, or long pipe chains |
| DH-005 | PentAGI Framework Artefacts | Sysmon EID 1 | High | Known PentAGI process names, CLI flags, module paths |
| DH-006 | HexStrike Framework Artefacts | Sysmon EID 1 | High | Known HexStrike binary names, working directories |
| DH-007 | Strix Framework Artefacts | Sysmon EID 1 | High | Known Strix agent identifiers and launch patterns |
| DH-008 | Generic Agent Framework Indicators | Sysmon EID 1, EID 11 | Medium | LLM API calls, agent config files, planning loop artefacts |
| DH-009 | Enumeration Breadth | Sysmon EID 1, Security 4688 | Medium | 3+ discovery sub-technique categories within 60s |
| DH-010 | Deterministic Command Ordering | Sysmon EID 1 | Low | High command-sequence similarity across sessions or targets |

---

## DH-001: Command Timing Regularity

### Description

Human operators type commands with variable delays driven by reading output, thinking, and deciding next steps. LLM-driven agents issue commands programmatically through API calls and tool-execution loops, producing unnaturally regular inter-command intervals. The intervals are often sub-second and exhibit low variance because the agent's planning loop runs at a consistent speed dictated by model inference time and framework overhead rather than human cognition.

### Data Source

- **Windows:** Sysmon Event ID 1 (Process Creation), specifically the `UtcTime` field
- **Linux:** auditd `EXECVE` records with timestamps, or Sysmon for Linux process creation events

### Expected Signal

Over a sliding window of 10 or more consecutive commands from the same session (identified by parent process or session ID):

- **Mean inter-command interval** below 2 seconds
- **Standard deviation** of inter-command intervals below 0.5 seconds
- **Coefficient of variation** (std. dev. / mean) below 0.3

A human operator's coefficient of variation for the same command count is typically above 0.8 due to variable think time.

### Likely False Positives

| Source | Mitigation |
| --- | --- |
| Scripted automation (bash loops, PowerShell scripts) | Exclude commands whose parent is a known automation engine (cron, Task Scheduler, Ansible, Chef) |
| CI/CD pipeline runners | Exclude known CI runner process names (jenkins, gitlab-runner, actions-runner) |
| Monitoring agents (Zabbix, Nagios) | Exclude by parent process or service account |

### Confidence

**Medium.** The signal is observable in lab conditions but requires tuning to separate agent loops from legitimate automation. Combining with DH-003 (process tree shape) increases confidence.

---

## DH-002: Burst Reconnaissance

### Description

Agent frameworks typically begin an engagement or lateral movement step with a broad discovery phase: they issue multiple reconnaissance commands in rapid succession to gather host and network context before the LLM plans the next action. This creates a dense cluster of discovery-category commands within a short time window, often from a single parent shell process.

Common discovery commands include:
- **Windows:** `whoami`, `ipconfig`, `systeminfo`, `net user`, `net group`, `net share`, `nltest`, `arp -a`, `netstat`, `tasklist`, `wmic`
- **Linux:** `whoami`, `id`, `uname -a`, `ifconfig`/`ip addr`, `cat /etc/passwd`, `ps aux`, `netstat`/`ss`, `df`, `mount`

### Data Source

- **Windows:** Sysmon Event ID 1 (Process Creation) with `Image` and `CommandLine` fields
- **Windows:** Security Event 4688 (Process Creation) with `NewProcessName` and `CommandLine`
- **Linux:** auditd `EXECVE` with argument vectors, Sysmon for Linux

### Expected Signal

- **5 or more** commands matching a curated discovery-command list executed within **30 seconds**
- All commands sharing the same **parent process ID** or the same **logon session**
- Commands spanning at least **2 distinct discovery categories** (e.g., user enumeration and network enumeration)

### Likely False Positives

| Source | Mitigation |
| --- | --- |
| Login scripts that run discovery at session start | Correlate with logon events; allow-list known login scripts by hash or path |
| Monitoring and inventory agents | Exclude known agent service accounts and parent processes |
| System administrators running checklists | Combine with DH-001 (timing regularity) to distinguish scripted from manual |

### Confidence

**High.** Burst reconnaissance is one of the most visible and consistent behaviours observed in public agent framework demonstrations and documentation. The high command density within a short window is a strong signal even without timing analysis.

---

## DH-003: Deep Interpreter Process Trees

### Description

Agent frameworks are typically written in Python (or occasionally Node.js/Go) and execute operating system commands through shell subprocesses. This creates a characteristic process tree pattern:

```
python3 (agent main process)
  -> /bin/sh -c "command1"
      -> command1
  -> /bin/sh -c "command2"
      -> command2
          -> child_of_command2
```

The key indicators are:
1. A high-level language interpreter (Python, Node) as the root of the tree
2. Shell intermediaries (`sh`, `bash`, `cmd.exe`, `powershell.exe`) spawned repeatedly
3. Process tree depth exceeding 4 levels
4. The interpreter process remaining long-lived while child shells are short-lived

On Windows, the equivalent pattern involves `python.exe` spawning `cmd.exe` or `powershell.exe` which then spawns offensive tools.

### Data Source

- **Windows:** Sysmon Event ID 1, reconstructing the tree via `ProcessId` and `ParentProcessId` fields
- **Linux:** auditd process events or Sysmon for Linux, using `ppid` chain reconstruction

### Expected Signal

- Process tree depth **greater than 4** from the root interpreter process
- Root process image is a **language interpreter** (`python`, `python3`, `python.exe`, `node`, `node.exe`)
- At least **3 distinct shell child processes** spawned by the interpreter within a 5-minute window
- Child shell processes are **short-lived** (duration under 10 seconds each) while the parent interpreter persists

### Likely False Positives

| Source | Mitigation |
| --- | --- |
| Build systems (make, gradle, maven) | Exclude known build tool parent processes and paths |
| Development environments and test runners | Exclude by user context (developer accounts, IDE parent processes) |
| Ansible and configuration management | Exclude known CM tool process names and service accounts |
| Jupyter notebooks (data science workloads) | Exclude by parent process (jupyter-notebook, ipykernel) |

### Confidence

**Medium.** The process tree shape is a necessary but not sufficient indicator. Many legitimate applications create similar trees. Combining with DH-001 (timing) and DH-002 (reconnaissance content) increases specificity.

---

## DH-004: Tool Output Capture and Re-use

### Description

A core behaviour of LLM-driven agents is the feedback loop: execute a command, capture its output, send the output to the LLM for analysis, then use the parsed results to construct the next command. This creates observable patterns:

1. **Temporary file creation:** Agent frameworks may write command output to temporary files, read them back, then delete them. This shows as rapid create-read-delete cycles on temp files.
2. **Pipe chains:** Output is piped through multiple processing stages (e.g., `nmap ... | grep open | awk '{print $1}'`) to structure data for the LLM.
3. **Stdout redirection:** Commands use `>` or `>>` redirection to files in the agent's working directory.
4. **Clipboard-like staging:** Some frameworks write intermediate results to staging files that persist across command executions.

### Data Source

- **Windows:** Sysmon Event ID 11 (FileCreate), Event ID 23 (FileDelete), Event ID 1 (Process Creation with CommandLine showing redirects/pipes)
- **Linux:** auditd file-watch rules on `/tmp` and agent working directories, `EXECVE` records showing pipe chains

### Expected Signal

- **3 or more** temporary files created and accessed within **5 seconds** in the same directory, by processes sharing a parent
- Command lines containing **output redirection** (`>`, `>>`, `| tee`) to files in a known agent working directory
- Pipe chains with **3 or more stages** where the final output is not to a terminal (redirected or captured)
- File creation in `/tmp` or `%TEMP%` with names matching agent framework patterns (e.g., `agent_output_*.txt`, `task_result_*.json`)

### Likely False Positives

| Source | Mitigation |
| --- | --- |
| Shell scripts with structured output processing | Correlate with parent process; exclude known script paths |
| Log rotation and processing utilities | Exclude by file path patterns (e.g., `/var/log/`) |
| Package managers and build tools | Exclude known build tool temp directories |

### Confidence

**Medium.** Temp file cycling and pipe chains are common in legitimate automation. The signal strengthens when combined with DH-003 (interpreter parent) and when the temp file content or naming convention matches known framework patterns.

---

## DH-005: PentAGI Framework Artefacts

### Description

PentAGI is an open-source AI-powered penetration testing system written in Go (backend) with a TypeScript frontend. It orchestrates tools inside Docker containers by mounting the host Docker socket. Observable artefacts include Docker image names (`vxcontrol/pentagi`, `vxcontrol/kali-linux`), container names (`pentagi`, `pgvector`, `scraper`), network names (`pentagi-network`), environment variables (`PENTAGI_*`, `DOCKER_INSIDE`), and file paths (`/opt/pentagi/`).

**Reference:** PentAGI GitHub repository (https://github.com/vxcontrol/pentagi), verified from docker-compose.yml and .env.example.

### Data Source

- **Windows/Linux:** Sysmon Event ID 1 (Process Creation), specifically `Image`, `CommandLine`, and `CurrentDirectory` fields

### Expected Signal

- Docker image references: `vxcontrol/pentagi`, `vxcontrol/pgvector`, `vxcontrol/scraper`, `vxcontrol/kali-linux`
- Container names: `pentagi`, `pgvector`, `pgexporter`, `scraper`
- Network name: `pentagi-network`
- Environment variables: `PENTAGI_LISTEN_PORT`, `PENTAGI_DOCKER_SOCKET`, `DOCKER_INSIDE=true`
- File paths: `/opt/pentagi/data`, `/opt/pentagi/ssl`, database name `pentagidb`
- Ports: 8443 (web UI), 9443 (scraper) bound to 127.0.0.1

### Likely False Positives

| Source | Mitigation |
| --- | --- |
| Authorised penetration testing with PentAGI | Coordinate with red team schedules; tag authorised testing windows |
| Development or testing of PentAGI itself | Exclude known development hosts and accounts |

### Confidence

**High.** Artefact-based detection has low ambiguity when the indicators match. However, artefacts are framework-version-specific and may change with updates.

---

## DH-006: HexStrike Framework Artefacts

### Description

HexStrike AI is a Python offensive security framework with a two-process architecture: a FastMCP client (`hexstrike_mcp.py`) and a Flask server (`hexstrike_server.py`) on port 8888. The server exposes tool execution via API routes (`/api/command`, `/api/tools/<name>`). Observable indicators include the server and client scripts, the MCP config file (`hexstrike-ai-mcp.json`), log file (`hexstrike.log`), and environment variables (`HEXSTRIKE_PORT`, `HEXSTRIKE_HOST`).

**Reference:** HexStrike AI GitHub repository (https://github.com/0x4m4/hexstrike-ai), verified from hexstrike_server.py, hexstrike_mcp.py, and requirements.txt.

### Data Source

- **Windows/Linux:** Sysmon Event ID 1 (`Image`, `CommandLine`, `CurrentDirectory`)

### Expected Signal

- Server process: `python3 hexstrike_server.py` (Flask app on port 8888)
- MCP client: `python3 hexstrike_mcp.py --server http://localhost:8888`
- MCP config: `hexstrike-ai-mcp.json`
- Log file: `hexstrike.log` in the working directory
- Environment variables: `HEXSTRIKE_PORT` (default 8888), `HEXSTRIKE_HOST`
- API traffic to `127.0.0.1:8888` on routes `/api/command`, `/api/tools/*`
- Working directory containing `hexstrike-ai`

### Likely False Positives

| Source | Mitigation |
| --- | --- |
| Authorised red team engagements using HexStrike | Coordinate with engagement schedules |
| Security tool evaluation and benchmarking | Exclude known evaluation environments |

### Confidence

**High.** Direct artefact matches are reliable but brittle across versions. Defenders should update indicator lists when new versions are released.

---

## DH-007: Strix Framework Artefacts

### Description

Strix is an open-source autonomous security testing agent written in Python 3.12+ (package `strix-agent`) with a Go-based TUI (`strix-tui`). It runs tools inside Docker containers with `NET_ADMIN`/`NET_RAW` capabilities using the OpenAI Agents SDK. Observable indicators include CLI commands (`strix --target`, `strix view`), environment variables (`STRIX_*`), container labels (`strix-run-id`, `strix-run-type`), output directories (`strix_runs/`), and config files (`~/.strix/`).

**Reference:** Strix GitHub repository (https://github.com/usestrix/strix), verified from pyproject.toml, strix/runtime/docker_client.py, and Makefile.

### Data Source

- **Windows/Linux:** Sysmon Event ID 1 (`Image`, `CommandLine`, `CurrentDirectory`)

### Expected Signal

- CLI commands: `strix --target`, `strix -n --target`, `strix view`, `strix auth`, `strix cloud`
- Python entry point: `strix.interface.main:main`, package name `strix-agent`
- Go TUI binary: `strix-tui`
- Output directory: `strix_runs/<run-name>`
- Config files: `~/.strix/cli-config.json`, `~/.strix/mcp-servers.json`
- Environment variables: `STRIX_LLM`, `STRIX_RUN_ID`, `STRIX_RUN_TYPE`, `STRIX_DOCKER_SANDBOX_NETWORK`
- Docker container labels: `strix-run-id`, `strix-run-type`

### Likely False Positives

| Source | Mitigation |
| --- | --- |
| Authorised security assessments | Maintain a schedule of approved agent-based testing |
| Framework development | Exclude known development and staging environments |

### Confidence

**High.** Specific artefacts are high-fidelity but require maintenance as the framework evolves.

---

## DH-008: Generic Agent Framework Indicators

### Description

Beyond specific framework artefacts, there are generic indicators common to many LLM-driven agent frameworks. These include:

1. **LLM API calls:** HTTP requests to known LLM provider endpoints (api.openai.com, api.anthropic.com) from processes that also spawn offensive tools
2. **Agent configuration files:** YAML or JSON files containing agent task definitions, tool lists, and planning prompts
3. **Planning loop artefacts:** Log files or temp files containing structured LLM prompts and responses interleaved with tool output
4. **Python environment indicators:** Virtual environments with both LLM client libraries (openai, anthropic, langchain) and offensive tool wrappers installed together

### Data Source

- **Windows/Linux:** Sysmon Event ID 1 (process creation), Event ID 3 (network connection to LLM APIs), Event ID 11 (file creation for config and log files)
- **Linux:** auditd network socket events, file creation audit rules

### Expected Signal

- Network connections to known LLM API endpoints **combined with** child process creation of offensive tools (within the same process tree)
- File creation matching patterns: `*agent*config*`, `*task*plan*`, `*llm*prompt*` in temp or working directories
- Python `requirements.txt` or `pyproject.toml` containing both LLM libraries and security tool packages
- Environment variables such as `OPENAI_API_KEY` or `ANTHROPIC_API_KEY` set in the context of a process tree that runs offensive tools

### Likely False Positives

| Source | Mitigation |
| --- | --- |
| Legitimate AI/ML development environments | Correlate with offensive tool execution (DH-003) |
| Security tool wrappers that use LLMs for reporting | Check for the full feedback loop (command -> LLM -> command) |
| ChatGPT or Copilot IDE integrations | Exclude by parent process (IDE process names) |

### Confidence

**Medium.** Individual generic indicators are weak, but the combination of LLM API access with offensive tool execution is a meaningful signal.

---

## DH-009: Enumeration Breadth

### Description

Human operators tend to focus their reconnaissance on specific areas relevant to their current objective. Agent frameworks, guided by broad LLM-generated plans, frequently perform wide enumeration across multiple discovery categories in rapid succession. This breadth of discovery is a distinguishing behavioural signal.

MITRE ATT&CK Discovery sub-techniques commonly covered in a single agent enumeration burst:
- **T1033** System Owner/User Discovery (`whoami`, `id`)
- **T1082** System Information Discovery (`systeminfo`, `uname`)
- **T1016** System Network Configuration Discovery (`ipconfig`, `ifconfig`)
- **T1049** System Network Connections Discovery (`netstat`, `ss`)
- **T1057** Process Discovery (`tasklist`, `ps`)
- **T1083** File and Directory Discovery (`dir`, `ls`, `find`)
- **T1135** Network Share Discovery (`net share`)
- **T1069** Permission Groups Discovery (`net group`, `net localgroup`)

### Data Source

- **Windows:** Sysmon Event ID 1 (`Image`, `CommandLine`), Security Event 4688
- **Linux:** auditd EXECVE, Sysmon for Linux

### Expected Signal

- Commands mapping to **3 or more distinct ATT&CK Discovery sub-techniques** executed within a **60-second window**
- All commands originating from the **same session or parent process tree**
- No human-interactive process (e.g., explorer.exe, gnome-terminal direct child) as the immediate parent

### Likely False Positives

| Source | Mitigation |
| --- | --- |
| Automated asset inventory tools (SCCM, osquery) | Exclude by known parent process or scheduled task name |
| Compliance scanning agents (CIS benchmarks) | Exclude known compliance scanner service accounts |
| System health monitoring scripts | Correlate with cron job or Task Scheduler registration |

### Confidence

**Medium.** Enumeration breadth is observable but overlaps with legitimate system management. The signal is strongest when the breadth occurs outside of known maintenance windows and from an interpreter parent process (DH-003).

---

## DH-010: Deterministic Command Ordering

### Description

When an LLM-driven agent encounters a similar scenario (e.g., initial access to a new Linux host), the planning loop tends to produce a similar or identical sequence of commands. This determinism arises because:

1. The LLM's system prompt and tool definitions are fixed for a given framework version
2. Similar input contexts (e.g., "you have a shell on a Linux host") produce similar plans
3. The agent lacks the variation that human experience, fatigue, and improvisation introduce

By comparing command sequences across multiple sessions or hosts, analysts can identify repetitive patterns that indicate automated agent operation.

### Data Source

- **Windows:** Sysmon Event ID 1, correlated across sessions (by user, host, or time window)
- **Linux:** auditd EXECVE, correlated across sessions
- **Analysis layer:** Requires post-processing to compute sequence similarity

### Expected Signal

- **Command sequence similarity** (measured by edit distance, longest common subsequence, or n-gram overlap) **above 0.7** when comparing command sequences from different sessions that share the same parent framework
- Same commands appearing in the **same relative order** across 3 or more distinct sessions
- Low **command vocabulary entropy** (the agent uses a narrow, repeated set of commands compared to human operators)

### Likely False Positives

| Source | Mitigation |
| --- | --- |
| Scripted penetration test runbooks | Compare against known runbook templates; flag only unregistered sequences |
| Automated compliance checks | Exclude by service account and scheduled execution context |
| Configuration management playbooks | Exclude known Ansible/Chef/Puppet command patterns |

### Confidence

**Low.** This hypothesis requires cross-session correlation and a baseline of "normal" command sequences. It is a strong research signal but difficult to operationalise as a real-time detection without significant tuning and historical data. Best suited for retrospective analysis and threat hunting.

---

## Hypothesis Interaction Matrix

Detection confidence increases when multiple hypotheses trigger together. The following combinations are particularly strong:

| Combination | Expected Confidence Uplift |
| --- | --- |
| DH-001 + DH-002 (regular timing + burst recon) | High: very few legitimate processes show both |
| DH-002 + DH-003 (burst recon + interpreter tree) | High: reconnaissance burst from a Python parent is a strong agent indicator |
| DH-001 + DH-003 + DH-009 (timing + tree + breadth) | Very High: the triad of regularity, interpreter orchestration, and broad discovery |
| DH-005/006/007 + any behavioural hypothesis | Very High: framework artefact plus behavioural signal is near-certain |
| DH-004 + DH-008 (output capture + LLM API calls) | High: feedback loop with LLM provider communication |

## Testing Approach

Each hypothesis should be validated through:

1. **Positive testing:** Run one or more open-source agent frameworks in the isolated lab (see [Lab Design](lab-design.md)) and confirm the expected signal is present in telemetry
2. **Negative testing:** Perform the same techniques manually as a human operator and verify the signal is absent or significantly weaker
3. **False positive testing:** Run known legitimate automation (CI/CD, monitoring, login scripts) and confirm the detection does not trigger
4. **Threshold tuning:** Adjust quantitative thresholds (timing windows, command counts, tree depth) based on lab observations

Results should be recorded in a structured format to support statistical comparison between agent and human operator sessions.
