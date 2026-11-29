# AI Offensive Agent Detection Pack

[![CI](https://github.com/rumaiiis/ai-agent-detection-pack/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/ai-agent-detection-pack/actions/workflows/ci.yml)

> **Status:** Initial release: detection rules, analysis tooling, and documentation built; validated against synthetic data only

Behaviour-based detections for LLM-driven offensive security agents: autonomous frameworks that chain reconnaissance, exploitation and post-exploitation with a language model making the decisions.

## Overview

Offensive tooling is changing. Open-source agent frameworks can now run multi-stage attacks with little human input, moving faster than a human operator and leaving different traces. Traditional indicators such as hashes and IP addresses change constantly and do not hold up against them.

This project researches how these agents behave on a host and on the network, and turns that research into practical, testable detections that defenders can deploy.

## Methodology

The detection development process follows a research-driven workflow from threat modelling through to testable rules:

```mermaid
graph TD
    A[Threat Modelling] --> B[Behavioural Hypothesis]
    B --> C[Lab Observation]
    C --> D[Feature Extraction]
    D --> E{Signal Separates<br/>Agent from Human?}
    E -->|Yes| F[Write Detection Rule]
    E -->|No| G[Refine Hypothesis]
    G --> B
    F --> H[Create Test Cases]
    H --> I[Validate Against<br/>Synthetic Data]
    I --> J{Acceptable<br/>False-Positive Rate?}
    J -->|Yes| K[Add to Detection Pack]
    J -->|No| L[Tune Thresholds]
    L --> H

    subgraph Research Phase
        A
        B
        C
    end

    subgraph Analysis Phase
        D
        E
        G
    end

    subgraph Engineering Phase
        F
        H
        I
        J
        K
        L
    end
```

## Research Questions

- What host and network behaviour distinguishes an AI-driven agent from a human operator running the same techniques?
- How early in the attack chain can that behaviour be detected reliably?
- Which detection signals stay stable as frameworks and models change?

## Detection Areas

| Behaviour | Example Signals | Key Metric |
| --- | --- | --- |
| Rapid command chaining | Unusually short and regular intervals between process executions | Inter-command interval standard deviation |
| Tool output parsing | Characteristic patterns of tool output being captured and re-used as input | Temp file create-read-delete cadence |
| Process trees | Interpreter and shell chains typical of agent orchestration | Process tree depth with interpreter root |
| Reconnaissance bursts | High-volume, broad discovery activity in a short window | Discovery commands per 30-second window |
| Framework artefacts | Known file, process and command-line traits of public agent frameworks | Exact match on known indicators |
| Enumeration breadth | Multiple ATT&CK Discovery sub-techniques in rapid succession | Distinct discovery categories per minute |
| Command cadence | Machine-like regularity in inter-command timing | Coefficient of variation, burstiness score |

## Detection Rules

### Sigma Rules

| Rule | File | ATT&CK | Platform | Level |
| --- | --- | --- | --- | --- |
| Rapid Sequential Command Execution | `agent_rapid_command_chaining.yml` | T1059 | Windows | Medium |
| Burst Reconnaissance (Windows) | `agent_burst_reconnaissance_windows.yml` | T1082, T1087.001, T1016, T1033 | Windows | High |
| Burst Reconnaissance (Linux) | `agent_burst_reconnaissance_linux.yml` | T1082, T1083, T1087.001, T1016 | Linux | High |
| Deep Process Tree with Interpreter Root | `agent_deep_process_tree.yml` | T1059.001, T1059.006 | Windows | Medium |
| Rapid Temp File Creation (Output Capture) | `agent_tool_output_capture.yml` | T1059, T1074.001 | Windows | Low |
| PentAGI Framework Artefacts | `agent_pentagi_artefacts.yml` | T1059 | Linux | High |
| HexStrike AI Framework Artefacts | `agent_hexstrike_artefacts.yml` | T1059.006 | Linux | High |
| Strix Agent Framework Artefacts | `agent_strix_artefacts.yml` | T1059.006 | Linux | High |
| Broad Multi-Category Enumeration | `agent_enumeration_breadth.yml` | T1046, T1082, T1083, T1087, T1135 | Windows | Medium |
| Python-Shell-Tool Chain (Linux) | `agent_python_shell_tool_chain_linux.yml` | T1059.004, T1059.006 | Linux | Medium |

### KQL Queries (Microsoft Sentinel)

| Query | File | Type |
| --- | --- | --- |
| Rapid Command Chaining | `agent_rapid_command_chaining.kql` | Direct detection |
| Burst Reconnaissance (Windows) | `agent_burst_reconnaissance_windows.kql` | Direct detection |
| Burst Reconnaissance (Linux) | `agent_burst_reconnaissance_linux.kql` | Direct detection |
| Deep Process Tree | `agent_deep_process_tree.kql` | Direct detection |
| Tool Output Capture | `agent_tool_output_capture.kql` | Direct detection |
| Framework Artefacts (Combined) | `agent_framework_artefacts.kql` | Direct detection |
| Enumeration Breadth | `agent_enumeration_breadth.kql` | Direct detection |
| Recon-then-Exploit Correlation | `correlation_recon_then_exploit.kql` | Time-window correlation |
| Command Cadence Anomaly | `correlation_command_cadence_anomaly.kql` | Time-window correlation |

## Repository Structure

```
ai-agent-detection-pack/
├── docs/
│   ├── lab-design.md              # Isolated lab architecture and safety controls
│   ├── threat-model.md            # Agent behaviour mapped to MITRE ATT&CK
│   └── detection-hypotheses.md    # 10 testable behavioural hypotheses (DH-001..DH-010)
├── rules/
│   ├── sigma/                     # 10 base Sigma detection rules
│   │   └── correlations/          # 5 Sigma correlation rules (event_count)
│   └── kql/                       # 9 KQL queries (7 direct + 2 correlation)
├── analysis/
│   ├── generate_synthetic_data.py # Synthetic process-creation log generator
│   ├── analyse_command_timing.py  # Timing and sequence feature analysis
│   ├── requirements.txt           # Python dependencies (stdlib only)
│   └── data/                      # Generated synthetic datasets and results
├── tests/
│   ├── sigma/                     # Synthetic test events per Sigma rule
│   └── kql/                       # Test scenarios for KQL correlation queries
└── README.md
```

## Quick Start

### Run the analysis on synthetic data

```bash
# No external dependencies required (Python 3.8+)
cd analysis
python analyse_command_timing.py
```

This generates synthetic process-creation logs for 8 agent sessions and 8 human sessions, computes timing features, and classifies each session. Expected output: 100% classification accuracy on synthetic data, with agent sessions showing about 360 ms average inter-command intervals (coefficient of variation about 0.2) versus about 13 s for human operators (about 0.6). Exact values vary slightly between runs because the data is randomly generated.

### Deploy Sigma rules

All rules pass `sigma check rules/sigma` with no errors or issues.

The base rules in `rules/sigma/` are vendor-neutral and convert with [sigma-cli](https://github.com/SigmaHQ/sigma-cli), for example to Microsoft Defender XDR KQL:

```bash
sigma convert -t kusto -p microsoft_xdr rules/sigma/*.yml
```

The correlation rules in `rules/sigma/correlations/` follow the [Sigma correlation specification](https://github.com/SigmaHQ/sigma-specification) (`event_count`). They convert with backends that support correlations, such as Splunk (`sigma convert -t splunk -p sysmon rules/sigma`). The Kusto backend does not support correlation rules yet, so equivalent hand-written KQL correlation queries are provided in `rules/kql/`.

### Deploy KQL queries

The queries in `rules/kql/` target the `DeviceProcessEvents`, `DeviceFileEvents`, and `Syslog` tables in Microsoft Sentinel. Adjust table and field names for your environment.

## Content

- **10 base Sigma rules** plus **5 correlation rules** covering rapid command chaining, burst reconnaissance, process tree analysis, tool output capture, framework artefacts (PentAGI, HexStrike, Strix), enumeration breadth, and Python-shell-tool chains
- **9 KQL queries** for Microsoft Sentinel, including 2 time-window correlation queries for multi-stage detection
- **Lab methodology** for safely running agent frameworks in isolation (`docs/lab-design.md`)
- **Threat model** mapping agent behaviour to MITRE ATT&CK (`docs/threat-model.md`)
- **Detection hypotheses** with data sources, expected signals, and false-positive guidance (`docs/detection-hypotheses.md`)
- **Analysis tooling** that computes timing and sequence features from process-creation logs
- **Synthetic test data** for validating each rule and testing the analysis pipeline

## Tech Stack

Sigma, KQL, Microsoft Sentinel, Sysmon, auditd, Wazuh, Python (standard library), MITRE ATT&CK

## Roadmap

- [x] Isolated lab design and safety controls
- [x] Threat modelling and MITRE ATT&CK mapping
- [x] Detection hypotheses with measurable behavioural signals
- [x] Sigma detection rules with ATT&CK tags
- [x] KQL equivalents with time-window correlation queries
- [x] Behavioural analysis tooling with synthetic data
- [x] Test cases for all rules
- [ ] Telemetry collection from live agent and human-operator runs
- [ ] Validation against real lab telemetry
- [ ] Tuning thresholds based on observed false-positive rates
- [ ] Additional framework coverage as new tools emerge
- [ ] Network-level detection rules (DNS, HTTP patterns)

## Limitations and Future Work

### Current limitations

1. **Synthetic data only.** All detection thresholds are calibrated against synthetic data that models expected agent behaviour. Real-world validation against live agent framework runs in the lab environment described in `docs/lab-design.md` is the next priority.

2. **Threshold sensitivity.** The timing-based rules (rapid chaining, burst reconnaissance, cadence anomaly) use fixed thresholds (e.g., 10-second windows, 30-second windows, 500ms standard deviation). These will need tuning per environment, since baseline command rates vary between organisations.

3. **Framework coverage.** The artefact-based rules cover three public frameworks (PentAGI, HexStrike, Strix). The LLM agent ecosystem is growing rapidly, and new frameworks may use different process names, module structures, and execution patterns.

4. **Evasion potential.** A sufficiently advanced agent framework could introduce artificial delays between commands, randomise timing, or avoid known artefacts. The behavioural rules (timing, process trees, enumeration breadth) are more resilient to this than artefact-based rules, but deliberate evasion remains a concern.

5. **False-positive tuning.** Environments with heavy scripted automation, CI/CD pipelines, or configuration management tools (Ansible, Puppet, Chef) may trigger behavioural rules. Each rule lists expected false positives, but site-specific allowlisting will be needed.

6. **Linux process tree visibility.** Linux process tree analysis depends on auditd configuration. Environments without comprehensive auditd or Sysmon for Linux may not capture sufficient parent-child relationship data.

### Future work

- **Live validation**: Run the full rule set against PentAGI, HexStrike, and Strix in the isolated lab, collect real Sysmon/auditd telemetry, and compare detection rates and false-positive rates.
- **Network-level detections**: Develop rules for DNS query patterns, HTTP request cadence, and API call sequences that distinguish agent-driven network activity.
- **Model-agnostic signals**: Investigate which behavioural signals remain stable across different LLM backends (GPT-4, Claude, open-weight models) driving the same framework.
- **Temporal clustering**: Build more sophisticated statistical models for command timing that go beyond simple threshold-based detection.
- **Community rule contributions**: Accept and validate community-contributed rules for additional agent frameworks as they become public.

## Data and Ethics

All agent frameworks are run only inside an isolated personal lab against systems I own. No real organisational data, customer information or proprietary detection content is included. All datasets in this repository are synthetic and clearly labelled. This project is defensive research.

## See Also

- [detection-as-code](https://github.com/rumaiiis/detection-as-code) -- CI/CD pipeline for Sigma rules with automated testing against attack telemetry
- [sentinel-coverage-dashboard](https://github.com/rumaiiis/sentinel-coverage-dashboard) -- MITRE ATT&CK coverage mapping and gap analysis for Sentinel
- [evtx-triage](https://github.com/rumaiiis/evtx-triage) -- DFIR triage tool for Windows event logs

## Author

**Rumais PP** · Cyber Threat Detection Engineer · [rumaiiis.github.io](https://rumaiiis.github.io) · [LinkedIn](https://www.linkedin.com/in/rumais-pp)
