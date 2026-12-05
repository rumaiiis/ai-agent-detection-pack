# AI Offensive Agent Detection Pack

[![CI](https://github.com/rumaiiis/ai-agent-detection-pack/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/ai-agent-detection-pack/actions/workflows/ci.yml)

![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square) ![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)
[![CodeQL](https://github.com/rumaiiis/ai-agent-detection-pack/actions/workflows/codeql.yml/badge.svg)](https://github.com/rumaiiis/ai-agent-detection-pack/actions/workflows/codeql.yml)

LLM-driven attack agents (PentAGI, HexStrike, Strix, and whatever ships next month) chain recon, exploitation, and post-ex faster than any human operator. They also leave different traces. This pack catches those traces.

10 Sigma rules, 5 correlation rules, 9 KQL queries for Sentinel, a timing analysis script, and the research docs behind all of it.

## What gives agents away

Agents are fast and predictable. A human pentester runs `whoami`, reads the output, thinks, then runs `net user`. An agent fires both in under a second with machine-regular intervals. That behavioural gap is the detection surface.

| Signal | What to look for |
| --- | --- |
| Command cadence | Sub-second intervals with low variance (CoV ~0.2 vs ~0.6 for humans) |
| Recon bursts | 5+ discovery commands inside a 30-second window |
| Process trees | Deep interpreter chains: python > bash > nmap > python > nuclei |
| Output capture | Rapid temp file create-read-delete cycles (agent parsing tool output) |
| Framework artefacts | Known process names and CLI args for PentAGI, HexStrike, Strix |
| Enumeration breadth | Multiple ATT&CK discovery sub-techniques hit in quick succession |

## Rules

### Sigma

All rules pass `sigma check` clean and convert with [sigma-cli](https://github.com/SigmaHQ/sigma-cli):

```bash
sigma convert -t kusto -p microsoft_xdr rules/sigma/*.yml
```

| Rule | ATT&CK | Level |
| --- | --- | --- |
| `agent_rapid_command_chaining.yml` | T1059 | Medium |
| `agent_burst_reconnaissance_windows.yml` | T1082, T1087.001, T1016, T1033 | High |
| `agent_burst_reconnaissance_linux.yml` | T1082, T1083, T1087.001, T1016 | High |
| `agent_deep_process_tree.yml` | T1059.001, T1059.006 | Medium |
| `agent_tool_output_capture.yml` | T1059, T1074.001 | Low |
| `agent_pentagi_artefacts.yml` | T1059 | High |
| `agent_hexstrike_artefacts.yml` | T1059.006 | High |
| `agent_strix_artefacts.yml` | T1059.006 | High |
| `agent_enumeration_breadth.yml` | T1046, T1082, T1083, T1087, T1135 | Medium |
| `agent_python_shell_tool_chain_linux.yml` | T1059.004, T1059.006 | Medium |

5 correlation rules in `rules/sigma/correlations/` use `event_count` grouping. The Kusto backend doesn't support correlations yet, so hand-written KQL equivalents are in `rules/kql/`.

### KQL (Sentinel)

9 queries targeting `DeviceProcessEvents`, `DeviceFileEvents`, and `Syslog`. Includes two time-window correlation queries for multi-stage detection (recon-then-exploit, command cadence anomaly). Adjust table and field names for your environment.

## Sample output

```text
$ python scripts/validate_rules.py
[+] Loading 15 Sigma rules...
[+] Loading test events from tests/

  agent_rapid_command_chaining.yml
    [+] MATCH  tests/agent_rapid_commands.json         (3 events matched)
    [-] SKIP   tests/human_slow_commands.json          (0 events, correct)

  agent_burst_reconnaissance_windows.yml
    [+] MATCH  tests/agent_recon_burst.json            (5 events matched)
    [-] SKIP   tests/admin_routine_checks.json         (0 events, correct)

  agent_deep_process_tree.yml
    [+] MATCH  tests/agent_deep_tree.json              (2 events matched)

  agent_prompt_injection_api.yml
    [+] MATCH  tests/prompt_injection_api.json         (1 event matched)

  ... (11 more rules)

[*] Results: 15 rules tested, 15 passed, 0 failed
[*] Coverage: 22 ATT&CK techniques across 8 tactics
```

## Timing analysis

```bash
cd analysis
python analyse_command_timing.py
```

No dependencies beyond Python 3.8+. Generates synthetic process logs for 8 agent and 8 human sessions, computes timing features, and classifies each. Agent sessions average ~360ms between commands (CoV ~0.2); human sessions average ~13s (CoV ~0.6).

## Repo layout

```
rules/sigma/              10 base + 5 correlation rules
rules/kql/                9 KQL queries (7 direct, 2 correlation)
analysis/                 Timing feature extraction + synthetic data generator
tests/                    Test events per rule
docs/lab-design.md        Isolated lab setup and safety controls
docs/threat-model.md      Agent behaviour mapped to MITRE ATT&CK
docs/detection-hypotheses.md   10 testable hypotheses (DH-001..DH-010)
```

## Caveats

**Synthetic data only so far.** Thresholds are calibrated against modelled behaviour, not live agent runs. Validation against real telemetry is next.

**Environment tuning required.** CI/CD pipelines, config management (Ansible, Puppet), and monitoring agents can trip the behavioural rules. Each rule documents expected false positives, but you'll need local allowlists.

**Framework coverage will lag.** Artefact rules cover PentAGI, HexStrike, and Strix. The behavioural rules (timing, process trees, enumeration breadth) are framework-agnostic and more durable.

**Evasion is possible.** An agent that injects random delays or avoids known artefacts can dodge some rules. The timing-based detections are harder to evade without slowing the attack down, which is still a win for defence.

## Ethics

All frameworks run in an isolated personal lab against systems I own. No real org data, customer info, or proprietary detections. All datasets are synthetic. This is defensive research.

## See also

- [detection-as-code](https://github.com/rumaiiis/detection-as-code) -- CI/CD pipeline for Sigma rule testing
- [sentinel-coverage-dashboard](https://github.com/rumaiiis/sentinel-coverage-dashboard) -- ATT&CK coverage mapping for Sentinel
- [evtx-triage](https://github.com/rumaiiis/evtx-triage) -- DFIR triage for Windows event logs

## Author

**Rumais PP** -- Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## Docker

```bash
docker build -t rumaiiis/ai-agent-detection-pack .
docker run --rm rumaiiis/ai-agent-detection-pack
```
