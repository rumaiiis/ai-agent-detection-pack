# AI Offensive Agent Detection Pack

> **Status:** In development

Behaviour-based detections for LLM-driven offensive security agents: autonomous frameworks that chain reconnaissance, exploitation and post-exploitation with a language model making the decisions.

## Overview

Offensive tooling is changing. Open-source agent frameworks can now run multi-stage attacks with little human input, moving faster than a human operator and leaving different traces. Traditional indicators such as hashes and IP addresses change constantly and do not hold up against them.

This project researches how these agents behave on a host and on the network, and turns that research into practical, testable detections that defenders can deploy.

## Research questions

- What host and network behaviour distinguishes an AI-driven agent from a human operator running the same techniques?
- How early in the attack chain can that behaviour be detected reliably?
- Which detection signals stay stable as frameworks and models change?

## Planned detection areas

| Behaviour | Example signals |
| --- | --- |
| Rapid command chaining | Unusually short and regular intervals between process executions |
| Tool output parsing | Characteristic patterns of tool output being captured and re-used as input |
| Process trees | Interpreter and shell chains typical of agent orchestration |
| Reconnaissance bursts | High-volume, broad discovery activity in a short window |
| Framework artefacts | Known file, process and command-line traits of public agent frameworks |

## Planned content

- Vendor-neutral **Sigma rules** with converted **KQL** for Microsoft Sentinel
- **Lab methodology** for safely running agent frameworks in isolation
- **Test data and results** comparing agent and human-operator runs
- **False-positive guidance** for each rule
- **Write-up** of findings and limitations

## Tech stack

Sigma, KQL, Microsoft Sentinel, Sysmon, Wazuh, Python, MITRE ATT&CK

## Roadmap

- [ ] Isolated lab design and safety controls
- [ ] Telemetry collection from agent and human-operator runs
- [ ] Behavioural analysis
- [ ] Detection rules with test cases
- [ ] Evaluation and write-up

## Data and ethics

All agent frameworks are run only inside an isolated personal lab against systems I own. No real organisational data, customer information or proprietary detection content is included. This project is defensive research.

## Author

**Rumais PP** · Cyber Threat Detection Engineer · [rumaiiis.github.io](https://rumaiiis.github.io) · [LinkedIn](https://www.linkedin.com/in/rumais-pp)
