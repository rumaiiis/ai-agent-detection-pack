# Contributing to AI Agent Detection Pack

Contributions welcome. New Sigma rules, KQL queries, threat model updates, and behavioral analysis improvements all appreciated.

## Setup

```bash
git clone https://github.com/rumaiiis/ai-agent-detection-pack.git
cd ai-agent-detection-pack
```

For rule validation:

```bash
python -m venv .venv
source .venv/bin/activate
pip install pysigma pytest
```

## Running Tests

```bash
pytest
```

Tests validate Sigma rule syntax and KQL query structure.

## What to Contribute

- **Sigma rules** -- behavioral detections for LLM agent patterns in `rules/sigma/`
- **KQL queries** -- Sentinel hunting queries in `rules/kql/`
- **Threat model updates** -- new MITRE ATT&CK mappings for AI agent behaviors
- **Documentation** -- attack scenarios, detection rationale, false positive guidance

## Writing a Sigma Rule

1. Create a YAML file in `rules/sigma/`
2. Focus on **behavioral patterns**, not signatures -- LLM agents evolve quickly
3. Include fields:
   - `title`, `description`, `status: test`
   - `logsource` with appropriate category
   - `detection` with clear logic
   - `tags` with MITRE ATT&CK techniques
   - `falsepositives` section
4. Set appropriate severity `level`

## Writing a KQL Query

1. Add a `.kql` file in `rules/kql/`
2. Include a comment header with the query name, description, and ATT&CK mapping
3. Target Microsoft Sentinel table schemas
4. Keep queries readable with clear variable names

## Submitting a PR

1. Fork the repo and create a feature branch
2. Run `pytest` to validate rule syntax
3. Keep commits focused -- one rule per commit
4. Open a PR explaining the detection rationale and expected telemetry source

## Data Rules

- All examples must use synthetic data
- No real agent names, API keys, or endpoint telemetry
- Use .test domains and fictional hostnames

## Questions

Open an issue for rule requests, false positive reports, or questions.
