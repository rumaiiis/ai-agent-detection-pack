# Changelog

## 0.3.0

- Added 5 Sigma correlation rules using event_count grouping for multi-stage detection
- Added 9 KQL queries for Sentinel (DeviceProcessEvents, DeviceFileEvents, Syslog) including two time-window correlations
- Added HTML coverage matrix dashboard with agent execution timeline visualization
- Added framework-specific artefact rules for PentAGI, HexStrike, and Strix

## 0.2.0

- Added timing analysis script with Goh-Barabasi burstiness and coefficient of variation metrics
- Added synthetic data generator for agent and human operator sessions (Windows and Linux)
- Added cadence regularity classifier (LIKELY_AGENT, POSSIBLY_AGENT, LIKELY_HUMAN, INCONCLUSIVE)
- Added process tree depth estimation from parent-child relationships
- Expanded to 10 Sigma rules covering rapid command chaining, recon bursts, deep process trees, tool output capture, and enumeration breadth

## 0.1.0

- Initial release
- Behavioral detection rules for LLM-driven offensive agents based on command cadence and recon burst patterns
- Sigma rules for Windows and Linux reconnaissance burst detection
- Synthetic test event samples for each detection rule
- Research documentation covering threat model, detection hypotheses, and lab design
