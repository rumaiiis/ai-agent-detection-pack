#!/usr/bin/env python3
"""
False positive tuning engine for AI agent detection rules.

Analyzes detection rules against baseline telemetry patterns and identifies
rules that are likely to generate false positives. Suggests tuning
modifications to reduce noise while maintaining detection coverage.

Usage:
    python analysis/fp_tuner.py [--rules-dir rules/]
    python analysis/fp_tuner.py --output-format json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass
class FPRisk:
    rule_file: str
    rule_title: str
    risk_level: str
    fp_score: int
    reasons: list[str] = field(default_factory=list)
    tuning_suggestions: list[str] = field(default_factory=list)


LEGITIMATE_PROCESSES = {
    "powershell.exe", "cmd.exe", "python.exe", "python3", "node.exe",
    "git.exe", "code.exe", "devenv.exe", "msbuild.exe", "dotnet.exe",
    "docker.exe", "kubectl", "terraform", "ansible", "ssh",
    "svchost.exe", "services.exe", "wmiprvse.exe", "taskhostw.exe",
}

NOISY_PATTERNS = [
    (r"\*\.exe", "Wildcard .exe match -- will hit many legitimate processes"),
    (r"CommandLine\|contains\|all", "Contains-all on CommandLine -- prone to partial matches"),
    (r"Image\|endswith.*\\\\(cmd|powershell)", "Broad cmd/powershell match without parent process filter"),
    (r"TargetFilename\|contains.*\\\\temp", "File path contains temp -- high volume in normal operations"),
    (r"EventID:\s*4688", "Process creation events (4688) without process filter -- extremely noisy"),
    (r"EventID:\s*4624", "Logon events (4624) without logon type filter -- extremely noisy"),
]

TUNING_TEMPLATES = {
    "add_parent_filter": "Add ParentImage or ParentCommandLine filter to scope child process detections",
    "add_user_filter": "Exclude known service accounts (SYSTEM, LOCAL SERVICE, NETWORK SERVICE)",
    "add_path_exclusion": "Exclude standard admin tool paths (C:\\Windows\\System32\\, C:\\Program Files\\)",
    "narrow_time_window": "Add timeframe restriction to reduce volume on high-frequency events",
    "add_count_threshold": "Add aggregation with count threshold (e.g., count > 5 within 10 minutes)",
    "add_process_filter": "Restrict to specific process names rather than broad wildcards",
    "refine_command_line": "Use more specific command-line patterns instead of partial string matches",
}


def _analyze_detection(detection: dict) -> tuple[int, list[str], list[str]]:
    score = 0
    reasons = []
    suggestions = []

    detection_str = json.dumps(detection, default=str)

    for pattern, reason in NOISY_PATTERNS:
        if re.search(pattern, detection_str, re.IGNORECASE):
            score += 15
            reasons.append(reason)

    condition = detection.get("condition", "")
    if isinstance(condition, str):
        selections = [k for k in detection if k not in ("condition", "timeframe")]
        if "not" not in condition.lower() and "filter" not in condition.lower():
            if len(selections) == 1:
                score += 10
                reasons.append("Single selection with no filter/exclusion condition")
                suggestions.append(TUNING_TEMPLATES["add_parent_filter"])

    for key, value in detection.items():
        if key in ("condition", "timeframe"):
            continue
        if isinstance(value, dict):
            for field_name, field_value in value.items():
                if isinstance(field_value, list) and len(field_value) > 10:
                    score += 5
                    reasons.append(f"Large value list ({len(field_value)} items) in {field_name}")
                if isinstance(field_value, str) and field_value.count("*") > 1:
                    score += 10
                    reasons.append(f"Double wildcard in {field_name}: '{field_value}'")
                    suggestions.append(TUNING_TEMPLATES["refine_command_line"])

    if "timeframe" not in detection:
        for key in detection:
            if key == "condition" and (" | count" in str(detection[key]).lower() or "near" in str(detection[key]).lower()):
                score += 5
                suggestions.append(TUNING_TEMPLATES["narrow_time_window"])

    has_parent = any(
        "parent" in str(k).lower() or "parent" in json.dumps(v, default=str).lower()
        for k, v in detection.items() if k not in ("condition", "timeframe")
    )
    if not has_parent and any("Image" in str(k) or "CommandLine" in str(k) for k in detection):
        score += 5
        suggestions.append(TUNING_TEMPLATES["add_parent_filter"])

    has_user = any(
        "user" in str(k).lower() or "account" in str(k).lower()
        for k, v in detection.items() if k not in ("condition", "timeframe")
    )
    if not has_user:
        suggestions.append(TUNING_TEMPLATES["add_user_filter"])

    return score, reasons, list(dict.fromkeys(suggestions))


def analyze_rules(rules_dir: Path) -> list[FPRisk]:
    results: list[FPRisk] = []

    for path in sorted(rules_dir.rglob("*.yml")):
        try:
            with open(path, encoding="utf-8") as fh:
                rule = yaml.safe_load(fh)
        except (yaml.YAMLError, IOError):
            continue

        if not isinstance(rule, dict) or "detection" not in rule:
            continue

        detection = rule.get("detection", {})
        score, reasons, suggestions = _analyze_detection(detection)

        level = rule.get("level", "medium")
        if level in ("low", "informational"):
            score += 5
            reasons.append(f"Low severity rule ({level}) -- more likely to be noise")

        if score >= 40:
            risk_level = "high"
        elif score >= 20:
            risk_level = "medium"
        else:
            risk_level = "low"

        results.append(FPRisk(
            rule_file=str(path.relative_to(rules_dir)),
            rule_title=rule.get("title", path.stem),
            risk_level=risk_level,
            fp_score=score,
            reasons=reasons,
            tuning_suggestions=suggestions,
        ))

    results.sort(key=lambda r: r.fp_score, reverse=True)
    return results


def print_fp_report(results: list[FPRisk]) -> None:
    high = sum(1 for r in results if r.risk_level == "high")
    medium = sum(1 for r in results if r.risk_level == "medium")
    low = sum(1 for r in results if r.risk_level == "low")

    print("=" * 70)
    print("  FALSE POSITIVE TUNING ANALYSIS")
    print("=" * 70)
    print(f"  Rules analyzed: {len(results)}")
    print(f"  FP risk: {high} high, {medium} medium, {low} low")
    print()

    for r in results:
        if r.risk_level == "low" and r.fp_score < 10:
            continue
        indicator = {"high": "!!!", "medium": "!!", "low": "."}
        print(f"  [{indicator.get(r.risk_level, '')}] {r.rule_title}")
        print(f"      File: {r.rule_file} | FP Score: {r.fp_score}")
        for reason in r.reasons:
            print(f"      - {reason}")
        for suggestion in r.tuning_suggestions[:3]:
            print(f"      -> {suggestion}")
        print()

    print("=" * 70)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Analyze detection rules for false positive risk",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python analysis/fp_tuner.py --rules-dir rules/\n"
            "  python analysis/fp_tuner.py --output-format json\n"
        ),
    )
    parser.add_argument(
        "--rules-dir",
        type=Path,
        default=Path("rules"),
        help="Directory containing detection rules (default: rules/)",
    )
    parser.add_argument(
        "--output-format",
        choices=["text", "json"],
        default="text",
    )
    args = parser.parse_args()

    results = analyze_rules(args.rules_dir)

    if args.output_format == "json":
        output = {
            "total": len(results),
            "high_risk": sum(1 for r in results if r.risk_level == "high"),
            "rules": [
                {
                    "file": r.rule_file,
                    "title": r.rule_title,
                    "risk_level": r.risk_level,
                    "fp_score": r.fp_score,
                    "reasons": r.reasons,
                    "tuning_suggestions": r.tuning_suggestions,
                }
                for r in results
            ],
        }
        print(json.dumps(output, indent=2))
    else:
        print_fp_report(results)

    return 0


if __name__ == "__main__":
    sys.exit(main())
