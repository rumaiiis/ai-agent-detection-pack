#!/usr/bin/env python3
"""
Detection rule performance profiler for AI agent detection rules.

Estimates query complexity, resource usage, and identifies optimization
opportunities for each detection rule. Profiles both Sigma and KQL rules.

Usage:
    python analysis/detection_profiler.py [--rules-dir rules/]
    python analysis/detection_profiler.py --output-format json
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
class RuleProfile:
    file_name: str
    title: str
    rule_type: str
    complexity_score: int
    performance_tier: str
    field_count: int
    wildcard_count: int
    regex_count: int
    aggregation: bool
    timeframe: str
    estimated_events_per_hour: str
    optimization_hints: list[str] = field(default_factory=list)


EVENT_VOLUME_ESTIMATES: dict[str, str] = {
    "process_creation": "10K-100K/hr",
    "network_connection": "50K-500K/hr",
    "file_event": "10K-100K/hr",
    "registry_event": "5K-50K/hr",
    "dns_query": "10K-200K/hr",
    "image_load": "50K-500K/hr",
    "authentication": "1K-10K/hr",
    "powershell": "100-5K/hr",
    "wmi": "100-1K/hr",
    "default": "1K-10K/hr",
}


def _estimate_volume(rule: dict) -> str:
    logsource = rule.get("logsource", {})
    if not isinstance(logsource, dict):
        return EVENT_VOLUME_ESTIMATES["default"]

    category = logsource.get("category", "").lower()
    product = logsource.get("product", "").lower()

    if "process_creation" in category:
        return EVENT_VOLUME_ESTIMATES["process_creation"]
    elif "network" in category:
        return EVENT_VOLUME_ESTIMATES["network_connection"]
    elif "file" in category:
        return EVENT_VOLUME_ESTIMATES["file_event"]
    elif "registry" in category:
        return EVENT_VOLUME_ESTIMATES["registry_event"]
    elif "dns" in category:
        return EVENT_VOLUME_ESTIMATES["dns_query"]
    elif "image_load" in category:
        return EVENT_VOLUME_ESTIMATES["image_load"]
    elif "powershell" in product:
        return EVENT_VOLUME_ESTIMATES["powershell"]
    elif "wmi" in category:
        return EVENT_VOLUME_ESTIMATES["wmi"]
    return EVENT_VOLUME_ESTIMATES["default"]


def _count_wildcards(detection: dict) -> int:
    count = 0
    for key, value in detection.items():
        if key in ("condition", "timeframe"):
            continue
        text = json.dumps(value, default=str)
        count += text.count("*")
    return count


def _count_regex(detection: dict) -> int:
    count = 0
    for key, value in detection.items():
        if key in ("condition", "timeframe"):
            continue
        if isinstance(value, dict):
            count += sum(1 for k in value if "|re" in str(k))
    return count


def _count_fields(detection: dict) -> int:
    fields = set()
    for key, value in detection.items():
        if key in ("condition", "timeframe"):
            continue
        if isinstance(value, dict):
            fields.update(value.keys())
    return len(fields)


def profile_sigma_rule(path: Path) -> RuleProfile | None:
    try:
        with open(path, encoding="utf-8") as fh:
            rule = yaml.safe_load(fh)
    except (yaml.YAMLError, IOError):
        return None

    if not isinstance(rule, dict) or "detection" not in rule:
        return None

    detection = rule.get("detection", {})
    condition = detection.get("condition", "")

    wildcards = _count_wildcards(detection)
    regex = _count_regex(detection)
    fields = _count_fields(detection)
    has_agg = any(x in str(condition).lower() for x in ["count", "sum", "avg", "min", "max", "near"])
    timeframe = detection.get("timeframe", "")
    volume = _estimate_volume(rule)

    complexity = (
        fields * 2
        + wildcards * 5
        + regex * 10
        + (15 if has_agg else 0)
        + (10 if timeframe else 0)
    )

    if complexity >= 50:
        tier = "heavy"
    elif complexity >= 25:
        tier = "moderate"
    else:
        tier = "light"

    hints = []
    if wildcards > 5:
        hints.append(f"Reduce wildcards ({wildcards}) -- use specific string matches where possible")
    if regex > 2:
        hints.append(f"Regex patterns ({regex}) are expensive -- consider contains/endswith alternatives")
    if has_agg and not timeframe:
        hints.append("Aggregation without timeframe scans full window -- add timeframe to limit scope")
    if fields > 8:
        hints.append(f"Many fields ({fields}) in detection -- consider splitting into focused rules")

    return RuleProfile(
        file_name=path.name,
        title=rule.get("title", path.stem),
        rule_type="sigma",
        complexity_score=complexity,
        performance_tier=tier,
        field_count=fields,
        wildcard_count=wildcards,
        regex_count=regex,
        aggregation=has_agg,
        timeframe=timeframe,
        estimated_events_per_hour=volume,
        optimization_hints=hints,
    )


def profile_kql_rule(path: Path) -> RuleProfile | None:
    try:
        content = path.read_text(encoding="utf-8")
    except IOError:
        return None

    title_match = re.search(r"//\s*(?:Title|Name|Rule):\s*(.+)", content, re.IGNORECASE)
    title = title_match.group(1).strip() if title_match else path.stem

    wildcards = content.count("*")
    regex = len(re.findall(r"\bmatches\s+regex\b", content, re.IGNORECASE))
    has_agg = bool(re.search(r"\b(summarize|count|sum|avg|min|max)\b", content, re.IGNORECASE))
    has_join = bool(re.search(r"\bjoin\b", content, re.IGNORECASE))

    pipes = content.count("|")
    where_clauses = len(re.findall(r"\bwhere\b", content, re.IGNORECASE))

    complexity = (
        pipes * 3
        + wildcards * 4
        + regex * 10
        + where_clauses * 2
        + (20 if has_join else 0)
        + (10 if has_agg else 0)
    )

    if complexity >= 50:
        tier = "heavy"
    elif complexity >= 25:
        tier = "moderate"
    else:
        tier = "light"

    hints = []
    if has_join:
        hints.append("Join operations are expensive -- consider using lookup or materialized views")
    if wildcards > 5:
        hints.append("Heavy wildcard usage -- use has/contains for better index utilization")
    if pipes > 8:
        hints.append(f"Long query pipeline ({pipes} stages) -- consider breaking into smaller queries")

    return RuleProfile(
        file_name=path.name,
        title=title,
        rule_type="kql",
        complexity_score=complexity,
        performance_tier=tier,
        field_count=where_clauses,
        wildcard_count=wildcards,
        regex_count=regex,
        aggregation=has_agg,
        timeframe="",
        estimated_events_per_hour="varies",
        optimization_hints=hints,
    )


def profile_all_rules(rules_dir: Path) -> list[RuleProfile]:
    profiles: list[RuleProfile] = []

    for path in sorted(rules_dir.rglob("*.yml")):
        result = profile_sigma_rule(path)
        if result:
            profiles.append(result)

    for path in sorted(rules_dir.rglob("*.kql")):
        result = profile_kql_rule(path)
        if result:
            profiles.append(result)

    profiles.sort(key=lambda p: p.complexity_score, reverse=True)
    return profiles


def print_profiles(profiles: list[RuleProfile]) -> None:
    heavy = sum(1 for p in profiles if p.performance_tier == "heavy")
    moderate = sum(1 for p in profiles if p.performance_tier == "moderate")
    light = sum(1 for p in profiles if p.performance_tier == "light")

    print("=" * 80)
    print("  DETECTION RULE PERFORMANCE PROFILE")
    print("=" * 80)
    print(f"  Rules profiled: {len(profiles)}")
    print(f"  Performance tiers: {heavy} heavy, {moderate} moderate, {light} light")
    print()

    print(
        f"  {'Rule':<35} {'Type':<6} {'Score':>6} {'Tier':<9} "
        f"{'Wilds':>6} {'Regex':>6} {'Volume':<15}"
    )
    print("  " + "-" * 85)

    for p in profiles:
        print(
            f"  {p.title[:35]:<35} {p.rule_type:<6} {p.complexity_score:>6} "
            f"{p.performance_tier:<9} {p.wildcard_count:>6} {p.regex_count:>6} "
            f"{p.estimated_events_per_hour:<15}"
        )
        for hint in p.optimization_hints:
            print(f"    -> {hint}")

    print("=" * 80)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Profile detection rule performance characteristics",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python analysis/detection_profiler.py --rules-dir rules/\n"
            "  python analysis/detection_profiler.py --output-format json\n"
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

    profiles = profile_all_rules(args.rules_dir)

    if args.output_format == "json":
        output = {
            "total": len(profiles),
            "profiles": [
                {
                    "file": p.file_name,
                    "title": p.title,
                    "type": p.rule_type,
                    "complexity_score": p.complexity_score,
                    "performance_tier": p.performance_tier,
                    "field_count": p.field_count,
                    "wildcard_count": p.wildcard_count,
                    "regex_count": p.regex_count,
                    "aggregation": p.aggregation,
                    "volume_estimate": p.estimated_events_per_hour,
                    "optimization_hints": p.optimization_hints,
                }
                for p in profiles
            ],
        }
        print(json.dumps(output, indent=2))
    else:
        print_profiles(profiles)

    return 0


if __name__ == "__main__":
    sys.exit(main())
