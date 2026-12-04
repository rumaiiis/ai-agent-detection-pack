#!/usr/bin/env python3
"""
Validate all Sigma rules against sample events.

Loads each rule, finds matching sample events (by rule filename convention),
and checks whether the rule's detection logic matches. Reports pass/fail
per rule with details.

Usage:
    python scripts/validate_rules.py
    python scripts/validate_rules.py --rules-dir rules/sigma --samples-dir tests/sigma
    python scripts/validate_rules.py --output-format json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml


def load_rule(path: Path) -> dict[str, Any] | None:
    """Load and parse a Sigma rule YAML."""
    try:
        with open(path, encoding="utf-8") as fh:
            rule = yaml.safe_load(fh)
        if isinstance(rule, dict):
            return rule
    except (yaml.YAMLError, OSError):
        pass
    return None


def load_samples(samples_dir: Path, rule_stem: str) -> list[dict[str, Any]]:
    """Load test events matching a rule by filename convention.

    Supports JSON files and YAML test suites (with events nested under
    test cases, matching the existing test format).
    """
    results = []

    # JSON samples
    for suffix in [".json", "_events.json", "_samples.json"]:
        candidate = samples_dir / f"{rule_stem}{suffix}"
        if candidate.exists():
            try:
                data = json.loads(candidate.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    results.extend(data)
                elif isinstance(data, dict):
                    results.append(data)
            except (json.JSONDecodeError, OSError):
                pass

    # YAML test suites (test_<rule_stem>.yml format)
    test_name = rule_stem.replace("agent_", "test_")
    for suffix in [".yml", ".yaml"]:
        candidate = samples_dir / f"{test_name}{suffix}"
        if candidate.exists():
            try:
                data = yaml.safe_load(candidate.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    for case in data:
                        if isinstance(case, dict) and case.get("should_match"):
                            events = case.get("events", [])
                            results.extend(events)
            except (yaml.YAMLError, OSError):
                pass

    return results


def match_value(pattern: str, value: str, modifier: str = "") -> bool:
    """Check if a value matches a detection pattern with Sigma modifiers."""
    value_lower = str(value).lower()
    pattern_lower = str(pattern).lower()

    if modifier == "endswith":
        return value_lower.endswith(pattern_lower)
    elif modifier == "startswith":
        return value_lower.startswith(pattern_lower)
    elif modifier == "contains":
        return pattern_lower in value_lower
    elif modifier == "re":
        try:
            return bool(re.search(pattern, str(value), re.IGNORECASE))
        except re.error:
            return False
    else:
        return value_lower == pattern_lower


def evaluate_selection(selection: dict[str, Any], event: dict[str, Any]) -> bool:
    """Check if an event matches a selection block."""
    for field_spec, patterns in selection.items():
        parts = field_spec.split("|")
        field_name = parts[0]
        modifier = parts[1] if len(parts) > 1 else ""

        event_value = event.get(field_name)
        if event_value is None:
            return False

        if not isinstance(patterns, list):
            patterns = [patterns]

        matched = any(match_value(str(p), str(event_value), modifier) for p in patterns)
        if not matched:
            return False

    return True


def validate_rule_against_events(
    rule: dict[str, Any],
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    """Test a rule's detection logic against sample events."""
    detection = rule.get("detection", {})
    if not isinstance(detection, dict):
        return {"matched": 0, "total": len(events), "pass": False, "reason": "no detection block"}

    selections = {k: v for k, v in detection.items() if k != "condition" and isinstance(v, dict)}
    if not selections:
        return {"matched": 0, "total": len(events), "pass": False, "reason": "no selection blocks"}

    matched = 0
    for event in events:
        event_matched = any(
            evaluate_selection(sel, event)
            for sel in selections.values()
        )
        if event_matched:
            matched += 1

    return {
        "matched": matched,
        "total": len(events),
        "pass": matched > 0,
        "reason": f"{matched}/{len(events)} events matched" if events else "no sample events",
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate Sigma rules against sample events",
        epilog=(
            "examples:\n"
            "  python scripts/validate_rules.py\n"
            "  python scripts/validate_rules.py --output-format json\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--rules-dir", type=Path, default=Path("rules/sigma"),
        help="Sigma rules directory (default: rules/sigma)",
    )
    parser.add_argument(
        "--samples-dir", type=Path, default=Path("tests/sigma"),
        help="Sample events directory (default: tests/sigma)",
    )
    parser.add_argument(
        "--output-format", choices=["text", "json"], default="text",
    )
    args = parser.parse_args()

    rule_files = sorted(args.rules_dir.glob("*.yml"))
    if not rule_files:
        print(f"No rules found in {args.rules_dir}", file=sys.stderr)
        return 1

    results = []
    passed = 0
    skipped = 0

    for path in rule_files:
        rule = load_rule(path)
        if not rule:
            results.append({"file": path.name, "status": "error", "reason": "parse error"})
            continue

        samples = load_samples(args.samples_dir, path.stem)
        if not samples:
            results.append({"file": path.name, "status": "skip", "reason": "no sample events"})
            skipped += 1
            continue

        result = validate_rule_against_events(rule, samples)
        status = "pass" if result["pass"] else "fail"
        if result["pass"]:
            passed += 1
        results.append({
            "file": path.name,
            "title": rule.get("title", ""),
            "status": status,
            **result,
        })

    if args.output_format == "json":
        print(json.dumps({
            "total": len(rule_files),
            "passed": passed,
            "skipped": skipped,
            "failed": len(rule_files) - passed - skipped,
            "results": results,
        }, indent=2))
    else:
        for r in results:
            icon = {"pass": "PASS", "fail": "FAIL", "skip": "SKIP", "error": "ERR"}.get(r["status"], "?")
            print(f"  {icon:4s} {r['file']}: {r.get('reason', '')}")
        print(f"\n{len(rule_files)} rules: {passed} pass, "
              f"{len(rule_files) - passed - skipped} fail, {skipped} skip (no samples)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
