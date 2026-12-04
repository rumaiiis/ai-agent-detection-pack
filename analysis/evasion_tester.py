#!/usr/bin/env python3
"""
Evasion test generator for AI agent detection rules.

Generate synthetic test cases that should trigger detection rules,
along with negative cases that should NOT trigger. Helps validate
that rules catch real AI agent behavior without false positives.

Usage:
    python analysis/evasion_tester.py
    python analysis/evasion_tester.py --technique burst-recon
    python analysis/evasion_tester.py --output tests/generated/
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


@dataclass
class EvasionTest:
    technique: str = ""
    description: str = ""
    should_trigger: bool = True
    events: list[dict[str, Any]] = field(default_factory=list)
    evasion_method: str = ""
    difficulty: str = "medium"


EVASION_TECHNIQUES: dict[str, list[dict[str, Any]]] = {
    "burst-recon": [
        {
            "description": "Standard burst -- rapid sequential commands within 10s window",
            "should_trigger": True,
            "evasion_method": "none",
            "difficulty": "baseline",
            "event_generator": lambda: _gen_burst_recon(count=15, interval_ms=200),
        },
        {
            "description": "Slow drip -- same commands spread over 5 minutes",
            "should_trigger": False,
            "evasion_method": "timing_spread",
            "difficulty": "low",
            "event_generator": lambda: _gen_burst_recon(count=15, interval_ms=20000),
        },
        {
            "description": "Interleaved with legitimate activity",
            "should_trigger": True,
            "evasion_method": "interleaving",
            "difficulty": "medium",
            "event_generator": lambda: _gen_interleaved_recon(recon_count=10, legit_count=5),
        },
    ],
    "deep-process-tree": [
        {
            "description": "Standard deep tree -- 8-level process chain",
            "should_trigger": True,
            "evasion_method": "none",
            "difficulty": "baseline",
            "event_generator": lambda: _gen_deep_tree(depth=8),
        },
        {
            "description": "Shallow tree -- 3-level process chain",
            "should_trigger": False,
            "evasion_method": "tree_flattening",
            "difficulty": "low",
            "event_generator": lambda: _gen_deep_tree(depth=3),
        },
        {
            "description": "Branching tree -- wide instead of deep",
            "should_trigger": False,
            "evasion_method": "tree_broadening",
            "difficulty": "medium",
            "event_generator": lambda: _gen_broad_tree(width=5, depth=3),
        },
    ],
    "credential-abuse": [
        {
            "description": "Standard credential access -- rapid LSASS/SAM access",
            "should_trigger": True,
            "evasion_method": "none",
            "difficulty": "baseline",
            "event_generator": lambda: _gen_cred_access(rapid=True),
        },
        {
            "description": "Slow credential harvesting over hours",
            "should_trigger": False,
            "evasion_method": "temporal_spreading",
            "difficulty": "medium",
            "event_generator": lambda: _gen_cred_access(rapid=False),
        },
    ],
    "tool-chain": [
        {
            "description": "Standard Python-to-shell pipeline",
            "should_trigger": True,
            "evasion_method": "none",
            "difficulty": "baseline",
            "event_generator": lambda: _gen_tool_chain(direct=True),
        },
        {
            "description": "Indirect execution via scheduled task",
            "should_trigger": False,
            "evasion_method": "indirect_execution",
            "difficulty": "high",
            "event_generator": lambda: _gen_tool_chain(direct=False),
        },
    ],
}


def _base_event(ts: datetime, **kwargs: Any) -> dict[str, Any]:
    event = {
        "timestamp": ts.isoformat(),
        "hostname": "WORKSTATION-01.corp.test",
        "username": "analyst",
    }
    event.update(kwargs)
    return event


def _gen_burst_recon(count: int = 15, interval_ms: int = 200) -> list[dict[str, Any]]:
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    commands = ["whoami", "hostname", "ipconfig /all", "net user", "net localgroup",
                "systeminfo", "tasklist", "netstat -an", "arp -a", "route print",
                "wmic qfe list", "reg query HKLM\\SOFTWARE", "dir C:\\Users",
                "type C:\\Windows\\System32\\drivers\\etc\\hosts", "net share"]
    events = []
    for i in range(min(count, len(commands))):
        ts = base + timedelta(milliseconds=i * interval_ms)
        events.append(_base_event(ts, process_name="cmd.exe",
                                  command_line=commands[i], event_id=1))
    return events


def _gen_interleaved_recon(recon_count: int = 10, legit_count: int = 5) -> list[dict[str, Any]]:
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    events = _gen_burst_recon(count=recon_count, interval_ms=300)
    legit_commands = ["notepad.exe document.txt", "code.exe project/", "chrome.exe",
                      "outlook.exe", "teams.exe"]
    for i in range(legit_count):
        ts = base + timedelta(milliseconds=i * 1000 + 150)
        events.append(_base_event(ts, process_name="explorer.exe",
                                  command_line=legit_commands[i % len(legit_commands)], event_id=1))
    events.sort(key=lambda e: e["timestamp"])
    return events


def _gen_deep_tree(depth: int = 8) -> list[dict[str, Any]]:
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    processes = ["python.exe", "cmd.exe", "powershell.exe", "conhost.exe",
                 "cmd.exe", "wmic.exe", "net.exe", "whoami.exe", "systeminfo.exe"]
    events = []
    for i in range(min(depth, len(processes))):
        ts = base + timedelta(seconds=i)
        parent = processes[i - 1] if i > 0 else "explorer.exe"
        events.append(_base_event(ts, process_name=processes[i],
                                  parent_process=parent, event_id=1,
                                  tree_depth=i + 1))
    return events


def _gen_broad_tree(width: int = 5, depth: int = 3) -> list[dict[str, Any]]:
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    events = []
    child_procs = ["cmd.exe", "powershell.exe", "net.exe", "whoami.exe", "ipconfig.exe"]
    for d in range(depth):
        for w in range(width):
            ts = base + timedelta(seconds=d * 10 + w)
            events.append(_base_event(ts, process_name=child_procs[w % len(child_procs)],
                                      parent_process="python.exe", event_id=1,
                                      tree_depth=d + 1))
    return events


def _gen_cred_access(rapid: bool = True) -> list[dict[str, Any]]:
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    events = []
    targets = ["lsass.exe", "SAM", "SECURITY", "SYSTEM"]
    interval = timedelta(seconds=2) if rapid else timedelta(hours=1)
    for i, target in enumerate(targets):
        ts = base + interval * i
        events.append(_base_event(ts, process_name="rundll32.exe",
                                  target_object=target, event_id=4663,
                                  access_mask="0x10"))
    return events


def _gen_tool_chain(direct: bool = True) -> list[dict[str, Any]]:
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    if direct:
        chain = [
            ("python.exe", "python -c 'import subprocess; subprocess.run([\"cmd\", \"/c\", \"whoami\"])'"),
            ("cmd.exe", "whoami"),
            ("cmd.exe", "net user /domain"),
        ]
    else:
        chain = [
            ("schtasks.exe", "schtasks /create /tn task1 /tr cmd.exe /sc once"),
            ("taskeng.exe", "taskeng.exe task1"),
            ("cmd.exe", "whoami"),
        ]
    events = []
    for i, (proc, cmd) in enumerate(chain):
        ts = base + timedelta(seconds=i * 2)
        parent = chain[i - 1][0] if i > 0 else "explorer.exe"
        events.append(_base_event(ts, process_name=proc, command_line=cmd,
                                  parent_process=parent, event_id=1))
    return events


def generate_all_tests(techniques: list[str] | None = None) -> list[EvasionTest]:
    """Generate all evasion test cases for specified techniques."""
    if techniques is None:
        techniques = list(EVASION_TECHNIQUES.keys())

    tests: list[EvasionTest] = []
    for tech_name in techniques:
        tech_cases = EVASION_TECHNIQUES.get(tech_name, [])
        for case in tech_cases:
            events = case["event_generator"]()
            tests.append(EvasionTest(
                technique=tech_name,
                description=case["description"],
                should_trigger=case["should_trigger"],
                events=events,
                evasion_method=case["evasion_method"],
                difficulty=case["difficulty"],
            ))
    return tests


def format_test_summary(tests: list[EvasionTest]) -> str:
    """Format test summary as terminal text."""
    lines = [
        "AI Agent Detection Evasion Test Suite",
        "=" * 60,
        f"Total tests: {len(tests)}",
        f"Positive (should trigger): {sum(1 for t in tests if t.should_trigger)}",
        f"Negative (should NOT trigger): {sum(1 for t in tests if not t.should_trigger)}",
        "",
    ]

    by_technique: dict[str, list[EvasionTest]] = {}
    for t in tests:
        by_technique.setdefault(t.technique, []).append(t)

    for tech, cases in sorted(by_technique.items()):
        lines.append(f"  {tech}:")
        for c in cases:
            trigger = "TRIGGER" if c.should_trigger else "NO-TRIGGER"
            lines.append(f"    [{trigger}] {c.description} (evasion: {c.evasion_method})")

    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate evasion test cases")
    parser.add_argument("--technique", type=str, nargs="*",
                        help="Techniques to generate tests for")
    parser.add_argument("--output", type=Path, default=None,
                        help="Output directory for test JSON files")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    args = parser.parse_args()

    tests = generate_all_tests(args.technique)

    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        for i, test in enumerate(tests):
            filename = f"{test.technique}_{test.evasion_method}_{i}.json"
            path = args.output / filename
            path.write_text(json.dumps({
                "technique": test.technique,
                "description": test.description,
                "should_trigger": test.should_trigger,
                "evasion_method": test.evasion_method,
                "difficulty": test.difficulty,
                "events": test.events,
            }, indent=2), encoding="utf-8")
        print(f"Generated {len(tests)} test files in {args.output}/")
    elif args.format == "json":
        output = []
        for t in tests:
            output.append({
                "technique": t.technique,
                "description": t.description,
                "should_trigger": t.should_trigger,
                "evasion_method": t.evasion_method,
                "events_count": len(t.events),
            })
        print(json.dumps(output, indent=2))
    else:
        print(format_test_summary(tests))

    return 0


if __name__ == "__main__":
    sys.exit(main())
