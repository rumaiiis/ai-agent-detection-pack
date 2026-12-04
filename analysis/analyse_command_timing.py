"""
Analyse process-creation logs for AI agent detection features.

Computes timing and sequence features from exported process-creation logs:
  - Inter-command intervals (mean, standard deviation, coefficient of variation)
  - Burstiness score
  - Process tree depth estimation
  - Command diversity within sessions
  - Cadence regularity classification

Reads CSV or JSON process-creation logs and outputs a summary with per-session
statistics that distinguish agent-driven sessions from human-operator sessions.

ALL SAMPLE DATA IS SYNTHETIC. No real telemetry is included.

Usage:
    python analyse_command_timing.py [--input FILE] [--format csv|json]

If no input file is provided, the script generates synthetic data first.
"""

import argparse
import csv
import json
import os
import statistics
import sys
from collections import defaultdict
from datetime import datetime


def parse_timestamp(ts_str: str) -> datetime:
    """Parse ISO 8601 timestamp string to datetime."""
    # Handle both formats: with and without milliseconds
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%f"):
        try:
            return datetime.strptime(ts_str, fmt)
        except ValueError:
            continue
    raise ValueError(f"Cannot parse timestamp: {ts_str}")


def load_csv(filepath: str) -> list[dict[str, str]]:
    """Load process-creation events from CSV."""
    events = []
    with open(filepath, "r") as f:
        reader = csv.DictReader(f)
        for row in reader:
            events.append(row)
    return events


def load_json(filepath: str) -> list[dict[str, str]]:
    """Load process-creation events from JSON (array of objects or NDJSON)."""
    events = []
    with open(filepath, "r") as f:
        content = f.read().strip()
        if content.startswith("["):
            events = json.loads(content)
        else:
            for line in content.split("\n"):
                if line.strip():
                    events.append(json.loads(line))
    return events


def compute_inter_command_intervals(timestamps: list[datetime]) -> list[float]:
    """Compute intervals between consecutive timestamps in milliseconds."""
    if len(timestamps) < 2:
        return []
    intervals = []
    for i in range(1, len(timestamps)):
        delta = (timestamps[i] - timestamps[i - 1]).total_seconds() * 1000
        intervals.append(delta)
    return intervals


def compute_burstiness(intervals: list[float]) -> float:
    """
    Compute burstiness score using the Goh-Barabasi measure.

    B = (sigma - mu) / (sigma + mu)

    Where sigma is standard deviation and mu is mean of inter-event intervals.
    B = 1 indicates maximally bursty, B = 0 is Poisson-like, B = -1 is periodic.

    For AI agents, we expect B close to -1 (periodic/regular).
    For humans, we expect B closer to 0 or slightly positive (variable/bursty).
    """
    if len(intervals) < 2:
        return 0.0
    mu = statistics.mean(intervals)
    if mu == 0:
        return 0.0
    sigma = statistics.stdev(intervals)
    return (sigma - mu) / (sigma + mu)


def compute_coefficient_of_variation(intervals: list[float]) -> float:
    """
    Compute coefficient of variation (CV = stddev / mean).

    Lower CV indicates more regular timing (agent-like).
    Higher CV indicates more variable timing (human-like).
    """
    if len(intervals) < 2:
        return 0.0
    mu = statistics.mean(intervals)
    if mu == 0:
        return 0.0
    return statistics.stdev(intervals) / mu


def estimate_process_tree_depth(events: list[dict[str, str]]) -> int:
    """
    Estimate the maximum process tree depth from parent-child relationships.

    Uses ParentProcessId chains to estimate nesting depth.
    """
    pid_to_ppid = {}
    for event in events:
        pid = event.get("ProcessId", "")
        ppid = event.get("ParentProcessId", "")
        if pid and ppid:
            pid_to_ppid[str(pid)] = str(ppid)

    max_depth = 0
    for pid in pid_to_ppid:
        depth = 0
        current = pid
        visited = set()
        while current in pid_to_ppid and current not in visited:
            visited.add(current)
            current = pid_to_ppid[current]
            depth += 1
        max_depth = max(max_depth, depth)
    return max_depth


def count_distinct_commands(events: list[dict[str, str]]) -> int:
    """Count the number of distinct command images used in a session."""
    images = set()
    for event in events:
        image = event.get("Image", "")
        # Extract just the executable name
        if "\\" in image:
            image = image.split("\\")[-1]
        elif "/" in image:
            image = image.split("/")[-1]
        if image:
            images.add(image.lower())
    return len(images)


def classify_cadence(cv: float, burstiness: float, avg_interval_ms: float) -> tuple[str, int, list[str]]:
    """
    Classify the command cadence pattern.

    Returns a label and confidence score.
    """
    score = 0
    reasons = []

    # Low coefficient of variation suggests regularity
    if cv < 0.3:
        score += 3
        reasons.append("very low timing variance")
    elif cv < 0.5:
        score += 2
        reasons.append("low timing variance")
    elif cv > 1.0:
        score -= 2
        reasons.append("high timing variance")

    # Negative burstiness suggests periodic (agent-like) pattern
    if burstiness < -0.3:
        score += 3
        reasons.append("periodic cadence")
    elif burstiness < 0:
        score += 1
        reasons.append("slightly periodic")
    elif burstiness > 0.3:
        score -= 2
        reasons.append("bursty/irregular")

    # Very short average intervals suggest automation
    if avg_interval_ms < 500:
        score += 3
        reasons.append("sub-second intervals")
    elif avg_interval_ms < 1000:
        score += 2
        reasons.append("very fast intervals")
    elif avg_interval_ms > 5000:
        score -= 2
        reasons.append("human-speed intervals")

    if score >= 5:
        label = "LIKELY_AGENT"
    elif score >= 2:
        label = "POSSIBLY_AGENT"
    elif score <= -2:
        label = "LIKELY_HUMAN"
    else:
        label = "INCONCLUSIVE"

    return label, score, reasons


def analyse_session(session_id: str, events: list[dict[str, str]]) -> dict[str, object] | None:
    """Analyse a single session and return feature dictionary."""
    # Sort events by timestamp
    events_sorted = sorted(events, key=lambda e: e["Timestamp"])

    timestamps = [parse_timestamp(e["Timestamp"]) for e in events_sorted]
    intervals = compute_inter_command_intervals(timestamps)

    if len(intervals) < 2:
        return None

    avg_interval = statistics.mean(intervals)
    std_interval = statistics.stdev(intervals)
    cv = compute_coefficient_of_variation(intervals)
    burstiness = compute_burstiness(intervals)
    tree_depth = estimate_process_tree_depth(events_sorted)
    distinct_cmds = count_distinct_commands(events_sorted)
    classification, score, reasons = classify_cadence(cv, burstiness, avg_interval)

    # Determine actual label if present (for validation against synthetic data)
    actual_type = events_sorted[0].get("SessionType", "unknown")

    total_duration_s = (timestamps[-1] - timestamps[0]).total_seconds()

    return {
        "session_id": session_id,
        "actual_type": actual_type,
        "platform": events_sorted[0].get("Platform", "unknown"),
        "device": events_sorted[0].get("DeviceName", "unknown"),
        "command_count": len(events_sorted),
        "total_duration_s": round(total_duration_s, 2),
        "avg_interval_ms": round(avg_interval, 1),
        "std_interval_ms": round(std_interval, 1),
        "min_interval_ms": round(min(intervals), 1),
        "max_interval_ms": round(max(intervals), 1),
        "coefficient_of_variation": round(cv, 4),
        "burstiness": round(burstiness, 4),
        "process_tree_depth": tree_depth,
        "distinct_commands": distinct_cmds,
        "classification": classification,
        "confidence_score": score,
        "classification_reasons": "; ".join(reasons),
    }


def print_summary(results: list[dict[str, object]]) -> None:
    """Print analysis summary to stdout."""
    print("\n" + "=" * 80)
    print("AI AGENT DETECTION - COMMAND TIMING AND SEQUENCE ANALYSIS")
    print("ALL DATA IS SYNTHETIC - FOR RESEARCH PURPOSES ONLY")
    print("=" * 80)

    # Header
    print(
        f"\n{'Session':<12} {'Actual':<8} {'Class':<16} {'Score':>6} "
        f"{'Cmds':>5} {'Avg(ms)':>9} {'StdDev':>9} {'CV':>7} "
        f"{'Burst':>7} {'Depth':>6}"
    )
    print("-" * 100)

    correct = 0
    total = 0

    for r in results:
        actual_short = r["actual_type"][:7]
        print(
            f"{r['session_id']:<12} {actual_short:<8} {r['classification']:<16} "
            f"{r['confidence_score']:>6} {r['command_count']:>5} "
            f"{r['avg_interval_ms']:>9.1f} {r['std_interval_ms']:>9.1f} "
            f"{r['coefficient_of_variation']:>7.3f} {r['burstiness']:>7.3f} "
            f"{r['process_tree_depth']:>6}"
        )

        # Accuracy check
        total += 1
        if (
            r["actual_type"] == "agent" and "AGENT" in r["classification"]
        ) or (
            r["actual_type"] == "human"
            and r["classification"] in ("LIKELY_HUMAN", "INCONCLUSIVE")
        ):
            correct += 1

    if total > 0:
        print(f"\nClassification accuracy on synthetic data: {correct}/{total} ({100*correct/total:.1f}%)")

    # Summary statistics
    agent_results = [r for r in results if r["actual_type"] == "agent"]
    human_results = [r for r in results if r["actual_type"] == "human"]

    if agent_results and human_results:
        print("\n--- Feature Comparison (Agent vs Human) ---")
        for feature, label in [
            ("avg_interval_ms", "Avg interval (ms)"),
            ("std_interval_ms", "Std dev interval (ms)"),
            ("coefficient_of_variation", "Coeff. of variation"),
            ("burstiness", "Burstiness"),
            ("command_count", "Command count"),
            ("distinct_commands", "Distinct commands"),
        ]:
            agent_vals = [r[feature] for r in agent_results]
            human_vals = [r[feature] for r in human_results]
            print(
                f"  {label:<25} Agent: {statistics.mean(agent_vals):>10.2f} +/- {statistics.stdev(agent_vals):>8.2f}  |  "
                f"Human: {statistics.mean(human_vals):>10.2f} +/- {statistics.stdev(human_vals):>8.2f}"
            )

    print("\n" + "=" * 80)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Analyse process-creation logs for AI agent detection features",
        epilog="""examples:
  python analysis/analyse_command_timing.py                   Run with synthetic data
  python analysis/analyse_command_timing.py --input logs.csv  Analyse real logs
  python analysis/analyse_command_timing.py --format json --input events.json""",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--input",
        help="Path to process-creation log file (CSV or JSON). "
        "If not provided, generates synthetic data first.",
    )
    parser.add_argument(
        "--format",
        choices=["csv", "json"],
        default="csv",
        help="Input file format (default: csv)",
    )
    parser.add_argument(
        "--output",
        help="Path to write results CSV (optional)",
    )
    args = parser.parse_args()

    # Load or generate data
    if args.input:
        input_path = args.input
        if not os.path.exists(input_path):
            print(f"Error: input file not found: {input_path}", file=sys.stderr)
            sys.exit(1)
    else:
        # Generate synthetic data
        print("No input file specified. Generating synthetic data...")
        script_dir = os.path.dirname(os.path.abspath(__file__))
        sys.path.insert(0, script_dir)
        from generate_synthetic_data import generate_dataset

        data_dir = os.path.join(script_dir, "data")
        input_path = generate_dataset(data_dir)
        args.format = "csv"

    # Load events
    if args.format == "json":
        events = load_json(input_path)
    else:
        events = load_csv(input_path)

    print(f"Loaded {len(events)} events from {input_path}")

    # Group events by session
    sessions = defaultdict(list)
    for event in events:
        session_key = event.get("SessionId", event.get("ParentProcessId", "unknown"))
        sessions[session_key].append(event)

    # Analyse each session
    results = []
    for session_id, session_events in sessions.items():
        result = analyse_session(session_id, session_events)
        if result:
            results.append(result)

    # Sort by confidence score descending
    results.sort(key=lambda r: r["confidence_score"], reverse=True)

    # Print summary
    print_summary(results)

    # Optionally write results to CSV
    output_path = args.output
    if not output_path:
        output_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
        os.makedirs(output_dir, exist_ok=True)
        output_path = os.path.join(output_dir, "analysis_results.csv")

    if results:
        fieldnames = list(results[0].keys())
        with open(output_path, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(results)
        print(f"\nResults written to: {output_path}")


if __name__ == "__main__":
    main()
