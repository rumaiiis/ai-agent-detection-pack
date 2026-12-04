"""Tests for timing analysis and synthetic data generation."""

import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "analysis"))

from analyse_command_timing import (
    compute_burstiness,
    compute_coefficient_of_variation,
    compute_inter_command_intervals,
    estimate_process_tree_depth,
    parse_timestamp,
)
from generate_synthetic_data import (
    generate_agent_session,
    generate_human_session,
    generate_session_id,
)


class TestParseTimestamp:
    def test_with_millis(self):
        dt = parse_timestamp("2024-03-15T10:30:45.123Z")
        assert dt.year == 2024
        assert dt.month == 3
        assert dt.second == 45

    def test_without_millis(self):
        dt = parse_timestamp("2024-03-15T10:30:45Z")
        assert dt.minute == 30

    def test_invalid_raises(self):
        with pytest.raises(ValueError):
            parse_timestamp("not-a-timestamp")


class TestInterCommandIntervals:
    def test_single_timestamp(self):
        assert compute_inter_command_intervals([datetime.now()]) == []

    def test_two_timestamps(self):
        t1 = datetime(2024, 1, 1, 12, 0, 0)
        t2 = datetime(2024, 1, 1, 12, 0, 1)
        intervals = compute_inter_command_intervals([t1, t2])
        assert len(intervals) == 1
        assert intervals[0] == pytest.approx(1000.0)

    def test_multiple_timestamps(self):
        base = datetime(2024, 1, 1, 12, 0, 0)
        timestamps = [base + timedelta(seconds=i) for i in range(5)]
        intervals = compute_inter_command_intervals(timestamps)
        assert len(intervals) == 4
        assert all(i == pytest.approx(1000.0) for i in intervals)


class TestBurstiness:
    def test_empty(self):
        assert compute_burstiness([]) == 0.0

    def test_single(self):
        assert compute_burstiness([100.0]) == 0.0

    def test_periodic_negative(self):
        intervals = [500.0] * 20
        b = compute_burstiness(intervals)
        assert b <= 0.0

    def test_variable_higher(self):
        periodic = [500.0] * 20
        variable = [100.0, 5000.0, 200.0, 8000.0, 300.0, 6000.0]
        assert compute_burstiness(variable) > compute_burstiness(periodic)


class TestCoefficientOfVariation:
    def test_empty(self):
        assert compute_coefficient_of_variation([]) == 0.0

    def test_constant_zero_cv(self):
        assert compute_coefficient_of_variation([500.0] * 20) == pytest.approx(0.0)


class TestProcessTreeDepth:
    def test_flat(self):
        events = [
            {"ProcessId": "100", "ParentProcessId": "1"},
            {"ProcessId": "200", "ParentProcessId": "1"},
        ]
        assert estimate_process_tree_depth(events) == 1

    def test_nested(self):
        events = [
            {"ProcessId": "100", "ParentProcessId": "1"},
            {"ProcessId": "200", "ParentProcessId": "100"},
            {"ProcessId": "300", "ParentProcessId": "200"},
        ]
        assert estimate_process_tree_depth(events) == 3


class TestSyntheticDataGeneration:
    def test_session_id_format(self):
        sid = generate_session_id()
        assert len(sid) == 8

    def test_agent_session_fast_intervals(self):
        base = datetime(2024, 6, 1, 10, 0, 0)
        events = generate_agent_session(base, "sess01", "ws01", "admin", 1000)
        assert len(events) >= 10
        assert all(e["SessionType"] == "agent" for e in events)

    def test_human_session_has_events(self):
        base = datetime(2024, 6, 1, 10, 0, 0)
        events = generate_human_session(base, "sess02", "ws01", "analyst", 2000)
        assert len(events) >= 3
        assert all(e["SessionType"] == "human" for e in events)

    def test_agent_faster_than_human(self):
        base = datetime(2024, 6, 1, 10, 0, 0)
        agent_events = generate_agent_session(base, "a1", "ws01", "u1", 100)
        human_events = generate_human_session(base, "h1", "ws01", "u2", 200)

        def total_duration(events):
            ts = [parse_timestamp(e["Timestamp"]) for e in events]
            return (max(ts) - min(ts)).total_seconds()

        assert total_duration(agent_events) < total_duration(human_events)
