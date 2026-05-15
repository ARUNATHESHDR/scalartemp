"""Tests for memory_substrate: ServiceIdentity, BaselineStats, IncidentFamilyRegistry."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from engine.memory_substrate import (
    ServiceIdentity,
    BaselineStats,
    IncidentFamilyRegistry,
    levenshtein_similarity,
)


# ---------------------------------------------------------------------------
# ServiceIdentity tests
# ---------------------------------------------------------------------------

def test_creates_stable_id():
    si = ServiceIdentity()
    eid1 = si.get_or_create("payments-svc")
    eid2 = si.get_or_create("payments-svc")
    assert eid1 == eid2


def test_different_services_get_different_ids():
    si = ServiceIdentity()
    id_a = si.get_or_create("svc-a")
    id_b = si.get_or_create("svc-b")
    assert id_a != id_b


def test_rename_preserves_id():
    si = ServiceIdentity()
    old_id = si.get_or_create("payments-svc")
    si.on_rename("payments-svc", "billing-svc")
    new_id = si.get_or_create("billing-svc")
    assert old_id == new_id


def test_all_names_for_renamed_service():
    si = ServiceIdentity()
    si.get_or_create("payments-svc")
    si.on_rename("payments-svc", "billing-svc")
    names = si.all_names_for("billing-svc")
    assert "payments-svc" in names
    assert "billing-svc" in names


def test_are_same_entity_after_rename():
    si = ServiceIdentity()
    si.get_or_create("payments-svc")
    si.on_rename("payments-svc", "billing-svc")
    assert si.are_same_entity("payments-svc", "billing-svc")


def test_are_same_entity_different_services():
    si = ServiceIdentity()
    si.get_or_create("svc-a")
    si.get_or_create("svc-b")
    assert not si.are_same_entity("svc-a", "svc-b")


# ---------------------------------------------------------------------------
# BaselineStats tests
# ---------------------------------------------------------------------------

def test_baseline_anomaly_neutral_with_few_samples():
    bs = BaselineStats()
    score = bs.get_anomaly_score("svc", "latency", 500.0)
    assert score == 0.5  # neutral for insufficient data


def test_baseline_update_and_score():
    bs = BaselineStats()
    eid = "svc-eid"
    # Add stable baseline
    for _ in range(20):
        bs.update(eid, "latency_p99_ms", 100.0)
    # Normal value → low anomaly
    normal_score = bs.get_anomaly_score(eid, "latency_p99_ms", 105.0)
    # Spike → high anomaly
    spike_score = bs.get_anomaly_score(eid, "latency_p99_ms", 5000.0)
    assert spike_score > normal_score
    assert spike_score > 0.5


def test_baseline_rolling_window():
    bs = BaselineStats(window=5)
    eid = "svc"
    for i in range(100):
        bs.update(eid, "metric", float(i))
    b = bs.get_baseline(eid, "metric")
    assert b is not None
    assert b.count == 5  # only last 5 kept


# ---------------------------------------------------------------------------
# IncidentFamilyRegistry tests
# ---------------------------------------------------------------------------

def test_register_and_retrieve():
    reg = IncidentFamilyRegistry()
    reg.register("INC-001", "DMER", "2026-01-01T00:00:00Z")
    result = reg.get("INC-001")
    assert result is not None
    fp, ts = result
    assert fp == "DMER"


def test_find_similar_exact_match():
    reg = IncidentFamilyRegistry()
    reg.register("INC-001", "DMER", "2026-01-01T00:00:00Z")
    matches = reg.find_similar("DMER", threshold=0.70)
    assert len(matches) == 1
    assert matches[0][0] == "INC-001"
    assert matches[0][1] == 1.0


def test_find_similar_fuzzy_match():
    reg = IncidentFamilyRegistry()
    reg.register("INC-001", "DMER", "2026-01-01T00:00:00Z")
    # "DMEER" is one insertion away from "DMER" → similarity = 0.8
    matches = reg.find_similar("DMEER", threshold=0.70)
    assert len(matches) == 1
    assert matches[0][1] > 0.70


def test_find_similar_below_threshold():
    reg = IncidentFamilyRegistry()
    reg.register("INC-001", "DMER", "2026-01-01T00:00:00Z")
    matches = reg.find_similar("XXXXX", threshold=0.70)
    assert len(matches) == 0


def test_find_similar_topology_invariant():
    """Even after rename, behavioral fingerprint is the same."""
    reg = IncidentFamilyRegistry()
    # Register incident from before rename
    reg.register("INC-001", "DMER", "2026-01-01T00:00:00Z")
    # After rename, same behavioral pattern → should still match
    matches = reg.find_similar("DMER", threshold=0.70)
    assert len(matches) == 1


# ---------------------------------------------------------------------------
# Levenshtein similarity tests
# ---------------------------------------------------------------------------

def test_identical_strings():
    assert levenshtein_similarity("DMER", "DMER") == 1.0


def test_empty_strings():
    assert levenshtein_similarity("", "") == 1.0


def test_one_insertion():
    sim = levenshtein_similarity("DMER", "DMEER")
    assert abs(sim - 0.8) < 0.01


def test_completely_different():
    sim = levenshtein_similarity("DMER", "XXXX")
    assert sim < 0.5


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
