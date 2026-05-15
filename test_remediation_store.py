"""Tests for RemediationStore and Bayesian learning."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from engine.remediation_store import RemediationStore


def test_record_and_success_rate():
    store = RemediationStore()
    store.record("rollback", "payments-svc", "resolved")
    store.record("rollback", "payments-svc", "resolved")
    store.record("rollback", "payments-svc", "failed")
    rate = store.get_success_rate("rollback", "payments-svc")
    assert abs(rate - 2/3) < 0.01


def test_unknown_action_prior():
    store = RemediationStore()
    rate = store.get_success_rate("unknown_action", "unknown_svc")
    assert rate == 0.5  # prior


def test_bayesian_confidence_low_samples():
    store = RemediationStore()
    store.record("rollback", "svc", "resolved")
    conf = store.get_confidence("rollback", "svc")
    # 1 sample: confidence = 1.0 * (1/10) = 0.1
    assert abs(conf - 0.1) < 0.01


def test_bayesian_confidence_high_samples():
    store = RemediationStore()
    for _ in range(10):
        store.record("rollback", "svc", "resolved")
    conf = store.get_confidence("rollback", "svc")
    # 10 samples, all resolved: confidence = 1.0 * 1.0 = 1.0
    assert conf == 1.0


def test_bayesian_confidence_mixed():
    store = RemediationStore()
    for _ in range(8):
        store.record("rollback", "svc", "resolved")
    for _ in range(2):
        store.record("rollback", "svc", "failed")
    conf = store.get_confidence("rollback", "svc")
    # 10 samples, 8/10 = 0.8 success rate, multiplier = 1.0
    assert abs(conf - 0.8) < 0.01


def test_suggest_top_k_sorted_by_confidence():
    store = RemediationStore()
    for _ in range(10):
        store.record("rollback", "svc-a", "resolved")
    for _ in range(3):
        store.record("restart", "svc-b", "resolved")

    suggestions = store.suggest_top_k(k=5)
    assert len(suggestions) <= 5
    # Should be sorted by confidence descending
    confs = [s.confidence for s in suggestions]
    assert confs == sorted(confs, reverse=True)


def test_suggest_for_renamed_service():
    """Remediations should be retrievable under all historical names."""
    store = RemediationStore()
    for _ in range(10):
        store.record("rollback", "payments-svc", "resolved")

    # Query under new name with all_names containing old name
    suggestions = store.suggest_for_service(
        "billing-svc",
        all_names=["billing-svc", "payments-svc"],
        k=5,
    )
    targets = [s.target for s in suggestions]
    assert "payments-svc" in targets


def test_partial_outcome_counts():
    store = RemediationStore()
    store.record("restart", "svc", "partial")
    best = store.get_best_outcome("restart", "svc")
    assert best == "partial"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
