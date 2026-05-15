"""
End-to-end integration tests.

Directly tests the benchmark's canonical scenario:
  payments-svc deploy → latency spike → error → rename to billing-svc → incident
  Engine must: recall related events, build causal chain, match past incidents
  across the rename boundary, suggest rollback.
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import time
import pytest
from engine import Engine


# ---------------------------------------------------------------------------
# Canonical scenario from the problem statement
# ---------------------------------------------------------------------------

CANONICAL_EVENTS = [
    {"ts": "2026-05-10T14:21:30Z", "kind": "deploy",
     "service": "payments-svc", "version": "v2.14.0", "actor": "ci"},
    {"ts": "2026-05-10T14:22:01Z", "kind": "log",
     "service": "checkout-api", "level": "error",
     "msg": "timeout calling payments-svc", "trace_id": "abc123"},
    {"ts": "2026-05-10T14:22:01Z", "kind": "metric",
     "service": "payments-svc", "name": "latency_p99_ms", "value": 4820},
    {"ts": "2026-05-10T14:22:08Z", "kind": "trace",
     "trace_id": "abc123", "service": "checkout-api",
     "spans": [{"svc": "checkout-api", "dur_ms": 5012},
               {"svc": "payments-svc", "dur_ms": 4980}]},
    {"ts": "2026-05-10T14:30:00Z", "kind": "topology",
     "change": "rename", "from": "payments-svc", "to": "billing-svc"},
    {"ts": "2026-05-10T14:32:11Z", "kind": "incident_signal",
     "incident_id": "INC-714", "trigger": "alert:checkout-api/error-rate>5%"},
    {"ts": "2026-05-10T15:10:00Z", "kind": "remediation",
     "incident_id": "INC-714", "action": "rollback",
     "target": "billing-svc", "version": "v2.13.4", "outcome": "resolved"},
]

INCIDENT_SIGNAL = {
    "ts": "2026-05-10T14:32:11Z",
    "kind": "incident_signal",
    "incident_id": "INC-714",
    "trigger": "alert:checkout-api/error-rate>5%",
}


# ---------------------------------------------------------------------------
# Past incident for similar-incident matching across rename
# ---------------------------------------------------------------------------

PAST_INCIDENT_EVENTS = [
    # Older incident with same pattern BEFORE rename: payments-svc
    {"ts": "2026-05-08T10:00:00Z", "kind": "deploy",
     "service": "payments-svc", "version": "v2.12.0"},
    {"ts": "2026-05-08T10:00:30Z", "kind": "metric",
     "service": "payments-svc", "name": "latency_p99_ms", "value": 5000},
    {"ts": "2026-05-08T10:01:00Z", "kind": "log",
     "service": "payments-svc", "level": "error", "msg": "timeout"},
    {"ts": "2026-05-08T10:05:00Z", "kind": "incident_signal",
     "incident_id": "INC-700", "trigger": "alert:payments-svc/latency>2000"},
    {"ts": "2026-05-08T10:30:00Z", "kind": "remediation",
     "incident_id": "INC-700", "action": "rollback",
     "target": "payments-svc", "outcome": "resolved"},
]


def build_engine_with_history():
    engine = Engine()
    # Ingest past incident first
    engine.ingest(PAST_INCIDENT_EVENTS)
    # Then current scenario
    engine.ingest(CANONICAL_EVENTS)
    return engine


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_related_events_not_empty():
    engine = build_engine_with_history()
    ctx = engine.reconstruct_context(INCIDENT_SIGNAL, mode="fast")
    assert isinstance(ctx, dict)
    assert len(ctx["related_events"]) > 0


def test_related_events_include_deploy():
    engine = build_engine_with_history()
    ctx = engine.reconstruct_context(INCIDENT_SIGNAL, mode="fast")
    kinds = [ev.get("kind") for ev in ctx["related_events"]]
    assert "deploy" in kinds


def test_related_events_include_metric():
    engine = build_engine_with_history()
    ctx = engine.reconstruct_context(INCIDENT_SIGNAL, mode="fast")
    kinds = [ev.get("kind") for ev in ctx["related_events"]]
    assert "metric" in kinds


def test_causal_chain_not_empty():
    engine = build_engine_with_history()
    ctx = engine.reconstruct_context(INCIDENT_SIGNAL, mode="fast")
    assert len(ctx["causal_chain"]) > 0


def test_causal_chain_confidence_threshold():
    engine = build_engine_with_history()
    ctx = engine.reconstruct_context(INCIDENT_SIGNAL, mode="fast")
    for edge in ctx["causal_chain"]:
        assert edge["confidence"] >= 0.3
        assert edge["confidence"] <= 1.0


def test_causal_chain_has_evidence():
    engine = build_engine_with_history()
    ctx = engine.reconstruct_context(INCIDENT_SIGNAL, mode="fast")
    for edge in ctx["causal_chain"]:
        assert len(edge.get("evidence", "")) > 0


def test_causal_chain_temporal_ordering():
    """cause_idx must be < effect_idx — temporal ordering enforced."""
    engine = build_engine_with_history()
    ctx = engine.reconstruct_context(INCIDENT_SIGNAL, mode="fast")
    for edge in ctx["causal_chain"]:
        assert edge["cause_idx"] < edge["effect_idx"]


def test_similar_past_incidents_found():
    """THE CRITICAL TEST: must match past incident across rename boundary."""
    engine = build_engine_with_history()
    ctx = engine.reconstruct_context(INCIDENT_SIGNAL, mode="fast")
    similar = ctx["similar_past_incidents"]
    assert len(similar) > 0, "Must find similar past incidents"
    # Best match should have reasonable similarity
    best_sim = similar[0]["similarity"]
    assert best_sim >= 0.5, f"Best similarity {best_sim} too low"


def test_similar_incidents_topology_invariant():
    """INC-700 (payments-svc) should match despite rename to billing-svc."""
    engine = build_engine_with_history()
    ctx = engine.reconstruct_context(INCIDENT_SIGNAL, mode="fast")
    similar = ctx["similar_past_incidents"]
    past_ids = [m["past_incident_id"] for m in similar]
    assert "INC-700" in past_ids, \
        f"INC-700 should match across rename. Got: {past_ids}"


def test_suggested_remediations_not_empty():
    engine = build_engine_with_history()
    ctx = engine.reconstruct_context(INCIDENT_SIGNAL, mode="fast")
    assert len(ctx["suggested_remediations"]) > 0


def test_rollback_suggested():
    """Rollback should be in suggestions given past successful rollback."""
    engine = build_engine_with_history()
    ctx = engine.reconstruct_context(INCIDENT_SIGNAL, mode="fast")
    actions = [r["action"] for r in ctx["suggested_remediations"]]
    assert "rollback" in actions


def test_confidence_in_range():
    engine = build_engine_with_history()
    ctx = engine.reconstruct_context(INCIDENT_SIGNAL, mode="fast")
    assert 0.0 <= ctx["confidence"] <= 1.0


def test_explain_not_empty():
    engine = build_engine_with_history()
    ctx = engine.reconstruct_context(INCIDENT_SIGNAL, mode="fast")
    assert len(ctx["explain"]) > 50  # meaningful narrative


def test_explain_mentions_incident_id():
    engine = build_engine_with_history()
    ctx = engine.reconstruct_context(INCIDENT_SIGNAL, mode="fast")
    assert "INC-714" in ctx["explain"]


def test_fast_mode_latency():
    """Fast mode p95 should be well under 2000ms."""
    engine = build_engine_with_history()
    times = []
    for _ in range(5):
        start = time.perf_counter()
        engine.reconstruct_context(INCIDENT_SIGNAL, mode="fast")
        times.append((time.perf_counter() - start) * 1000)
    p95 = sorted(times)[int(len(times) * 0.95)]
    assert p95 < 2000, f"p95 latency {p95:.1f}ms exceeds 2000ms budget"


def test_deep_mode_works():
    engine = build_engine_with_history()
    ctx = engine.reconstruct_context(INCIDENT_SIGNAL, mode="deep")
    assert ctx is not None
    assert len(ctx["related_events"]) > 0


def test_output_schema_complete():
    """All required fields must be present in output."""
    engine = build_engine_with_history()
    ctx = engine.reconstruct_context(INCIDENT_SIGNAL, mode="fast")
    required_fields = [
        "related_events", "causal_chain", "similar_past_incidents",
        "suggested_remediations", "confidence", "explain"
    ]
    for field in required_fields:
        assert field in ctx, f"Missing required field: {field}"


def test_topology_rename_handled():
    """Engine should resolve billing-svc to payments-svc history."""
    engine = build_engine_with_history()
    # The rename event was ingested; billing-svc should resolve to payments-svc
    identity = engine._engine._engine._identity
    assert identity.are_same_entity("payments-svc", "billing-svc")


def test_ingest_large_batch():
    """Engine should handle large batch ingestion without errors."""
    engine = Engine()
    events = []
    for i in range(1000):
        events.append({
            "ts": f"2026-05-10T{14 + i // 3600:02d}:{(i % 3600) // 60:02d}:{i % 60:02d}Z",
            "kind": "metric",
            "service": "stress-svc",
            "name": "cpu_usage",
            "value": float(i % 100),
        })
    engine.ingest(events)
    assert engine._engine._engine._buffer.total_count == 1000


def test_multiple_incidents_separate_families():
    """Different incident patterns should be stored as separate families."""
    engine = Engine()

    # Pattern 1: Deploy → Error
    engine.ingest([
        {"ts": "2026-01-01T01:00:00Z", "kind": "deploy", "service": "svc-a", "version": "v1"},
        {"ts": "2026-01-01T01:00:10Z", "kind": "log", "service": "svc-a", "level": "error", "msg": "crash"},
        {"ts": "2026-01-01T01:01:00Z", "kind": "incident_signal", "incident_id": "INC-A1", "trigger": "svc-a"},
    ])

    # Pattern 2: Metric → Trace → Error
    engine.ingest([
        {"ts": "2026-01-01T02:00:00Z", "kind": "metric", "service": "svc-b",
         "name": "latency_p99_ms", "value": 9000},
        {"ts": "2026-01-01T02:00:05Z", "kind": "trace", "service": "svc-b",
         "trace_id": "t001", "spans": []},
        {"ts": "2026-01-01T02:00:10Z", "kind": "log", "service": "svc-b", "level": "error", "msg": "oom"},
        {"ts": "2026-01-01T02:01:00Z", "kind": "incident_signal", "incident_id": "INC-B1", "trigger": "svc-b"},
    ])

    reg = engine._engine._engine._family_registry
    assert reg.size >= 2


def test_learning_loop_improves_confidence():
    """More remediation outcomes → higher confidence."""
    engine = Engine()

    # Ingest initial events
    engine.ingest([
        {"ts": "2026-01-01T01:00:00Z", "kind": "deploy", "service": "svc", "version": "v1"},
        {"ts": "2026-01-01T01:01:00Z", "kind": "incident_signal", "incident_id": "INC-001", "trigger": "svc"},
        {"ts": "2026-01-01T01:05:00Z", "kind": "remediation", "incident_id": "INC-001",
         "action": "rollback", "target": "svc", "outcome": "resolved"},
    ])

    store = engine._engine._engine._remediation_store
    conf_1 = store.get_confidence("rollback", "svc")

    # Add more successful outcomes
    for i in range(9):
        engine.ingest([
            {"ts": f"2026-01-02T{i:02d}:00:00Z", "kind": "remediation",
             "incident_id": f"INC-10{i}", "action": "rollback",
             "target": "svc", "outcome": "resolved"},
        ])

    conf_10 = store.get_confidence("rollback", "svc")
    assert conf_10 > conf_1, f"Confidence should grow: {conf_1:.3f} → {conf_10:.3f}"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
