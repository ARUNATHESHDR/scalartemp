"""Tests for IncidentFingerprinter."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from engine.incident_fingerprinter import IncidentFingerprinter


def test_deploy_to_D():
    ev = {"kind": "deploy", "service": "svc", "ts": "2026-01-01T00:00:00Z"}
    assert IncidentFingerprinter.event_to_code(ev) == "D"


def test_error_log_to_E():
    ev = {"kind": "log", "service": "svc", "ts": "2026-01-01T00:00:00Z", "level": "error", "msg": "x"}
    assert IncidentFingerprinter.event_to_code(ev) == "E"


def test_warn_log_to_W():
    ev = {"kind": "log", "service": "svc", "ts": "2026-01-01T00:00:00Z", "level": "warn", "msg": "x"}
    assert IncidentFingerprinter.event_to_code(ev) == "W"


def test_high_latency_metric_to_M():
    ev = {"kind": "metric", "service": "svc", "ts": "2026-01-01T00:00:00Z",
          "name": "latency_p99_ms", "value": 4820}
    assert IncidentFingerprinter.event_to_code(ev) == "M"


def test_low_latency_metric_to_m():
    ev = {"kind": "metric", "service": "svc", "ts": "2026-01-01T00:00:00Z",
          "name": "latency_p99_ms", "value": 50}
    assert IncidentFingerprinter.event_to_code(ev) == "m"


def test_remediation_resolved_to_R():
    ev = {"kind": "remediation", "incident_id": "INC-001", "ts": "2026-01-01T00:00:00Z",
          "action": "rollback", "target": "svc", "outcome": "resolved"}
    assert IncidentFingerprinter.event_to_code(ev) == "R"


def test_fingerprint_sequence():
    events = [
        {"kind": "deploy", "service": "svc", "ts": "2026-01-01T00:01:00Z", "_index": 0},
        {"kind": "metric", "service": "svc", "ts": "2026-01-01T00:02:00Z", "_index": 1,
         "name": "latency_p99_ms", "value": 5000},
        {"kind": "log", "service": "svc", "ts": "2026-01-01T00:03:00Z", "_index": 2,
         "level": "error", "msg": "timeout"},
        {"kind": "remediation", "incident_id": "INC-001", "ts": "2026-01-01T00:04:00Z", "_index": 3,
         "action": "rollback", "target": "svc", "outcome": "resolved"},
    ]
    fp = IncidentFingerprinter.fingerprint(events)
    assert fp == "DMER"


def test_fingerprint_topology_invariant():
    """Same behavioral pattern produces same fingerprint regardless of service name."""
    events_a = [
        {"kind": "deploy", "service": "payments-svc", "ts": "2026-01-01T00:01:00Z", "_index": 0},
        {"kind": "metric", "service": "payments-svc", "ts": "2026-01-01T00:02:00Z", "_index": 1,
         "name": "latency_p99_ms", "value": 5000},
    ]
    events_b = [
        {"kind": "deploy", "service": "billing-svc", "ts": "2026-01-01T00:01:00Z", "_index": 0},
        {"kind": "metric", "service": "billing-svc", "ts": "2026-01-01T00:02:00Z", "_index": 1,
         "name": "latency_p99_ms", "value": 5000},
    ]
    assert IncidentFingerprinter.fingerprint(events_a) == IncidentFingerprinter.fingerprint(events_b)


def test_empty_events_returns_empty():
    assert IncidentFingerprinter.fingerprint([]) == ""


def test_similarity_identical():
    assert IncidentFingerprinter.similarity("DMER", "DMER") == 1.0


def test_similarity_one_edit():
    sim = IncidentFingerprinter.similarity("DMER", "DMEER")
    assert sim > 0.7


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
