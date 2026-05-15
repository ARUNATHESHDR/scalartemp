"""Tests for TelemetryBuffer."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import time
import pytest
from engine.telemetry_buffer import TelemetryBuffer


def make_event(kind="metric", service="svc-a", ts="2026-05-10T14:00:00Z", **kwargs):
    ev = {"ts": ts, "kind": kind, "service": service}
    ev.update(kwargs)
    if kind == "metric":
        ev.setdefault("name", "latency_p99_ms")
        ev.setdefault("value", 100)
    if kind == "deploy":
        ev.setdefault("version", "v1.0.0")
    if kind == "log":
        ev.setdefault("level", "error")
        ev.setdefault("msg", "test error")
    return ev


def test_append_returns_monotonic_index():
    buf = TelemetryBuffer()
    e1 = make_event()
    e2 = make_event()
    idx1 = buf.append(e1)
    idx2 = buf.append(e2)
    assert idx1 == 0
    assert idx2 == 1


def test_invalid_kind_rejected():
    buf = TelemetryBuffer()
    idx = buf.append({"ts": "2026-01-01T00:00:00Z", "kind": "unknown_garbage"})
    assert idx == -1
    assert buf.total_count == 0


def test_get_by_index():
    buf = TelemetryBuffer()
    ev = make_event(service="payments")
    idx = buf.append(ev)
    retrieved = buf.get_by_index(idx)
    assert retrieved is not None
    assert retrieved["service"] == "payments"
    assert retrieved["_index"] == idx


def test_get_by_service():
    buf = TelemetryBuffer()
    buf.append(make_event(service="svc-a", ts="2026-05-10T14:00:00Z"))
    buf.append(make_event(service="svc-b", ts="2026-05-10T14:00:01Z"))
    buf.append(make_event(service="svc-a", ts="2026-05-10T14:00:02Z"))

    svc_a = buf.get_by_service("svc-a")
    assert len(svc_a) == 2
    assert all(e["service"] == "svc-a" for e in svc_a)


def test_circular_buffer_wraps():
    buf = TelemetryBuffer(max_events=3)
    for i in range(5):
        buf.append(make_event(ts=f"2026-05-10T14:0{i}:00Z"))
    assert buf.total_count == 5
    assert buf.valid_size == 3  # only 3 slots


def test_ingestion_rate_tracking():
    buf = TelemetryBuffer()
    for i in range(100):
        buf.append(make_event())
    rate = buf.get_ingestion_rate()
    # Just check it returns a non-negative float
    assert rate >= 0


def test_get_range_by_ts():
    buf = TelemetryBuffer()
    buf.append(make_event(ts="2026-05-10T14:00:00Z"))
    buf.append(make_event(ts="2026-05-10T14:05:00Z"))
    buf.append(make_event(ts="2026-05-10T14:10:00Z"))

    from engine.telemetry_buffer import _parse_ts
    start = _parse_ts("2026-05-10T14:03:00Z")
    end = _parse_ts("2026-05-10T14:08:00Z")
    results = buf.get_range_by_ts(start, end)
    assert len(results) == 1
    assert results[0]["ts"] == "2026-05-10T14:05:00Z"


def test_provenance_stamped():
    buf = TelemetryBuffer()
    ev = make_event()
    idx = buf.append(ev)
    retrieved = buf.get_by_index(idx)
    assert "_index" in retrieved
    assert "_ingested_at" in retrieved


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
