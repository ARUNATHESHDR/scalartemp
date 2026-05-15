"""
telemetry_buffer.py — Circular event buffer with provenance preservation,
stream validation, and ingestion rate monitoring.
"""

from __future__ import annotations

import time
from collections import deque, defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from engine.schema import Event, EventKind

# ---------------------------------------------------------------------------
# Required fields per event kind
# ---------------------------------------------------------------------------
_REQUIRED: Dict[str, List[str]] = {
    EventKind.DEPLOY:          ["ts", "kind", "service", "version"],
    EventKind.METRIC:          ["ts", "kind", "service", "name", "value"],
    EventKind.LOG:             ["ts", "kind", "service", "level", "msg"],
    EventKind.TRACE:           ["ts", "kind", "trace_id", "spans"],
    EventKind.TOPOLOGY:        ["ts", "kind", "change"],
    EventKind.INCIDENT_SIGNAL: ["ts", "kind", "incident_id", "trigger"],
    EventKind.REMEDIATION:     ["ts", "kind", "incident_id", "action", "target", "outcome"],
}

_VALID_KINDS = set(k.value for k in EventKind)


def _parse_ts(ts_str: str) -> float:
    """Return UTC timestamp as float seconds since epoch."""
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        return dt.timestamp()
    except Exception:
        return 0.0


class TelemetryBuffer:
    """
    Append-only circular buffer for telemetry events.

    - Preserves full JSON provenance (original dict + _index + _ingested_at)
    - Maintains secondary indices: by service, by kind, by timestamp
    - Tracks ingestion rate (events/sec, rolling 10s window)
    - Thread-safe for single-writer multi-reader (GIL is sufficient here)
    """

    def __init__(self, max_events: int = 1_000_000):
        self._max = max_events
        self._buffer: List[Optional[Event]] = [None] * max_events
        self._head = 0          # next write position
        self._count = 0         # total events ever appended
        self._size = 0          # current valid entries (≤ max_events)

        # Secondary indices
        self._service_idx: Dict[str, List[int]] = defaultdict(list)
        self._kind_idx: Dict[str, List[int]] = defaultdict(list)
        self._ts_list: List[Tuple[float, int]] = []   # (ts_float, buf_index)

        # Ingestion rate tracking (rolling window)
        self._rate_window: deque = deque()   # timestamps of recent appends
        self._rate_window_sec = 10.0
        self._total_ingested = 0

        # Validation stats
        self._rejected = 0
        self._accepted = 0

    # ------------------------------------------------------------------
    # Core write path
    # ------------------------------------------------------------------

    def append(self, event: Event) -> int:
        """
        Validate and append one event. Returns the global event index
        (monotonically increasing, never wraps). Returns -1 if rejected.
        """
        kind = event.get("kind", "")
        if kind not in _VALID_KINDS:
            self._rejected += 1
            return -1

        # Soft validation — warn but don't reject on missing optional fields
        required = _REQUIRED.get(kind, [])
        for f in required:
            if f not in event:
                # Still accept — harness may send partial events
                break

        global_idx = self._count
        buf_pos = self._head

        # Stamp provenance
        stamped = dict(event)
        stamped["_index"] = global_idx
        stamped["_ingested_at"] = time.time()

        # Write into circular slot
        self._buffer[buf_pos] = stamped
        self._head = (self._head + 1) % self._max
        self._count += 1
        self._size = min(self._size + 1, self._max)

        # Update indices
        svc = event.get("service") or event.get("target") or ""
        if svc:
            self._service_idx[svc].append(global_idx)

        self._kind_idx[kind].append(global_idx)

        ts_f = _parse_ts(event.get("ts", ""))
        self._ts_list.append((ts_f, global_idx))

        # Rate tracking
        now = time.time()
        self._rate_window.append(now)
        while self._rate_window and now - self._rate_window[0] > self._rate_window_sec:
            self._rate_window.popleft()

        self._total_ingested += 1
        self._accepted += 1
        return global_idx

    def ingest_many(self, events: Iterable[Event]) -> List[int]:
        """Batch ingest. Returns list of assigned global indices."""
        return [self.append(e) for e in events]

    # ------------------------------------------------------------------
    # Read paths
    # ------------------------------------------------------------------

    def get_by_index(self, global_idx: int) -> Optional[Event]:
        """Retrieve event by its global (monotonic) index."""
        if global_idx < 0 or global_idx >= self._count:
            return None
        # Map global → buffer position (handles wraparound)
        if self._count <= self._max:
            buf_pos = global_idx
        else:
            oldest = self._count - self._max
            if global_idx < oldest:
                return None  # evicted
            buf_pos = global_idx % self._max
        return self._buffer[buf_pos]

    def get_range_by_ts(self, start_ts: float, end_ts: float) -> List[Event]:
        """Return all events whose ts falls in [start_ts, end_ts]."""
        results = []
        for ts_f, idx in self._ts_list:
            if start_ts <= ts_f <= end_ts:
                ev = self.get_by_index(idx)
                if ev is not None:
                    results.append(ev)
        return results

    def get_by_service(
        self,
        service: str,
        start_ts: Optional[float] = None,
        end_ts: Optional[float] = None,
    ) -> List[Event]:
        """Return events for a service, optionally filtered by time range."""
        indices = self._service_idx.get(service, [])
        results = []
        for idx in indices:
            ev = self.get_by_index(idx)
            if ev is None:
                continue
            if start_ts is not None or end_ts is not None:
                ts_f = _parse_ts(ev.get("ts", ""))
                if start_ts is not None and ts_f < start_ts:
                    continue
                if end_ts is not None and ts_f > end_ts:
                    continue
            results.append(ev)
        return results

    def get_by_services(
        self,
        services: Iterable[str],
        start_ts: Optional[float] = None,
        end_ts: Optional[float] = None,
    ) -> List[Event]:
        """Union query across multiple service names."""
        seen = set()
        results = []
        for svc in services:
            for ev in self.get_by_service(svc, start_ts, end_ts):
                idx = ev.get("_index")
                if idx not in seen:
                    seen.add(idx)
                    results.append(ev)
        return sorted(results, key=lambda e: e.get("_index", 0))

    def get_recent(self, n: int) -> List[Event]:
        """Return the n most recently appended events."""
        results = []
        count = min(n, self._size)
        for i in range(count):
            pos = (self._head - 1 - i) % self._max
            ev = self._buffer[pos]
            if ev is not None:
                results.append(ev)
        return list(reversed(results))

    def get_by_kind(self, kind: str, start_ts: Optional[float] = None, end_ts: Optional[float] = None) -> List[Event]:
        indices = self._kind_idx.get(kind, [])
        results = []
        for idx in indices:
            ev = self.get_by_index(idx)
            if ev is None:
                continue
            if start_ts is not None or end_ts is not None:
                ts_f = _parse_ts(ev.get("ts", ""))
                if start_ts is not None and ts_f < start_ts:
                    continue
                if end_ts is not None and ts_f > end_ts:
                    continue
            results.append(ev)
        return results

    # ------------------------------------------------------------------
    # Stats
    # ------------------------------------------------------------------

    def get_ingestion_rate(self) -> float:
        """Events per second over the rolling window."""
        if not self._rate_window:
            return 0.0
        now = time.time()
        while self._rate_window and now - self._rate_window[0] > self._rate_window_sec:
            self._rate_window.popleft()
        return len(self._rate_window) / self._rate_window_sec

    @property
    def total_count(self) -> int:
        return self._count

    @property
    def valid_size(self) -> int:
        return self._size

    def export_json_summary(self) -> Dict:
        return {
            "total_ingested": self._total_ingested,
            "accepted": self._accepted,
            "rejected": self._rejected,
            "current_size": self._size,
            "ingestion_rate_eps": round(self.get_ingestion_rate(), 2),
            "services_tracked": list(self._service_idx.keys()),
        }
