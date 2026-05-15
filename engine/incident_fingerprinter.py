"""
incident_fingerprinter.py — Behavioral event abstraction and fingerprinting.

Converts raw event sequences into topology-invariant fingerprint strings.
Uses Levenshtein similarity for fuzzy family matching.
"""

from __future__ import annotations

from typing import List, Optional

from engine.schema import Event, EventKind


# ---------------------------------------------------------------------------
# Event type → single character code
# ---------------------------------------------------------------------------

_KIND_CODE = {
    EventKind.DEPLOY.value:          "D",
    EventKind.METRIC.value:          "M",   # degradation (overridden below)
    EventKind.LOG.value:             "L",
    EventKind.TRACE.value:           "T",
    EventKind.INCIDENT_SIGNAL.value: "I",
    EventKind.REMEDIATION.value:     "R",
    EventKind.TOPOLOGY.value:        "C",
}

_METRIC_DEGRADATION_THRESHOLD = 1000  # ms latency, or generic high threshold


class IncidentFingerprinter:
    """
    Stateless fingerprint generator.

    Converts event sequences into abstract strings like "DMER" that
    capture behavioral shape independent of service names or metric values.
    """

    @staticmethod
    def event_to_code(event: Event) -> str:
        """Map a single event to a single-character behavioral code."""
        kind = event.get("kind", "")

        if kind == EventKind.METRIC.value:
            val = event.get("value")
            name = event.get("name", "").lower()
            if val is not None:
                # Context-aware degradation detection
                if "latency" in name or "duration" in name or "response_time" in name:
                    return "M" if float(val) > 500 else "m"
                if "error" in name or "failure" in name:
                    return "M" if float(val) > 0 else "m"
                if "throughput" in name or "rps" in name or "rate" in name:
                    return "M" if float(val) < 50 else "m"  # low throughput = degradation
                # Generic: high value = degradation signal
                return "M" if float(val) > _METRIC_DEGRADATION_THRESHOLD else "m"
            return "M"

        if kind == EventKind.LOG.value:
            level = event.get("level", "").lower()
            if level == "error":
                return "E"
            if level == "warn":
                return "W"
            return "L"

        if kind == EventKind.REMEDIATION.value:
            outcome = event.get("outcome", "")
            if outcome == "resolved":
                return "R"
            if outcome == "partial":
                return "P"
            if outcome == "failed":
                return "F"
            return "R"

        return _KIND_CODE.get(kind, "?")

    @staticmethod
    def fingerprint(events: List[Event]) -> str:
        """
        Generate a behavioral fingerprint string from an event sequence.
        Events should be in temporal order.
        Deduplicates consecutive identical codes to avoid inflation.
        """
        if not events:
            return ""

        # Sort by timestamp / buffer index
        sorted_events = sorted(
            events,
            key=lambda e: (e.get("ts", ""), e.get("_index", 0))
        )

        codes = []
        prev = None
        for ev in sorted_events:
            code = IncidentFingerprinter.event_to_code(ev)
            if code == "?" or code == "m":  # skip unknowns and metric improvements
                continue
            # Light deduplication: don't repeat the same code more than 3 times in a row
            if len(codes) >= 3 and all(c == code for c in codes[-3:]):
                continue
            codes.append(code)

        return "".join(codes)

    @staticmethod
    def similarity(fp1: str, fp2: str) -> float:
        """
        Compute Levenshtein similarity ratio [0, 1].
        Imported here for convenience; canonical implementation in memory_substrate.
        """
        from engine.memory_substrate import levenshtein_similarity
        return levenshtein_similarity(fp1, fp2)

    @staticmethod
    def describe(fingerprint: str) -> str:
        """Human-readable description of a fingerprint."""
        _desc = {
            "D": "deployment",
            "M": "metric-degradation",
            "m": "metric-improvement",
            "E": "error-log",
            "W": "warning-log",
            "L": "log-event",
            "T": "trace",
            "I": "incident-signal",
            "R": "remediation-resolved",
            "P": "remediation-partial",
            "F": "remediation-failed",
            "C": "topology-change",
        }
        parts = [_desc.get(c, c) for c in fingerprint]
        return " → ".join(parts) if parts else "(empty)"
