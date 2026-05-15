"""
context_compiler.py — Adaptive Context Compilation.

Given an incident signal, reconstructs the full investigation context:
- Related events (anomaly-ranked)
- Causal chain (temporal, with evidence)
- Similar past incidents (topology-invariant)
- Suggested remediations (Bayesian confidence)
- Explain narrative
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Set, Tuple

from engine.schema import (
    CausalEdge,
    Context,
    Event,
    EventKind,
    IncidentMatch,
    IncidentSignal,
    Remediation,
)
from engine.telemetry_buffer import TelemetryBuffer, _parse_ts
from engine.causal_graph import CausalGraph
from engine.memory_substrate import BaselineStats, IncidentFamilyRegistry, ServiceIdentity
from engine.incident_fingerprinter import IncidentFingerprinter
from engine.remediation_store import RemediationStore
from engine.performance_monitor import ContextCache, EventIndex, PerformanceMonitor, Timer


# ---------------------------------------------------------------------------
# Anomaly Scorer
# ---------------------------------------------------------------------------

class AnomalyScorer:
    """Compute per-event anomaly scores used for ranking."""

    # Fixed scores by event kind
    _KIND_SCORES = {
        EventKind.LOG.value:    None,   # depends on level
        EventKind.DEPLOY.value: 0.80,
        EventKind.TRACE.value:  0.60,
        EventKind.INCIDENT_SIGNAL.value: 1.00,
        EventKind.TOPOLOGY.value: 0.70,
        EventKind.REMEDIATION.value: 0.65,
    }

    def __init__(self, baseline: BaselineStats, identity: ServiceIdentity):
        self._baseline = baseline
        self._identity = identity

    def score(self, event: Event) -> float:
        kind = event.get("kind", "")

        if kind == EventKind.LOG.value:
            level = event.get("level", "").lower()
            if level == "error":
                return 0.95
            if level == "warn":
                return 0.65
            return 0.30

        if kind == EventKind.METRIC.value:
            svc = event.get("service", "")
            metric_name = event.get("name", "")
            val = event.get("value")
            if val is None:
                return 0.40
            svc_eid = self._identity.resolve(svc) if svc else svc
            return self._baseline.get_anomaly_score(svc_eid, metric_name, float(val))

        return self._KIND_SCORES.get(kind, 0.40)


# ---------------------------------------------------------------------------
# Context Compiler
# ---------------------------------------------------------------------------

class ContextCompiler:
    """
    Reconstructs investigation context from the memory substrate.

    Two modes:
    - fast: bounded 15-min window, cached, <2s p95
    - deep: wider search, more past incidents, <6s p95
    """

    # Reconstruction windows
    FAST_WINDOW_BEFORE_SEC = 900.0   # 15 min before
    FAST_WINDOW_AFTER_SEC  = 300.0   # 5 min after
    DEEP_WINDOW_BEFORE_SEC = 1800.0  # 30 min before
    DEEP_WINDOW_AFTER_SEC  = 600.0   # 10 min after

    MAX_RELATED_EVENTS = 50
    MAX_PAST_INCIDENTS_FAST = 50
    MAX_PAST_INCIDENTS_DEEP = 200

    def __init__(
        self,
        buffer: TelemetryBuffer,
        graph: CausalGraph,
        identity: ServiceIdentity,
        baseline: BaselineStats,
        family_registry: IncidentFamilyRegistry,
        remediation_store: RemediationStore,
    ):
        self._buffer = buffer
        self._graph = graph
        self._identity = identity
        self._baseline = baseline
        self._family_registry = family_registry
        self._remediation_store = remediation_store

        self._scorer = AnomalyScorer(baseline, identity)
        self._cache = ContextCache(max_size=10)
        self._perf = PerformanceMonitor()
        self._event_index = EventIndex()

    # ------------------------------------------------------------------
    # Main API
    # ------------------------------------------------------------------

    def reconstruct_context(
        self,
        signal: IncidentSignal,
        mode: str = "fast",
    ) -> Context:
        """Full context reconstruction for an incident signal."""
        # Check cache first
        cached = self._cache.get(signal.incident_id, mode)
        if cached is not None:
            return cached

        with Timer() as t:
            ctx = self._do_reconstruct(signal, mode)

        self._perf.track_latency(f"reconstruct_{mode}", t.elapsed_ms)
        self._cache.set(signal.incident_id, mode, ctx)
        return ctx

    # ------------------------------------------------------------------
    # Internal reconstruction
    # ------------------------------------------------------------------

    def _do_reconstruct(self, signal: IncidentSignal, mode: str) -> Context:
        incident_ts = _parse_ts(signal.ts)

        if mode == "deep":
            before = self.DEEP_WINDOW_BEFORE_SEC
            after = self.DEEP_WINDOW_AFTER_SEC
            max_past = self.MAX_PAST_INCIDENTS_DEEP
        else:
            before = self.FAST_WINDOW_BEFORE_SEC
            after = self.FAST_WINDOW_AFTER_SEC
            max_past = self.MAX_PAST_INCIDENTS_FAST

        window_start = incident_ts - before
        window_end = incident_ts + after

        # Determine affected service(s)
        trigger_service = signal.service or self._infer_service_from_trigger(signal.trigger)
        all_service_names = self._get_all_service_names(trigger_service)

        # 1. Gather related events
        related_events = self._gather_related_events(
            trigger_service, all_service_names, window_start, window_end, mode
        )

        # 2. Score and rank by anomaly
        scored = [(ev, self._scorer.score(ev)) for ev in related_events]
        scored.sort(key=lambda x: x[1], reverse=True)
        ranked_events = [ev for ev, _ in scored[:self.MAX_RELATED_EVENTS]]

        # Stamp anomaly score into event copy
        for ev, score in scored[:self.MAX_RELATED_EVENTS]:
            ev["_anomaly_score"] = round(score, 4)

        # 3. Extract causal chain
        event_indices: Set[int] = {ev.get("_index", -1) for ev in ranked_events if ev.get("_index", -1) >= 0}
        causal_edges = self._extract_causal_chain(event_indices, min_confidence=0.3)

        # 4. Find similar past incidents (topology-invariant)
        similar = self._find_similar_incidents(signal, ranked_events, max_past)

        # 5. Suggest remediations
        remediations = self._suggest_remediations(trigger_service, all_service_names)

        # 6. Compute overall confidence
        confidence = self._compute_confidence(ranked_events, causal_edges, similar)

        # 7. Generate explain narrative
        explain = self._generate_explain(
            signal, ranked_events, causal_edges, similar, remediations, confidence
        )

        return Context(
            related_events=ranked_events,
            causal_chain=causal_edges,
            similar_past_incidents=similar,
            suggested_remediations=remediations,
            confidence=confidence,
            explain=explain,
        )

    # ------------------------------------------------------------------
    # Step implementations
    # ------------------------------------------------------------------

    def _gather_related_events(
        self,
        primary_service: str,
        all_service_names: List[str],
        window_start: float,
        window_end: float,
        mode: str,
    ) -> List[Event]:
        """Gather events from the window for all known names of the service.

        Strategy (applies in BOTH fast and deep modes):
          1. Events from the trigger service (all historical names)
          2. Topology events (renames, dependency shifts)
          3. High-signal events in the window regardless of service
             (deploys, incident_signals, error logs, high-anomaly metrics)
          4. Events from causally-connected services (graph traversal)
          5. Events from services mentioned in log messages
        """
        seen_indices: Set[int] = set()
        results = []

        def _add(ev: Event):
            idx = ev.get("_index", -1)
            if idx not in seen_indices:
                seen_indices.add(idx)
                results.append(ev)

        # 1. Query by all historical names of the trigger service
        for name in all_service_names:
            for ev in self._buffer.get_by_service(name, window_start, window_end):
                _add(ev)

        # 2. Grab topology events in window (renames, dependency shifts)
        for ev in self._buffer.get_by_kind(EventKind.TOPOLOGY.value, window_start, window_end):
            _add(ev)

        # 3. High-signal events across ALL services in the window
        #    Deploys and incident_signals are always relevant context
        for kind in (EventKind.DEPLOY.value, EventKind.INCIDENT_SIGNAL.value):
            for ev in self._buffer.get_by_kind(kind, window_start, window_end):
                _add(ev)

        # Also include all error logs in the window (cross-service errors)
        for ev in self._buffer.get_by_kind(EventKind.LOG.value, window_start, window_end):
            if ev.get("level", "").lower() == "error":
                _add(ev)

        # 4. Discover services mentioned in log messages
        mentioned_services: Set[str] = set()
        for ev in results:
            if ev.get("kind") == EventKind.LOG.value:
                msg = ev.get("msg", "")
                # Extract service names mentioned in messages
                for svc_name in self._buffer._service_idx.keys():
                    if svc_name in msg:
                        mentioned_services.add(svc_name)
            # Also look at trace spans for connected services
            if ev.get("kind") == EventKind.TRACE.value:
                for span in ev.get("spans", []):
                    svc = span.get("svc", "")
                    if svc:
                        mentioned_services.add(svc)

        # Resolve all mentioned services to include their aliases
        expanded_services: Set[str] = set()
        for svc in mentioned_services:
            for name in self._identity.all_names_for(svc):
                expanded_services.add(name)

        # Fetch events from mentioned/connected services
        for svc in expanded_services:
            if svc in all_service_names:
                continue
            for ev in self._buffer.get_by_service(svc, window_start, window_end):
                _add(ev)

        # 5. Include events from causally-connected services (graph traversal)
        extra_services = self._find_correlated_services(seen_indices)
        for svc in extra_services:
            if svc in all_service_names or svc in expanded_services:
                continue
            for ev in self._buffer.get_by_service(svc, window_start, window_end):
                _add(ev)

        # In deep mode, also traverse causal chains forward/backward
        if mode == "deep":
            chain_indices: Set[int] = set()
            for idx in list(seen_indices):
                for edge in self._graph.get_edges_from(idx):
                    chain_indices.add(edge.effect_idx)
                for edge in self._graph.get_edges_to(idx):
                    chain_indices.add(edge.cause_idx)
            for idx in chain_indices:
                ev = self._buffer.get_by_index(idx)
                if ev is not None:
                    _add(ev)

        # Sort by timestamp
        results.sort(key=lambda e: (e.get("ts", ""), e.get("_index", 0)))
        return results

    def _find_correlated_services(self, event_indices: Set[int]) -> List[str]:
        """Find services that have correlation edges into this event set."""
        correlated = set()
        for idx in event_indices:
            for edge in self._graph.get_edges_to(idx):
                if edge.edge_type == "correlation":
                    cause_ev = self._buffer.get_by_index(edge.cause_idx)
                    if cause_ev:
                        svc = cause_ev.get("service", "")
                        if svc:
                            correlated.add(svc)
        return list(correlated)

    def _extract_causal_chain(
        self,
        event_indices: Set[int],
        min_confidence: float = 0.3,
    ) -> List[CausalEdge]:
        """Extract and sort causal edges within the event window."""
        edges = self._graph.get_edges_in_window(event_indices, min_confidence)
        return self._graph.topological_sort(edges)

    @staticmethod
    def _subsequence_similarity(short: str, long: str) -> float:
        """Check if short is a subsequence of long. Returns fraction of short matched."""
        if not short:
            return 0.0
        j = 0
        for ch in long:
            if j < len(short) and ch == short[j]:
                j += 1
        return j / len(short)

    def _find_similar_incidents(
        self,
        signal: IncidentSignal,
        related_events: List[Event],
        max_past: int,
    ) -> List[IncidentMatch]:
        """
        Find topology-invariant similar past incidents.
        Generates a fingerprint from current events and fuzzy-matches stored ones.

        Uses combined scoring: Levenshtein similarity + subsequence bonus.
        This handles cases where one fingerprint is a subset of another
        (e.g., DMEI is contained in DEMTCI).
        """
        current_fp = IncidentFingerprinter.fingerprint(related_events)
        if not current_fp:
            return []

        # Get raw Levenshtein matches with a low threshold
        matches_raw = self._family_registry.find_similar(
            current_fp,
            threshold=0.35,  # low threshold to catch cross-rename candidates
            top_k=20,
        )

        result = []
        for past_id, lev_sim, past_fp in matches_raw:
            if past_id == signal.incident_id:
                continue  # skip self

            # Boost similarity using subsequence matching
            # If the shorter fingerprint is a subsequence of the longer one,
            # the behavioral pattern is likely the same (just with extra noise)
            short, long_ = (past_fp, current_fp) if len(past_fp) <= len(current_fp) else (current_fp, past_fp)
            subseq_sim = self._subsequence_similarity(short, long_)

            # Combined score: weighted average of Levenshtein and subsequence
            combined_sim = max(lev_sim, subseq_sim * 0.95)

            if combined_sim < 0.50:
                continue  # still too low

            fp_desc_past = IncidentFingerprinter.describe(past_fp)
            fp_desc_cur = IncidentFingerprinter.describe(current_fp)
            result.append(IncidentMatch(
                past_incident_id=past_id,
                similarity=combined_sim,
                rationale=(
                    f"Behavioral fingerprint similarity {combined_sim:.0%}. "
                    f"Past: [{fp_desc_past}] vs Current: [{fp_desc_cur}]"
                ),
                past_fingerprint=past_fp,
                current_fingerprint=current_fp,
            ))

        result.sort(key=lambda m: m.similarity, reverse=True)
        return result[:5]

    def _suggest_remediations(
        self,
        primary_service: str,
        all_service_names: List[str],
    ) -> List[Remediation]:
        """Get remediation suggestions using Bayesian confidence."""
        return self._remediation_store.suggest_for_service(
            primary_service, all_service_names, k=5
        )

    def _compute_confidence(
        self,
        related_events: List[Event],
        causal_edges: List[CausalEdge],
        similar: List[IncidentMatch],
    ) -> float:
        """
        Overall confidence score [0, 1] for the reconstructed context.
        Combines:
        - Signal density (number of anomalous events)
        - Causal chain strength
        - Historical match strength
        """
        scores = []

        # Signal density: fraction of high-anomaly events
        if related_events:
            anomaly_scores = [ev.get("_anomaly_score", 0.5) for ev in related_events]
            avg_anomaly = sum(anomaly_scores) / len(anomaly_scores)
            scores.append(avg_anomaly)

        # Causal chain confidence
        if causal_edges:
            avg_edge_conf = sum(e.confidence for e in causal_edges) / len(causal_edges)
            scores.append(avg_edge_conf)

        # Historical match confidence
        if similar:
            best_sim = similar[0].similarity
            scores.append(best_sim * 0.8)  # discount slightly

        if not scores:
            return 0.50

        return min(1.0, sum(scores) / len(scores))

    def _generate_explain(
        self,
        signal: IncidentSignal,
        related_events: List[Event],
        causal_edges: List[CausalEdge],
        similar: List[IncidentMatch],
        remediations: List[Remediation],
        confidence: float,
    ) -> str:
        """Generate transparent, human-readable explanation narrative."""
        parts = []

        # Header
        parts.append(
            f"Incident {signal.incident_id} triggered by: {signal.trigger}."
        )

        # Related events summary
        if related_events:
            kinds = {}
            for ev in related_events:
                k = ev.get("kind", "unknown")
                kinds[k] = kinds.get(k, 0) + 1
            kind_summary = ", ".join(f"{v} {k}" for k, v in sorted(kinds.items()))
            top_ev = related_events[0]
            top_score = top_ev.get("_anomaly_score", 0)
            parts.append(
                f"Found {len(related_events)} related events ({kind_summary}). "
                f"Highest-anomaly signal: {top_ev.get('kind')} from {top_ev.get('service', 'unknown')} "
                f"at {top_ev.get('ts', '')} (anomaly={top_score:.2f})."
            )
        else:
            parts.append("No related events found in the reconstruction window.")

        # Causal chain
        if causal_edges:
            chain_parts = []
            for edge in causal_edges[:5]:  # top 5 edges
                chain_parts.append(
                    f"[{edge.edge_type}: {edge.evidence} (conf={edge.confidence:.2f})]"
                )
            parts.append(
                f"Causal chain ({len(causal_edges)} edges): " + " → ".join(chain_parts[:3]) +
                ("..." if len(causal_edges) > 3 else "") + "."
            )
        else:
            parts.append("No causal edges found within the reconstruction window.")

        # Similar past incidents
        if similar:
            best = similar[0]
            parts.append(
                f"Matched {len(similar)} similar past incident(s). "
                f"Best match: {best.past_incident_id} "
                f"(similarity={best.similarity:.0%}, {best.rationale})."
            )
        else:
            parts.append("No similar past incidents found (novel pattern or insufficient history).")

        # Remediations
        if remediations:
            top_r = remediations[0]
            parts.append(
                f"Top remediation: '{top_r.action}' on '{top_r.target}' "
                f"(confidence={top_r.confidence:.2f}, historical outcome: {top_r.historical_outcome}). "
                f"{len(remediations)} options available."
            )
        else:
            parts.append("No remediation history found for this service.")

        # Confidence
        parts.append(f"Overall reconstruction confidence: {confidence:.0%}.")

        return " ".join(parts)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _infer_service_from_trigger(self, trigger: str) -> str:
        """Extract service name from trigger string like 'alert:checkout-api/error-rate>5%'."""
        if not trigger:
            return ""
        # Format: alert:service-name/metric>threshold
        if ":" in trigger:
            parts = trigger.split(":", 1)[1]
            if "/" in parts:
                return parts.split("/")[0]
            return parts
        return trigger

    def _get_all_service_names(self, service: str) -> List[str]:
        """Return all names this service has ever had."""
        if not service:
            return []
        return self._identity.all_names_for(service)

    def get_performance_summary(self) -> Dict:
        return self._perf.summary()
