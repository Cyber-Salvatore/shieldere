"""
Tests for the Confidence Framework (Part 17 of the Intelligence Layer).
"""
from __future__ import annotations

import pytest

from webshield.core.confidence_framework import (
    ConfidenceFramework,
    ConfidenceLabel,
    EvidenceType,
    RelationshipType,
    confidence_from_evidence,
)
from webshield.core.differential_engine import DiffResult, DOMStructureDiff
from webshield.core.baseline_engine import BaselineComparison


# ---------------------------------------------------------------------------
# Basic scoring behaviour
# ---------------------------------------------------------------------------

class TestBasicScoring:
    def test_no_evidence_is_speculative(self):
        cf = ConfidenceFramework()
        score = cf.compute_confidence("unknown")
        assert score.value == 0.0
        assert score.label == ConfidenceLabel.SPECULATIVE

    def test_single_weak_evidence_scores_low(self):
        cf = ConfidenceFramework()
        cf.add_evidence("f1", EvidenceType.SIZE_ANOMALY, "size changed slightly", strength=0.3)
        score = cf.compute_confidence("f1")
        assert score.value < 0.5
        assert score.evidence_count == 1

    def test_strong_evidence_scores_high(self):
        cf = ConfidenceFramework()
        cf.add_evidence("f1", EvidenceType.EXEC_OUTPUT, "command output confirmed", strength=1.0,
                         source="manual", request_id="r1")
        cf.add_evidence("f1", EvidenceType.OUT_OF_BAND, "DNS callback received", strength=1.0,
                         source="manual", request_id="r2")
        score = cf.compute_confidence("f1")
        assert score.label in (ConfidenceLabel.HIGH, ConfidenceLabel.MEDIUM)
        assert score.value > 0.6

    def test_more_confirmations_increase_score_with_diminishing_returns(self):
        cf = ConfidenceFramework()
        cf.add_evidence("f1", EvidenceType.REFLECTION, "reflected once", strength=0.8, request_id="r1")
        score_one = cf.compute_confidence("f1").value

        cf2 = ConfidenceFramework()
        cf2.add_evidence("f2", EvidenceType.REFLECTION, "reflected #1", strength=0.8, request_id="r1")
        cf2.add_evidence("f2", EvidenceType.ERROR_MESSAGE, "error #1", strength=0.8, request_id="r2")
        cf2.add_evidence("f2", EvidenceType.TIMING_ANOMALY, "timing #1", strength=0.8, request_id="r3")
        score_three = cf2.compute_confidence("f2").value

        cf3 = ConfidenceFramework()
        for i in range(8):
            cf3.add_evidence("f3", EvidenceType.REFLECTION, f"reflected #{i}", strength=0.8,
                              request_id=f"r{i}")
        score_eight = cf3.compute_confidence("f3").value

        assert score_three > score_one
        # diminishing returns: going from 3 to 8 confirmations gains much
        # less than going from 1 to 3
        assert (score_eight - score_three) < (score_three - score_one)


# ---------------------------------------------------------------------------
# Evidence-type weighting
# ---------------------------------------------------------------------------

class TestEvidenceTypeWeighting:
    def test_exec_output_outweighs_size_anomaly(self):
        cf = ConfidenceFramework()
        cf.add_evidence("a", EvidenceType.EXEC_OUTPUT, "exec", strength=1.0)
        cf.add_evidence("b", EvidenceType.SIZE_ANOMALY, "size", strength=1.0)
        score_a = cf.compute_confidence("a")
        score_b = cf.compute_confidence("b")
        assert score_a.breakdown["evidence_quality"] > score_b.breakdown["evidence_quality"]


# ---------------------------------------------------------------------------
# Baseline / differential engine integration
# ---------------------------------------------------------------------------

class TestEngineIntegration:
    def test_add_evidence_from_diff_result(self):
        cf = ConfidenceFramework()
        diff = DiffResult(is_different=True, status_changed=True, is_structurally_different=True,
                           content_diff_score=0.7)
        added = cf.add_evidence_from_diff("f1", diff, request_id="r1")
        assert len(added) > 0
        score = cf.compute_confidence("f1")
        assert score.breakdown["baseline_agreement"] > 0.0
        assert score.value > 0.0

    def test_add_evidence_from_diff_with_dom_injection(self):
        cf = ConfidenceFramework()
        dom_diff = DOMStructureDiff(is_html=True, new_event_handlers=["onerror"], new_script_blocks=1)
        diff = DiffResult(is_different=True, is_structurally_different=True, dom_diff=dom_diff,
                           content_diff_score=0.6)
        added = cf.add_evidence_from_diff("f1", diff, request_id="r1")
        types = {e.type for e in added}
        assert EvidenceType.DOM_INJECTION_SIGNAL in types

    def test_add_evidence_from_diff_with_no_boost_adds_nothing(self):
        cf = ConfidenceFramework()
        diff = DiffResult()  # no anomalies
        added = cf.add_evidence_from_diff("f1", diff)
        assert added == []

    def test_add_evidence_from_baseline_comparison(self):
        cf = ConfidenceFramework()
        bc = BaselineComparison(is_timing_anomaly=True, is_structurally_different=True)
        added = cf.add_evidence_from_baseline("f1", bc, request_id="r1")
        assert len(added) >= 2
        score = cf.compute_confidence("f1")
        assert score.value > 0.0

    def test_add_evidence_from_baseline_no_anomaly_adds_nothing(self):
        cf = ConfidenceFramework()
        bc = BaselineComparison()  # nothing anomalous
        added = cf.add_evidence_from_baseline("f1", bc)
        assert added == []


# ---------------------------------------------------------------------------
# Relationships: corroboration & contradiction
# ---------------------------------------------------------------------------

class TestRelationships:
    def test_independent_distinct_evidence_auto_corroborates(self):
        cf = ConfidenceFramework()
        cf.add_evidence("f1", EvidenceType.REFLECTION, "r1", strength=0.8, request_id="req-a")
        cf.add_evidence("f1", EvidenceType.ERROR_MESSAGE, "r2", strength=0.8, request_id="req-b")
        rels = cf.relationships_for("f1")
        assert any(r.relation == RelationshipType.CORROBORATES for r in rels)

    def test_same_request_id_marks_duplicate_not_corroboration(self):
        cf = ConfidenceFramework()
        cf.add_evidence("f1", EvidenceType.REFLECTION, "r1", strength=0.8, request_id="same-req")
        cf.add_evidence("f1", EvidenceType.ERROR_MESSAGE, "r2", strength=0.8, request_id="same-req")
        rels = cf.relationships_for("f1")
        assert all(r.relation != RelationshipType.CORROBORATES for r in rels)
        assert any(r.relation == RelationshipType.DUPLICATES for r in rels)

    def test_failed_negative_control_tanks_confidence(self):
        cf = ConfidenceFramework()
        cf.add_evidence("f1", EvidenceType.REFLECTION, "reflected", strength=0.9, request_id="r1")
        cf.add_evidence("f1", EvidenceType.ERROR_MESSAGE, "error", strength=0.9, request_id="r2")
        before = cf.compute_confidence("f1").value

        cf.add_negative_control("f1", fired=True)
        after = cf.compute_confidence("f1").value

        assert after < before
        score = cf.compute_confidence("f1")
        assert score.contradiction_count >= 1

    def test_negative_control_ok_does_not_hurt(self):
        cf = ConfidenceFramework()
        cf.add_evidence("f1", EvidenceType.REFLECTION, "reflected", strength=0.9, request_id="r1")
        before = cf.compute_confidence("f1").value
        cf.add_negative_control("f1", fired=False)
        after = cf.compute_confidence("f1").value
        assert after >= before * 0.9  # should not collapse

    def test_manual_link(self):
        cf = ConfidenceFramework()
        e1 = cf.add_evidence("f1", EvidenceType.REFLECTION, "a", request_id="r1")
        e2 = cf.add_evidence("f1", EvidenceType.STATIC_SIGNATURE, "b", request_id="r2")
        rel = cf.link(e1.id, e2.id, RelationshipType.CORROBORATES, note="manual")
        assert rel in cf.relationships_for("f1")


# ---------------------------------------------------------------------------
# Reflection convenience helper
# ---------------------------------------------------------------------------

class TestReflectionHelper:
    def test_unencoded_reflection_stronger_than_encoded(self):
        cf = ConfidenceFramework()
        cf.add_reflection("f1", "script string", transformations=[])
        unencoded = cf.evidence_for("f1")[0].strength

        cf2 = ConfidenceFramework()
        cf2.add_reflection("f2", "html text", transformations=["html_encoding"])
        encoded = cf2.evidence_for("f2")[0].strength

        assert unencoded > encoded


# ---------------------------------------------------------------------------
# Score object / utility surface
# ---------------------------------------------------------------------------

class TestUtilities:
    def test_to_dict_roundtrip_shape(self):
        cf = ConfidenceFramework()
        cf.add_evidence("f1", EvidenceType.REFLECTION, "x", strength=0.7)
        d = cf.compute_confidence("f1").to_dict()
        assert set(["finding_id", "value", "label", "breakdown", "evidence_count"]).issubset(d.keys())

    def test_explain_returns_readable_string(self):
        cf = ConfidenceFramework()
        cf.add_evidence("f1", EvidenceType.REFLECTION, "x", strength=0.7)
        text = cf.explain("f1")
        assert "Finding f1" in text

    def test_merge_into_vulnerability(self):
        class FakeVuln:
            pass
        cf = ConfidenceFramework()
        cf.add_evidence("f1", EvidenceType.EXEC_OUTPUT, "x", strength=1.0)
        v = FakeVuln()
        cf.merge_into_vulnerability("f1", v)
        assert hasattr(v, "confidence")
        assert hasattr(v, "confidence_score")
        assert hasattr(v, "false_positive_risk")

    def test_reset_single_finding(self):
        cf = ConfidenceFramework()
        cf.add_evidence("f1", EvidenceType.REFLECTION, "x")
        cf.add_evidence("f2", EvidenceType.REFLECTION, "y")
        cf.reset("f1")
        assert cf.evidence_for("f1") == []
        assert len(cf.evidence_for("f2")) == 1

    def test_reset_all(self):
        cf = ConfidenceFramework()
        cf.add_evidence("f1", EvidenceType.REFLECTION, "x")
        cf.reset()
        assert cf.all_findings() == []

    def test_summary(self):
        cf = ConfidenceFramework()
        cf.add_evidence("f1", EvidenceType.EXEC_OUTPUT, "x", strength=1.0)
        cf.add_evidence("f2", EvidenceType.SIZE_ANOMALY, "y", strength=0.2)
        summary = cf.summary()
        assert summary["total_findings"] == 2
        assert "by_label" in summary

    def test_confidence_from_evidence_stateless_helper(self):
        from webshield.core.confidence_framework import Evidence
        evs = [
            Evidence(finding_id="f1", type=EvidenceType.REFLECTION, description="x", strength=0.9),
            Evidence(finding_id="f1", type=EvidenceType.ERROR_MESSAGE, description="y", strength=0.8),
        ]
        score = confidence_from_evidence(evs)
        assert score.finding_id == "f1"
        assert score.value > 0.0

    def test_confidence_from_evidence_empty_list(self):
        score = confidence_from_evidence([])
        assert score.value == 0.0


# ---------------------------------------------------------------------------
# Strength clamping
# ---------------------------------------------------------------------------

class TestClamping:
    def test_strength_is_clamped_to_unit_interval(self):
        cf = ConfidenceFramework()
        ev = cf.add_evidence("f1", EvidenceType.REFLECTION, "x", strength=5.0)
        assert ev.strength == 1.0
        ev2 = cf.add_evidence("f1", EvidenceType.REFLECTION, "y", strength=-3.0)
        assert ev2.strength == 0.0


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__, "-v"]))
