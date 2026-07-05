"""
Tests for the Triple Confirmation Framework (Part 18 of the Intelligence Layer).
"""
from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from webshield.core.confidence_framework import ConfidenceFramework, EvidenceType
from webshield.core.triple_confirmation import (
    ConfirmationVerdict,
    ProbeResult,
    ProbeRole,
    TripleConfirmationFramework,
    VerdictLabel,
)


def _mk_response(status: int = 200, body: str = "normal page", content_type: str = "text/html"):
    r = MagicMock()
    r.url = "https://example.com/x"
    r.status_code = status
    r.headers = {"content-type": content_type}
    r.content = body.encode("utf-8")
    r.text = body
    r.content_type = content_type
    r.is_text = True
    return r


# ---------------------------------------------------------------------------
# Manual mode (evaluate)
# ---------------------------------------------------------------------------

class TestManualEvaluate:
    def test_all_agree_is_confirmed(self):
        tcf = TripleConfirmationFramework()
        v = tcf.evaluate(
            "f1",
            repeat=ProbeResult(ProbeRole.REPEAT, anomaly_detected=True),
            variant=ProbeResult(ProbeRole.VARIANT, anomaly_detected=True),
            control=ProbeResult(ProbeRole.CONTROL, anomaly_detected=False),
        )
        assert v.label == VerdictLabel.CONFIRMED
        assert v.should_report is True

    def test_control_firing_is_false_positive(self):
        tcf = TripleConfirmationFramework()
        v = tcf.evaluate(
            "f2",
            repeat=ProbeResult(ProbeRole.REPEAT, anomaly_detected=True),
            control=ProbeResult(ProbeRole.CONTROL, anomaly_detected=True),
        )
        assert v.label == VerdictLabel.FALSE_POSITIVE
        assert v.should_report is False

    def test_repeat_only_is_inconclusive(self):
        tcf = TripleConfirmationFramework()
        v = tcf.evaluate(
            "f3",
            repeat=ProbeResult(ProbeRole.REPEAT, anomaly_detected=True),
        )
        assert v.label == VerdictLabel.INCONCLUSIVE
        assert v.should_report is False

    def test_repeat_fails_to_reproduce(self):
        tcf = TripleConfirmationFramework()
        v = tcf.evaluate(
            "f4",
            repeat=ProbeResult(ProbeRole.REPEAT, anomaly_detected=False),
            variant=ProbeResult(ProbeRole.VARIANT, anomaly_detected=True),
            control=ProbeResult(ProbeRole.CONTROL, anomaly_detected=False),
        )
        assert v.label == VerdictLabel.INCONCLUSIVE

    def test_repeat_plus_control_clean_without_variant_is_likely(self):
        tcf = TripleConfirmationFramework()
        v = tcf.evaluate(
            "f5",
            repeat=ProbeResult(ProbeRole.REPEAT, anomaly_detected=True),
            control=ProbeResult(ProbeRole.CONTROL, anomaly_detected=False),
        )
        assert v.label == VerdictLabel.LIKELY

    def test_failed_probe_does_not_crash_and_downgrades(self):
        tcf = TripleConfirmationFramework()
        v = tcf.evaluate(
            "f6",
            repeat=ProbeResult(ProbeRole.REPEAT, anomaly_detected=True),
            variant=ProbeResult(ProbeRole.VARIANT, anomaly_detected=False, error="timeout"),
            control=ProbeResult(ProbeRole.CONTROL, anomaly_detected=False),
        )
        assert v.label != VerdictLabel.CONFIRMED
        assert any("failed" in r for r in v.reasoning)

    def test_verdict_has_confidence_score_attached(self):
        tcf = TripleConfirmationFramework()
        v = tcf.evaluate(
            "f7",
            repeat=ProbeResult(ProbeRole.REPEAT, anomaly_detected=True),
            variant=ProbeResult(ProbeRole.VARIANT, anomaly_detected=True),
            control=ProbeResult(ProbeRole.CONTROL, anomaly_detected=False),
        )
        assert v.confidence is not None
        assert 0.0 <= v.confidence.value <= 1.0

    def test_shared_confidence_framework_accumulates_evidence(self):
        cf = ConfidenceFramework()
        tcf = TripleConfirmationFramework(confidence_framework=cf)
        tcf.evaluate(
            "f8",
            repeat=ProbeResult(ProbeRole.REPEAT, anomaly_detected=True),
            variant=ProbeResult(ProbeRole.VARIANT, anomaly_detected=True),
        )
        assert len(cf.evidence_for("f8")) >= 2

    def test_to_dict_shape(self):
        tcf = TripleConfirmationFramework()
        v = tcf.evaluate(
            "f9",
            repeat=ProbeResult(ProbeRole.REPEAT, anomaly_detected=True),
            control=ProbeResult(ProbeRole.CONTROL, anomaly_detected=False),
        )
        d = v.to_dict()
        assert d["finding_id"] == "f9"
        assert "probes" in d and len(d["probes"]) == 2
        assert "confidence" in d


# ---------------------------------------------------------------------------
# Automatic mode (confirm)
# ---------------------------------------------------------------------------

class TestAutomaticConfirm:
    @pytest.mark.asyncio
    async def test_full_confirm_cycle_detects_real_anomaly(self):
        orig = _mk_response()

        async def send(payload: str):
            if payload == "":
                return _mk_response()
            return _mk_response(status=500, body=f"SQL syntax error near {payload}")

        tcf = TripleConfirmationFramework()
        v = await tcf.confirm(
            "f10", original_response=orig, original_elapsed=0.1, send=send,
            repeat_payload="' OR 1=1--", variant_payload="' AND 1=2--", control_payload="",
        )
        assert v.label == VerdictLabel.CONFIRMED
        assert len(v.probes) == 3

    @pytest.mark.asyncio
    async def test_full_confirm_cycle_no_anomaly_is_inconclusive(self):
        orig = _mk_response()

        async def send(payload: str):
            return _mk_response()  # identical every time — nothing ever changes

        tcf = TripleConfirmationFramework()
        v = await tcf.confirm(
            "f11", original_response=orig, original_elapsed=0.1, send=send,
            repeat_payload="' OR 1=1--", variant_payload="' AND 1=2--", control_payload="",
        )
        assert v.label == VerdictLabel.INCONCLUSIVE
        assert v.should_report is False

    @pytest.mark.asyncio
    async def test_negative_control_also_errors_is_false_positive(self):
        orig = _mk_response()

        async def send(payload: str):
            # the "anomaly" fires regardless of payload — e.g. the server
            # is just generally flaky / always 500s
            return _mk_response(status=500, body="generic server error")

        tcf = TripleConfirmationFramework()
        v = await tcf.confirm(
            "f12", original_response=orig, original_elapsed=0.1, send=send,
            repeat_payload="' OR 1=1--", variant_payload="' AND 1=2--", control_payload="",
        )
        assert v.label == VerdictLabel.FALSE_POSITIVE
        assert v.should_report is False

    @pytest.mark.asyncio
    async def test_probe_exception_is_captured_not_raised(self):
        orig = _mk_response()

        async def send(payload: str):
            if payload == "' OR 1=1--":
                raise ConnectionError("boom")
            return _mk_response()

        tcf = TripleConfirmationFramework()
        v = await tcf.confirm(
            "f13", original_response=orig, original_elapsed=0.1, send=send,
            repeat_payload="' OR 1=1--", variant_payload="' AND 1=2--", control_payload="",
        )
        repeat_probe = next(p for p in v.probes if p.role == ProbeRole.REPEAT)
        assert repeat_probe.error == "boom"
        assert v.label != VerdictLabel.CONFIRMED

    @pytest.mark.asyncio
    async def test_no_variant_payload_skips_variant_probe(self):
        orig = _mk_response()

        async def send(payload: str):
            if payload == "":
                return _mk_response()
            return _mk_response(status=500, body="error")

        tcf = TripleConfirmationFramework()
        v = await tcf.confirm(
            "f14", original_response=orig, original_elapsed=0.1, send=send,
            repeat_payload="' OR 1=1--", control_payload="",
        )
        roles = [p.role for p in v.probes]
        assert ProbeRole.VARIANT not in roles
        assert len(v.probes) == 2


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__, "-v"]))
