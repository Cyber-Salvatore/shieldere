"""
Tests — Phase 2, Part 16: Differential Analysis Engine
========================================================
Covers:
  • Header / JSON / DOM structural diff helpers
  • Evidence snippet extraction (difflib-based)
  • DiffResult derived properties (significance, confidence_boost, anomaly_count)
  • Legacy-compatible pairwise mode  — compare(base_resp, test_resp, ...)
  • Baseline mode                   — compare_to_baseline(EndpointBaseline, ...)
  • Sequential / history mode       — record_and_compare(key, response, ...)
  • False-positive resistance       — benign content & volatile headers ignored
"""
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  WebShield — Advanced Web Application Security Scanner                  ║
# ║  Copyright (c) 2026 علاء محمود البدوي (Alaa Mahmoud El-Badawi)         ║
# ║  All rights reserved. For authorized security research only.            ║
# ╚══════════════════════════════════════════════════════════════════════════╝

from __future__ import annotations

import json as _json
from typing import Any, Dict, Optional
from unittest.mock import MagicMock

# ---------------------------------------------------------------------------
# Stubs
# ---------------------------------------------------------------------------

def _make_response(
    url: str = "https://example.com/x",
    status: int = 200,
    body: str = "<html><body>hello world</body></html>",
    headers: Optional[Dict[str, str]] = None,
    content_type: str = "text/html",
) -> Any:
    r = MagicMock()
    r.url = url
    r.status_code = status
    r.headers = headers or {"content-type": content_type}
    r.content = body.encode("utf-8")
    r.text = body
    r.content_type = content_type
    r.is_text = True
    return r


# ---------------------------------------------------------------------------
# Imports
# ---------------------------------------------------------------------------

from webshield.core.differential_engine import (
    DifferentialAnalysisEngine,
    DiffResult,
    DiffSignificance,
    DiffDimension,
    HeaderDiff,
    JSONStructureDiff,
    DOMStructureDiff,
    _diff_headers,
    _diff_json,
    _diff_dom,
    _extract_diff_snippets,
    diff_responses,
)
from webshield.core.baseline_engine import (
    EndpointBaseline,
    SizeBaseline,
    HeaderBaseline,
    RedirectBaseline,
    ErrorProfile,
    BaselineStatus,
    ResponseContentType,
    ServerStability,
)
from webshield.utils.timing_analyzer import TimingStats


def _make_baseline(
    anchor: Any,
    dynamic_tokens: frozenset = frozenset(),
    structure_threshold: float = 0.50,
    timing_samples=(0.10, 0.10, 0.10, 0.10),
    redirect_chain_length: int = 0,
    redirect_final_url: Optional[str] = None,
) -> EndpointBaseline:
    return EndpointBaseline(
        url="https://example.com/x",
        parameter="q",
        status=BaselineStatus.COMPLETE,
        content_type=ResponseContentType.HTML,
        stability=ServerStability.STABLE,
        timing=TimingStats(samples=timing_samples),
        size=SizeBaseline.from_sizes([len(anchor.content)] * 3),
        representative_response=anchor,
        coherence_score=1.0,
        structure_threshold=structure_threshold,
        dynamic_tokens=dynamic_tokens,
        headers=HeaderBaseline(present_headers={}, absent_headers=set(), variable_headers=set()),
        redirects=RedirectBaseline(chain_length=redirect_chain_length, final_url=redirect_final_url),
        errors=ErrorProfile(),
    )


# ===========================================================================
# 1. Helper functions — header / JSON / DOM diffing
# ===========================================================================

class TestDiffHelpers:

    def test_header_diff_ignores_volatile_headers(self) -> None:
        base = {"date": "Mon", "content-type": "text/html", "x-frame-options": "DENY"}
        test = {"date": "Tue", "content-type": "text/html"}
        diff = _diff_headers(base, test)
        # 'date' is volatile and must never be reported
        assert "date" not in diff.disappeared
        assert "x-frame-options" in diff.disappeared
        assert diff.has_changes is True

    def test_header_diff_detects_appeared_and_changed(self) -> None:
        base = {"x-powered-by": "PHP/7.4"}
        test = {"x-powered-by": "PHP/8.2", "x-new-header": "1"}
        diff = _diff_headers(base, test)
        assert diff.changed["x-powered-by"] == ("PHP/7.4", "PHP/8.2")
        assert diff.appeared["x-new-header"] == "1"

    def test_header_diff_no_changes(self) -> None:
        h = {"content-type": "text/html"}
        diff = _diff_headers(h, dict(h))
        assert diff.has_changes is False

    def test_json_diff_detects_added_and_removed_keys(self) -> None:
        base = _json.dumps({"id": 1, "name": "a"})
        test = _json.dumps({"id": 1, "role": "admin"})
        diff = _diff_json(base, test)
        assert diff.is_json is True
        assert "role" in diff.added_keys
        assert "name" in diff.removed_keys
        assert diff.has_changes is True

    def test_json_diff_detects_type_change(self) -> None:
        base = _json.dumps({"id": 1})
        test = _json.dumps({"id": "1"})
        diff = _diff_json(base, test)
        assert "id" in diff.type_changed_keys
        assert diff.type_changed_keys["id"] == ("number", "string")

    def test_json_diff_non_json_is_inert(self) -> None:
        diff = _diff_json("not json at all", "<html>also not json</html>")
        assert diff.is_json is False
        assert diff.has_changes is False

    def test_dom_diff_detects_new_event_handler(self) -> None:
        base = "<html><body><p>hi</p></body></html>"
        test = "<html><body><p>hi</p><img src=x onerror=alert(1)></body></html>"
        diff = _diff_dom(base, test)
        assert "onerror" in diff.new_event_handlers
        assert diff.has_injection_signal is True

    def test_dom_diff_detects_new_script_block(self) -> None:
        base = "<html><body>hi</body></html>"
        test = "<html><body>hi<script>alert(1)</script></body></html>"
        diff = _diff_dom(base, test)
        assert diff.new_script_blocks == 1
        assert diff.has_injection_signal is True

    def test_dom_diff_identical_markup_has_no_changes(self) -> None:
        html = "<html><body><div>a</div><div>b</div></body></html>"
        diff = _diff_dom(html, html)
        assert diff.has_changes is False
        assert abs(diff.structural_similarity - 1.0) < 0.001

    def test_extract_snippets_finds_interesting_evidence(self) -> None:
        base = "<html><body>all good here</body></html>"
        test = "<html><body>SQL syntax error near 'SELECT * FROM users'</body></html>"
        snippets, found_interesting = _extract_diff_snippets(base, test)
        assert found_interesting is True
        assert len(snippets) >= 1
        assert "syntax error" in snippets[0].lower()

    def test_extract_snippets_no_diff_returns_empty(self) -> None:
        snippets, found_interesting = _extract_diff_snippets("same", "same")
        assert snippets == []
        assert found_interesting is False


# ===========================================================================
# 2. DiffResult derived properties
# ===========================================================================

class TestDiffResultProperties:

    def test_no_anomaly_is_none_significance(self) -> None:
        r = DiffResult()
        assert r.is_different is False
        assert r.significance == DiffSignificance.NONE
        assert r.anomaly_count == 0
        assert r.confidence_boost == 0.0

    def test_status_change_drives_high_significance(self) -> None:
        r = DiffResult(is_different=True, status_changed=True, content_diff_score=0.6)
        assert r.significance == DiffSignificance.HIGH

    def test_injection_signal_drives_critical_significance(self) -> None:
        dom = DOMStructureDiff(is_html=True, new_event_handlers=["onerror"])
        r = DiffResult(is_different=True, is_structurally_different=True, dom_diff=dom)
        assert r.significance == DiffSignificance.CRITICAL

    def test_dimensions_triggered_lists_only_active_dimensions(self) -> None:
        r = DiffResult(is_different=True, status_changed=True, is_timing_anomaly=True)
        dims = r.dimensions_triggered
        assert DiffDimension.STATUS in dims
        assert DiffDimension.TIMING in dims
        assert DiffDimension.SIZE not in dims

    def test_to_dict_is_json_serialisable(self) -> None:
        r = DiffResult(is_different=True, status_changed=True, evidence_snippets=["abc"])
        payload = r.to_dict()
        _json.dumps(payload)   # must not raise
        assert payload["is_different"] is True
        assert payload["significance"] == DiffSignificance.HIGH.value


# ===========================================================================
# 3. Legacy-compatible pairwise mode — compare(base_resp, test_resp, ...)
# ===========================================================================

class TestLegacyPairwiseMode:

    def setup_method(self) -> None:
        self.engine = DifferentialAnalysisEngine()

    def test_identical_responses_are_not_different(self) -> None:
        a = _make_response()
        b = _make_response()
        result = self.engine.compare(a, b, 0.1, 0.11)
        assert isinstance(result, DiffResult)
        assert result.is_different is False
        assert result.significance == DiffSignificance.NONE

    def test_error_content_is_flagged_different(self) -> None:
        base = _make_response(body="<html><body>welcome</body></html>")
        test = _make_response(body="<html><body>Traceback: NullPointerException</body></html>")
        result = self.engine.compare(base, test, 0.1, 0.1)
        assert result.is_different is True
        assert result.evidence_snippets

    def test_status_code_change_detected(self) -> None:
        base = _make_response(status=200)
        test = _make_response(status=500)
        result = self.engine.compare(base, test)
        assert result.status_changed is True
        assert result.is_different is True

    def test_timing_anomaly_detected(self) -> None:
        base = _make_response()
        test = _make_response()
        result = self.engine.compare(base, test, baseline_elapsed=0.1, test_elapsed=3.0)
        assert result.is_timing_anomaly is True
        assert abs(result.timing.delta_seconds - 2.9) < 0.001

    def test_json_endpoint_diff(self) -> None:
        base = _make_response(body='{"id": 1}', content_type="application/json")
        test = _make_response(body='{"id": 1, "is_admin": true}', content_type="application/json")
        result = self.engine.compare(base, test)
        assert result.json_diff.is_json is True
        assert "is_admin" in result.json_diff.added_keys
        assert result.is_different is True

    def test_one_shot_convenience_function(self) -> None:
        a = _make_response()
        b = _make_response()
        result = diff_responses(a, b)
        assert result.is_different is False


# ===========================================================================
# 4. Baseline mode — compare_to_baseline()
# ===========================================================================

class TestBaselineMode:

    def setup_method(self) -> None:
        self.engine = DifferentialAnalysisEngine()

    def test_dynamic_token_rotation_is_masked(self) -> None:
        anchor = _make_response(body="<html><body>page __TOK_abcd1234efgh5678__</body></html>")
        baseline = _make_baseline(anchor, dynamic_tokens=frozenset({"abcd1234efgh5678"}))
        test = _make_response(body="<html><body>page __TOK_zzzz9999wwww1111__</body></html>")

        result = self.engine.compare_to_baseline(baseline, test, elapsed=0.10)
        assert result.dynamic_tokens_masked is True
        assert result.is_different is False

    def test_real_content_change_survives_masking(self) -> None:
        anchor = _make_response(body="<html><body>page __TOK_abcd1234efgh5678__</body></html>")
        baseline = _make_baseline(anchor, dynamic_tokens=frozenset({"abcd1234efgh5678"}))
        test = _make_response(
            body="<html><body>ERROR: unexpected exception __TOK_zzzz9999wwww1111__</body></html>"
        )

        result = self.engine.compare_to_baseline(baseline, test, elapsed=0.10)
        assert result.is_different is True
        assert result.evidence_snippets

    def test_timing_anomaly_uses_baseline_statistics(self) -> None:
        anchor = _make_response()
        baseline = _make_baseline(anchor, timing_samples=(0.10, 0.10, 0.10, 0.10))
        test = _make_response()

        result = self.engine.compare_to_baseline(baseline, test, elapsed=5.0)
        assert result.is_timing_anomaly is True
        assert result.timing.delay_factor > 10

    def test_redirect_chain_change_detected(self) -> None:
        anchor = _make_response()
        baseline = _make_baseline(anchor, redirect_chain_length=0, redirect_final_url=None)
        test = _make_response(url="https://example.com/redirected")

        result = self.engine.compare_to_baseline(baseline, test, elapsed=0.1, redirect_chain_length=2)
        assert result.redirect_diff.chain_length_changed is True
        assert result.is_different is True

    def test_size_anomaly_via_baseline_statistics(self) -> None:
        anchor = _make_response(body="x" * 100)
        baseline = _make_baseline(anchor)
        # body far larger than the (near-zero std-dev) baseline mean
        test = _make_response(body="x" * 500)

        result = self.engine.compare_to_baseline(baseline, test, elapsed=0.1)
        assert result.is_size_anomaly is True


# ===========================================================================
# 5. Sequential / history mode — record_and_compare()
# ===========================================================================

class TestSequentialMode:

    def setup_method(self) -> None:
        self.engine = DifferentialAnalysisEngine(history_window=5)
        self.key = ("https://example.com/y", "id")

    def test_first_probe_has_no_comparison_target(self) -> None:
        result = self.engine.record_and_compare(self.key, _make_response(), elapsed=0.1)
        assert result.compared_against == "none"

    def test_second_identical_probe_is_not_different(self) -> None:
        self.engine.record_and_compare(self.key, _make_response(), elapsed=0.1)
        result = self.engine.record_and_compare(self.key, _make_response(), elapsed=0.1)
        assert result.compared_against == "previous"
        assert result.is_different is False

    def test_drifting_probe_is_flagged(self) -> None:
        self.engine.record_and_compare(
            self.key, _make_response(body="<html><body>normal page</body></html>"), elapsed=0.1
        )
        result = self.engine.record_and_compare(
            self.key,
            _make_response(body="<html><body>fatal exception: stack trace overflow</body></html>"),
            elapsed=0.1,
        )
        assert result.is_different is True

    def test_rolling_timing_drift_detects_progressive_delay(self) -> None:
        result = None
        for t in (0.1, 0.3, 0.5, 0.7, 0.9):
            result = self.engine.record_and_compare(self.key, _make_response(), elapsed=t)
        # a clear upward slope in elapsed time across the sequence
        assert result.timing.rolling_drift > 0.15

    def test_history_is_bounded_by_window(self) -> None:
        for _ in range(10):
            self.engine.record_and_compare(self.key, _make_response(), elapsed=0.1)
        assert len(self.engine.history_for(self.key)) == 5

    def test_clear_history(self) -> None:
        self.engine.record_and_compare(self.key, _make_response(), elapsed=0.1)
        self.engine.clear_history(self.key)
        assert self.engine.history_for(self.key) == []

    def test_baseline_plus_previous_combination(self) -> None:
        anchor = _make_response(body="<html><body>page</body></html>")
        baseline = _make_baseline(anchor)
        self.engine.record_and_compare(self.key, _make_response(body="<html><body>page</body></html>"), elapsed=0.1, baseline=baseline)
        result = self.engine.record_and_compare(
            self.key, _make_response(body="<html><body>page</body></html>"), elapsed=0.1, baseline=baseline
        )
        assert result.compared_against == "baseline+previous"


# ===========================================================================
# 6. Engine statistics & false-positive resistance
# ===========================================================================

class TestEngineStatsAndFalsePositiveResistance:

    def setup_method(self) -> None:
        self.engine = DifferentialAnalysisEngine()

    def test_get_stats_tracks_comparisons(self) -> None:
        self.engine.compare(_make_response(), _make_response())
        self.engine.compare(_make_response(), _make_response(status=500))
        stats = self.engine.get_stats()
        assert stats["total_comparisons"] == 2
        assert stats["anomalies_detected"] == 1
        assert abs(stats["anomaly_rate"] - 0.5) < 0.001

    def test_benign_personalised_content_is_not_flagged(self) -> None:
        a = _make_response(body="<html><body>Welcome back, John! 3 new messages.</body></html>")
        b = _make_response(body="<html><body>Welcome back, Mary! 5 new messages.</body></html>")
        result = self.engine.compare(a, b)
        assert result.is_different is False

    def test_volatile_headers_never_trigger_header_anomaly(self) -> None:
        a = _make_response(headers={"content-type": "text/html", "date": "Mon, 01 Jan 2026 00:00:00 GMT"})
        b = _make_response(headers={"content-type": "text/html", "date": "Tue, 02 Jan 2026 00:00:00 GMT"})
        result = self.engine.compare(a, b)
        assert result.header_diff.has_changes is False
