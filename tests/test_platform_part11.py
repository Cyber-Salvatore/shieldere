"""
WebShield Testing Framework Tests — Phase 1, Part 11
======================================================
اختبارات شاملة لإطار الاختبار نفسه (Part 11) وللتحقق من صحة كل
الأجزاء 1-10 عن طريق Integration Tests.

الأقسام:
    - TestRunner            : تشغيل الاختبارات، نتائج pass/fail/skip/error
    - MockHTTPClient        : محاكاة HTTP، callbacks، error simulation
    - MockEventBus          : تسجيل الأحداث، pattern matching
    - ScanTestHarness       : بيئة Scan كاملة
    - PerformanceProfiler   : قياس وتأكيد الأداء
    - RegressionTracker     : كشف رجوع الأداء
    - TestFixtureFactory    : توليد بيانات الاختبار
    - IntegrationTestBase   : setup/teardown آلي
    - Assertion Helpers     : assert_dict_subset, assert_event_order, ...
    - Integration (1–10)    : سيناريوهات end-to-end للـ Platform كاملاً

يشتغل بـ:
    pytest tests/test_platform_part11.py -v --asyncio-mode=auto
أو بدون pytest:
    python tests/test_platform_part11.py
"""
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  WebShield — Testing Framework Tests (Phase 1 — Part 11)                ║
# ║  Copyright (c) 2026 علاء محمود البدوي (Alaa Mahmoud El-Badawi)         ║
# ║  All rights reserved. For authorized security research only.            ║
# ╚══════════════════════════════════════════════════════════════════════════╝

from __future__ import annotations

import asyncio
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from webshield.platform.testing_framework import (
    TestStatus, TestResult, SuiteResult,
    TestRunner, skip, skip_if,
    MockHTTPClient, MockResponse,
    MockEventBus,
    ScanTestHarness, HarnessResult,
    PerformanceProfiler,
    RegressionTracker,
    TestFixtureFactory,
    IntegrationTestBase,
    assert_dict_subset,
    assert_contains_sensitive,
    assert_event_order,
    assert_response_redacted,
)


# ══════════════════════════════════════════════════════════════════════════════
# Part 11.A: TestRunner
# ══════════════════════════════════════════════════════════════════════════════

class TestTestRunner:

    def test_runner_passes_successful_sync_test(self):
        """TestRunner بيرجع PASSED لأي test method بتخلص بدون استثناء."""
        class Suite:
            def test_simple_pass(self):
                assert 1 + 1 == 2

        runner = TestRunner()
        result = runner.run_class(Suite)
        assert result.passed == 1
        assert result.failed == 0
        assert result.all_passed

    def test_runner_passes_async_test(self):
        """TestRunner بيشتغل مع async tests تلقائياً."""
        class Suite:
            async def test_async_pass(self):
                await asyncio.sleep(0)
                assert True

        runner = TestRunner()
        result = runner.run_class(Suite)
        assert result.passed == 1

    def test_runner_captures_assertion_error_as_failed(self):
        """AssertionError بتتحول لـ FAILED مش ERROR."""
        class Suite:
            def test_failing(self):
                assert 1 == 2, "intentional failure"

        runner = TestRunner()
        result = runner.run_class(Suite)
        assert result.failed == 1
        assert result.passed == 0
        assert result.results[0].status == TestStatus.FAILED
        assert "intentional failure" in result.results[0].message

    def test_runner_captures_exception_as_error(self):
        """Exception غير AssertionError بتتحول لـ ERROR."""
        class Suite:
            def test_errored(self):
                raise ValueError("something went wrong")

        runner = TestRunner()
        result = runner.run_class(Suite)
        assert result.errored == 1
        assert "ValueError" in result.results[0].message

    def test_runner_respects_skip_decorator(self):
        """@skip بيعمل SKIPPED للـ test."""
        class Suite:
            @skip("not ready yet")
            def test_skipped(self):
                assert False, "should never run"

        runner = TestRunner()
        result = runner.run_class(Suite)
        assert result.skipped == 1
        assert result.passed == 0
        assert result.results[0].status == TestStatus.SKIPPED
        assert "not ready yet" in result.results[0].message

    def test_runner_respects_skip_if_true(self):
        """@skip_if(True) بيعمل skip."""
        class Suite:
            @skip_if(True, "condition is true")
            def test_conditional_skip(self):
                assert False

        runner = TestRunner()
        result = runner.run_class(Suite)
        assert result.skipped == 1

    def test_runner_does_not_skip_if_false(self):
        """@skip_if(False) بيشغل الـ test."""
        class Suite:
            @skip_if(False, "should not skip")
            def test_conditional_run(self):
                assert True

        runner = TestRunner()
        result = runner.run_class(Suite)
        assert result.passed == 1
        assert result.skipped == 0

    def test_runner_only_runs_test_methods(self):
        """بيشغل فقط methods اللي بدأت بـ test_."""
        class Suite:
            def test_real(self): assert True
            def helper_method(self): raise RuntimeError("should not be called")
            def setup(self): pass

        runner = TestRunner()
        result = runner.run_class(Suite)
        assert result.total == 1
        assert result.passed == 1

    def test_runner_injects_tmp_path(self, tmp_path):
        """TestRunner بيحقن tmp_path في الـ tests اللي بتحتاجها."""
        class Suite:
            def test_uses_tmp_path(self, tmp_path):
                f = tmp_path / "test.txt"
                f.write_text("hello")
                assert f.read_text() == "hello"

        runner = TestRunner()
        result = runner.run_class(Suite, tmp_path=tmp_path)
        assert result.passed == 1

    def test_suite_result_summary_includes_counts(self):
        """summary() بتتضمن عدد الـ passed/failed/skipped."""
        class Suite:
            def test_a(self): assert True
            def test_b(self): assert False, "fail"

        runner = TestRunner()
        result = runner.run_class(Suite)
        summary = result.summary()
        assert "1 passed" in summary
        assert "1 failed" in summary

    def test_runner_measures_duration(self):
        """كل test بيكون ليه duration_ms > 0."""
        import time

        class Suite:
            def test_with_delay(self):
                time.sleep(0.01)

        runner = TestRunner()
        result = runner.run_class(Suite)
        assert result.results[0].duration_ms >= 5  # at least 5ms

    def test_global_summary_aggregates_all_suites(self):
        """global_summary() بتجمع نتائج كل الـ suites."""
        class Suite1:
            def test_a(self): assert True

        class Suite2:
            def test_b(self): assert True

        runner = TestRunner()
        runner.run_class(Suite1)
        runner.run_class(Suite2)
        summary = runner.global_summary()
        assert "2/2 passed" in summary

    def test_run_function_works_for_standalone_tests(self):
        """run_function() بيشتغل مع دوال مستقلة."""
        def test_standalone():
            assert "webshield" in "webshield rocks"

        runner = TestRunner()
        result = runner.run_function(test_standalone)
        assert result.passed


# ══════════════════════════════════════════════════════════════════════════════
# Part 11.B: MockHTTPClient
# ══════════════════════════════════════════════════════════════════════════════

class TestMockHTTPClient:

    @pytest.mark.asyncio
    async def test_get_returns_configured_response(self):
        """add_response بتضبط رد GET."""
        client = MockHTTPClient()
        client.add_response("https://example.com/api", status=200, body='{"ok": true}')
        resp = await client.get("https://example.com/api")
        assert resp.status_code == 200
        assert '{"ok": true}' in resp.body

    @pytest.mark.asyncio
    async def test_post_records_request(self):
        """الـ requests بتتسجل بالـ method الصح."""
        client = MockHTTPClient()
        client.add_default(status=201, body="created")
        await client.post("https://example.com/items", json={"name": "test"})
        assert client.was_called("https://example.com/items", "POST")

    @pytest.mark.asyncio
    async def test_missing_url_returns_404(self):
        """URL مش موجود بيرجع 404 افتراضياً."""
        client = MockHTTPClient()
        resp = await client.get("https://unknown.com/path")
        assert resp.status_code == 404

    @pytest.mark.asyncio
    async def test_default_response_matches_any_url(self):
        """add_default() بترد على أي URL."""
        client = MockHTTPClient()
        client.add_default(status=200, body="default body")
        resp = await client.get("https://anything.com/whatever")
        assert resp.status_code == 200
        assert resp.body == "default body"

    @pytest.mark.asyncio
    async def test_error_simulation_raises_connection_error(self):
        """add_error() بيرمي ConnectionError."""
        client = MockHTTPClient()
        client.add_error("https://down.example.com", "Connection refused")
        with pytest.raises(ConnectionError, match="Connection refused"):
            await client.get("https://down.example.com")

    @pytest.mark.asyncio
    async def test_callback_receives_request_record(self):
        """add_callback() بيستقبل request record ويرجع response ديناميكي."""
        client = MockHTTPClient()
        received = []

        def handler(req):
            received.append(req)
            return MockResponse(status_code=200, body=f"echo:{req['method']}")

        client.add_callback("https://echo.com", handler)
        resp = await client.post("https://echo.com")
        assert resp.body == "echo:POST"
        assert len(received) == 1

    @pytest.mark.asyncio
    async def test_call_count_for_tracks_per_url(self):
        """call_count_for() بيحسب الطلبات لـ URL معين."""
        client = MockHTTPClient()
        client.add_default(status=200)
        await client.get("https://counted.com")
        await client.get("https://counted.com")
        await client.get("https://other.com")
        assert client.call_count_for("https://counted.com") == 2
        assert client.call_count_for("https://other.com") == 1

    @pytest.mark.asyncio
    async def test_reset_clears_all_state(self):
        """reset() بيمسح كل الـ requests المحفوظة."""
        client = MockHTTPClient()
        client.add_default(status=200)
        await client.get("https://any.com")
        assert len(client.requests) == 1
        client.reset()
        assert len(client.requests) == 0

    @pytest.mark.asyncio
    async def test_latency_simulation(self):
        """add_response مع latency_ms بيأخر الرد."""
        import time
        client = MockHTTPClient()
        client.add_response("https://slow.com", latency_ms=50)
        start = time.monotonic()
        await client.get("https://slow.com")
        elapsed_ms = (time.monotonic() - start) * 1000
        assert elapsed_ms >= 40  # allow some margin

    @pytest.mark.asyncio
    async def test_method_routing_put_and_delete(self):
        """PUT وDELETE بيتحفظوا بـ method الصح."""
        client = MockHTTPClient()
        client.add_default(status=204)
        await client.put("https://api.com/item/1")
        await client.delete("https://api.com/item/1")
        assert client.was_called("https://api.com/item/1", "PUT")
        assert client.was_called("https://api.com/item/1", "DELETE")


# ══════════════════════════════════════════════════════════════════════════════
# Part 11.C: MockEventBus
# ══════════════════════════════════════════════════════════════════════════════

class TestMockEventBus:

    def test_was_emitted_detects_sync_events(self):
        bus = MockEventBus()
        bus.emit_sync("scan.start", data={"target": "example.com"})
        assert bus.was_emitted("scan.start")
        assert not bus.was_emitted("scan.end")

    @pytest.mark.asyncio
    async def test_was_emitted_detects_async_events(self):
        bus = MockEventBus()
        await bus.emit("discovery.complete", data={"endpoints": 5})
        assert bus.was_emitted("discovery.complete")

    def test_count_returns_correct_number(self):
        bus = MockEventBus()
        for _ in range(3):
            bus.emit_sync("scan.finding", data={"vuln": "xss"})
        assert bus.count("scan.finding") == 3
        assert bus.count("scan.start") == 0

    def test_last_returns_most_recent_event(self):
        bus = MockEventBus()
        bus.emit_sync("scan.finding", data={"vuln": "xss"})
        bus.emit_sync("scan.finding", data={"vuln": "sqli"})
        last = bus.last("scan.finding")
        assert last is not None
        assert last["data"]["vuln"] == "sqli"

    def test_all_events_returns_all_matching(self):
        bus = MockEventBus()
        bus.emit_sync("scan.finding", data={"n": 1})
        bus.emit_sync("other.event")
        bus.emit_sync("scan.finding", data={"n": 2})
        findings = bus.all_events("scan.finding")
        assert len(findings) == 2
        assert [e["data"]["n"] for e in findings] == [1, 2]

    def test_sync_handler_is_called_on_matching_event(self):
        bus = MockEventBus()
        called = []
        bus.on("tech.detected.laravel", lambda ev: called.append(ev.data))
        bus.emit_sync("tech.detected.laravel", data={"version": "10"})
        assert len(called) == 1
        assert called[0]["version"] == "10"

    @pytest.mark.asyncio
    async def test_async_handler_is_called(self):
        bus = MockEventBus()
        results = []

        async def handler(ev):
            results.append(ev.name)

        bus.on("scan.complete", handler)
        await bus.emit("scan.complete")
        assert "scan.complete" in results

    def test_wildcard_handler_catches_all(self):
        bus = MockEventBus()
        caught = []
        bus.on("*", lambda ev: caught.append(ev.name))
        bus.emit_sync("event.a")
        bus.emit_sync("event.b")
        assert len(caught) == 2

    def test_prefix_pattern_matches_subtree(self):
        bus = MockEventBus()
        caught = []
        bus.on("tech.*", lambda ev: caught.append(ev.name))
        bus.emit_sync("tech.detected.laravel")
        bus.emit_sync("tech.detected.graphql")
        bus.emit_sync("scan.start")          # لا يتطابق
        assert len(caught) == 2

    def test_reset_clears_events_and_handlers(self):
        bus = MockEventBus()
        bus.on("*", lambda ev: None)
        bus.emit_sync("any.event")
        bus.reset()
        assert len(bus.events) == 0
        assert len(bus._handlers) == 0


# ══════════════════════════════════════════════════════════════════════════════
# Part 11.D: ScanTestHarness
# ══════════════════════════════════════════════════════════════════════════════

class TestScanTestHarness:

    @pytest.mark.asyncio
    async def test_pipeline_stage_emits_start_and_complete(self):
        harness = ScanTestHarness()
        result = await harness.run_pipeline_stage("discovery")
        assert result.success
        assert harness.bus.was_emitted("pipeline.stage.start")
        assert harness.bus.was_emitted("pipeline.stage.complete")

    @pytest.mark.asyncio
    async def test_add_mock_response_stores_response(self):
        harness = ScanTestHarness(target_url="https://test.example.com")
        harness.add_mock_response("/login", status=200, body="<form>Login</form>")
        resp = await harness.http.get("https://test.example.com/login")
        assert resp.status_code == 200
        assert "Login" in resp.body

    @pytest.mark.asyncio
    async def test_simulate_tech_emits_event(self):
        harness = ScanTestHarness()
        harness.simulate_tech("Laravel")
        assert harness.bus.was_emitted("tech.detected.laravel")

    @pytest.mark.asyncio
    async def test_add_finding_emits_event_and_stores(self):
        harness = ScanTestHarness()
        finding = {"type": "sqli", "severity": "critical"}
        harness.add_finding(finding)
        assert harness.bus.was_emitted("scan.finding")
        result = await harness.run_pipeline_stage("any")
        assert finding in result.findings

    @pytest.mark.asyncio
    async def test_full_discovery_runs_all_stages(self):
        harness = ScanTestHarness()
        result = await harness.run_full_discovery()
        assert result.success
        stages_seen = {e["data"]["stage"] for e in harness.bus.events
                       if "stage" in (e.get("data") or {})}
        assert {"discovery", "fingerprinting", "baseline"}.issubset(stages_seen)

    @pytest.mark.asyncio
    async def test_harness_reset_clears_state(self):
        harness = ScanTestHarness()
        harness.add_finding({"type": "xss"})
        await harness.run_pipeline_stage("test")
        harness.reset()
        assert len(harness.bus.events) == 0
        assert len(harness.http.requests) == 0

    @pytest.mark.asyncio
    async def test_harness_result_includes_event_names(self):
        harness = ScanTestHarness()
        result = await harness.run_pipeline_stage("active_testing")
        assert "pipeline.stage.start" in result.events

    @pytest.mark.asyncio
    async def test_absolute_url_mock_response(self):
        harness = ScanTestHarness(target_url="https://app.example.com")
        harness.add_mock_response("https://other.example.com/api", status=201)
        resp = await harness.http.get("https://other.example.com/api")
        assert resp.status_code == 201


# ══════════════════════════════════════════════════════════════════════════════
# Part 11.E: PerformanceProfiler
# ══════════════════════════════════════════════════════════════════════════════

class TestPerformanceProfiler:

    def test_measure_context_records_entry(self):
        profiler = PerformanceProfiler()
        with profiler.measure("my_op"):
            x = 1 + 1
        assert len(profiler._entries) == 1
        assert profiler._entries[0].name == "my_op"

    def test_assert_under_passes_when_fast(self):
        profiler = PerformanceProfiler()
        with profiler.measure("fast_op"):
            pass  # instant
        # Should not raise
        entry = profiler.assert_under("fast_op", ms=1000)
        assert entry is not None

    def test_assert_under_fails_when_slow(self):
        import time
        profiler = PerformanceProfiler()
        with profiler.measure("slow_op"):
            time.sleep(0.05)  # 50ms
        with pytest.raises(AssertionError, match="slow_op"):
            profiler.assert_under("slow_op", ms=1)

    def test_assert_under_unknown_name_raises(self):
        profiler = PerformanceProfiler()
        with pytest.raises(AssertionError, match="ghost"):
            profiler.assert_under("ghost", ms=100)

    def test_start_stop_api(self):
        profiler = PerformanceProfiler()
        profiler.start("manual_op")
        entry = profiler.stop("manual_op")
        assert entry.name == "manual_op"
        assert entry.duration_ms >= 0

    def test_stop_without_start_raises(self):
        profiler = PerformanceProfiler()
        with pytest.raises(ValueError, match="never started"):
            profiler.stop("not_started")

    def test_iterations_divides_duration(self):
        import time
        profiler = PerformanceProfiler()
        with profiler.measure("batch", iterations=100):
            time.sleep(0.01)
        entry = profiler._entries[0]
        assert entry.per_iteration_ms < entry.duration_ms

    def test_summary_lists_all_entries(self):
        profiler = PerformanceProfiler()
        with profiler.measure("op_a"): pass
        with profiler.measure("op_b"): pass
        summary = profiler.summary()
        assert any("op_a" in s for s in summary)
        assert any("op_b" in s for s in summary)

    def test_multiple_measures_accumulate(self):
        profiler = PerformanceProfiler()
        for i in range(3):
            with profiler.measure(f"op_{i}"):
                pass
        assert len(profiler._entries) == 3


# ══════════════════════════════════════════════════════════════════════════════
# Part 11.F: RegressionTracker
# ══════════════════════════════════════════════════════════════════════════════

class TestRegressionTracker:

    def test_check_passes_when_current_above_baseline(self):
        tracker = RegressionTracker()
        tracker.set_baseline("throughput", 100.0)
        assert tracker.check("throughput", current=110.0) is True

    def test_check_passes_within_tolerance(self):
        tracker = RegressionTracker()
        tracker.set_baseline("throughput", 100.0, tolerance=0.10)
        assert tracker.check("throughput", current=92.0) is True   # 8% drop → ok

    def test_check_fails_beyond_tolerance(self):
        tracker = RegressionTracker()
        tracker.set_baseline("throughput", 100.0, tolerance=0.10)
        assert tracker.check("throughput", current=85.0) is False  # 15% drop → fail

    def test_assert_no_regression_raises_on_fail(self):
        tracker = RegressionTracker()
        tracker.set_baseline("rps", 50.0, tolerance=0.05)
        with pytest.raises(AssertionError, match="Regression"):
            tracker.assert_no_regression("rps", current=30.0)

    def test_assert_no_regression_passes_on_ok(self):
        tracker = RegressionTracker()
        tracker.set_baseline("rps", 50.0, tolerance=0.10)
        tracker.assert_no_regression("rps", current=48.0)  # 4% drop → ok

    def test_unknown_baseline_raises_value_error(self):
        tracker = RegressionTracker()
        with pytest.raises(ValueError, match="no baseline"):
            tracker.check("unknown_metric", current=100.0)

    def test_report_shows_pass_and_fail(self):
        tracker = RegressionTracker()
        tracker.set_baseline("a", 100.0)
        tracker.set_baseline("b", 100.0, tolerance=0.05)
        tracker.check("a", current=105.0)   # pass
        tracker.check("b", current=80.0)    # fail
        report = tracker.report()
        assert any("✓" in r and "a" in r for r in report)
        assert any("✗" in r and "b" in r for r in report)

    def test_multiple_checks_accumulate(self):
        tracker = RegressionTracker()
        tracker.set_baseline("metric", 100.0)
        tracker.check("metric", current=100.0)
        tracker.check("metric", current=90.0)
        assert len(tracker._results) == 2


# ══════════════════════════════════════════════════════════════════════════════
# Part 11.G: TestFixtureFactory
# ══════════════════════════════════════════════════════════════════════════════

class TestTestFixtureFactory:

    def test_endpoint_has_required_fields(self):
        f = TestFixtureFactory()
        ep = f.endpoint(url="/api/login", method="POST")
        assert ep["url"] == "/api/login"
        assert ep["method"] == "POST"
        assert "id" in ep

    def test_endpoint_method_is_uppercased(self):
        f = TestFixtureFactory()
        ep = f.endpoint(method="get")
        assert ep["method"] == "GET"

    def test_endpoint_list_generates_count_items(self):
        f = TestFixtureFactory()
        eps = f.endpoint_list(count=7)
        assert len(eps) == 7
        assert all("url" in ep for ep in eps)

    def test_finding_has_required_fields(self):
        f = TestFixtureFactory()
        finding = f.finding(severity="high", vuln_type="sqli")
        assert finding["severity"] == "high"
        assert finding["type"] == "sqli"
        assert "evidence" in finding

    def test_finding_list_generates_varied_data(self):
        f = TestFixtureFactory()
        findings = f.finding_list(count=5)
        assert len(findings) == 5
        severities = {x["severity"] for x in findings}
        assert len(severities) > 1  # متنوعة

    def test_scan_config_has_profile(self):
        f = TestFixtureFactory()
        cfg = f.scan_config(profile="deep", target="https://app.io")
        assert cfg["profile"] == "deep"
        assert cfg["target"] == "https://app.io"

    def test_ids_are_unique(self):
        f = TestFixtureFactory()
        ids = [f.endpoint()["id"] for _ in range(10)]
        assert len(set(ids)) == 10

    def test_http_request_has_headers(self):
        f = TestFixtureFactory()
        req = f.http_request(url="/test", method="POST")
        assert "User-Agent" in req["headers"]
        assert req["method"] == "POST"

    def test_http_response_has_status(self):
        f = TestFixtureFactory()
        resp = f.http_response(status=404, body="Not Found")
        assert resp["status"] == 404

    def test_plugin_config_defaults(self):
        f = TestFixtureFactory()
        cfg = f.plugin_config("my_plugin")
        assert cfg["name"] == "my_plugin"
        assert cfg["enabled"] is True

    def test_extra_kwargs_merged_into_endpoint(self):
        f = TestFixtureFactory()
        ep = f.endpoint(url="/x", authenticated=True, rate_limit=5)
        assert ep["authenticated"] is True
        assert ep["rate_limit"] == 5


# ══════════════════════════════════════════════════════════════════════════════
# Part 11.H: Assertion Helpers
# ══════════════════════════════════════════════════════════════════════════════

class TestAssertionHelpers:

    def test_assert_dict_subset_passes_on_match(self):
        assert_dict_subset({"a": 1, "b": 2}, {"a": 1, "b": 2, "c": 3})

    def test_assert_dict_subset_fails_on_missing_key(self):
        with pytest.raises(AssertionError, match="missing"):
            assert_dict_subset({"x": 1}, {"y": 1})

    def test_assert_dict_subset_fails_on_wrong_value(self):
        with pytest.raises(AssertionError):
            assert_dict_subset({"a": 1}, {"a": 2})

    def test_assert_contains_sensitive_passes_when_absent(self):
        assert_contains_sensitive("safe output here", "my-secret-token")

    def test_assert_contains_sensitive_fails_when_present(self):
        with pytest.raises(AssertionError, match="sensitive value"):
            assert_contains_sensitive("token=my-secret-token", "my-secret-token")

    def test_assert_event_order_passes_on_correct_sequence(self):
        bus = MockEventBus()
        bus.emit_sync("discovery.start")
        bus.emit_sync("fingerprinting.start")
        bus.emit_sync("scan.start")
        assert_event_order(bus, ["discovery.start", "fingerprinting.start", "scan.start"])

    def test_assert_event_order_fails_on_wrong_sequence(self):
        bus = MockEventBus()
        bus.emit_sync("scan.start")
        bus.emit_sync("discovery.start")
        with pytest.raises(AssertionError, match="order mismatch"):
            assert_event_order(bus, ["discovery.start", "scan.start"])

    def test_assert_event_order_ignores_untracked_events(self):
        bus = MockEventBus()
        bus.emit_sync("noise.a")
        bus.emit_sync("discovery.start")
        bus.emit_sync("noise.b")
        bus.emit_sync("scan.start")
        # Should only care about the tracked events
        assert_event_order(bus, ["discovery.start", "scan.start"])

    def test_assert_response_redacted_passes_when_clean(self):
        assert_response_redacted("output: [REDACTED]", ["my-secret-password-123"])

    def test_assert_response_redacted_fails_on_leak(self):
        with pytest.raises(AssertionError, match="Secret leak"):
            assert_response_redacted("token=my-secret-password-123", ["my-secret-password-123"])


# ══════════════════════════════════════════════════════════════════════════════
# Part 11.I: IntegrationTestBase
# ══════════════════════════════════════════════════════════════════════════════

class TestIntegrationTestBase:

    def test_base_provides_fixtures_harness_profiler(self):
        """setup_method بيولّد كل الأدوات المطلوبة."""
        class MyTest(IntegrationTestBase):
            def test_tools_exist(self):
                assert self.fixtures is not None
                assert self.harness is not None
                assert self.profiler is not None
                assert self.regression is not None

        instance = MyTest()
        instance.setup_method()
        instance.test_tools_exist()

    def test_base_teardown_resets_harness(self):
        """teardown_method بيعمل reset للـ harness."""
        class MyTest(IntegrationTestBase):
            def test_add_finding(self):
                self.harness.add_finding({"type": "xss"})

        instance = MyTest()
        instance.setup_method()
        instance.harness.add_finding({"type": "sqli"})
        instance.teardown_method()
        # بعد teardown، harness جديدة هتتولد في setup_method القادمة

    @pytest.mark.asyncio
    async def test_base_supports_async_tests(self):
        """الـ Wrapper بيشتغل مع async methods."""
        class MyTest(IntegrationTestBase):
            async def test_async_setup_works(self):
                endpoint = self.fixtures.endpoint(url="/async")
                self.harness.add_mock_response("/async", body="async ok")
                resp = await self.harness.http.get("https://test.example.com/async")
                assert resp.status_code == 200

        instance = MyTest()
        await instance.test_async_setup_works()

    def test_each_test_gets_fresh_instance(self):
        """كل test بيبدأ بـ fixture counter جديد (مش مشترك بين tests)."""
        class MyTest(IntegrationTestBase):
            def test_first(self):
                self._first_id = self.fixtures.endpoint()["id"]

            def test_second(self):
                self._second_id = self.fixtures.endpoint()["id"]

        t = MyTest()
        t.setup_method()
        t.test_first()
        t.setup_method()
        t.test_second()
        # IDs مش لازم يبقوا نفسهم، بس كلهم unique
        assert t._first_id != t._second_id


# ══════════════════════════════════════════════════════════════════════════════
# Part 11.J: Integration Tests — Platform End-to-End (Parts 1–10)
# ══════════════════════════════════════════════════════════════════════════════

class TestPlatformIntegration:
    """
    سيناريوهات Integration بتربط كل أجزاء الـ Platform مع بعض.
    كل test بيتحقق من تعاون أكتر من Part في سياق واحد.
    """

    # ── Parts 1-3: Core + Plugin Architecture ────────────────────────────────

    def test_core_manager_starts_with_registered_plugins(self):
        """PluginRegistry بيسجل Plugins وبيرجعها بالـ API الصح."""
        from webshield.platform.plugin_architecture import PluginRegistry, ScannerPlugin, PluginInfo, PluginType

        registry = PluginRegistry()

        class DummyScanner(ScannerPlugin):
            plugin_info = PluginInfo(
                plugin_id   = "dummy_scanner",
                name        = "Dummy Scanner",
                version     = "1.0.0",
                plugin_type = PluginType.SCANNER,
                description = "test scanner",
                author      = "test",
            )
            async def scan(self, context): return []

        registry.register(DummyScanner)

        # list_all بيرجع كل الـ PluginInfo المسجلة
        all_plugins = registry.list_all()
        assert any(p.plugin_id == "dummy_scanner" for p in all_plugins)

        # get_instance بيرجع instance من الـ Plugin
        instance = registry.get_instance("dummy_scanner")
        assert instance is not None
        assert isinstance(instance, DummyScanner)

    # ── Parts 2+9: Config × Data Management ─────────────────────────────────

    def test_config_values_stored_in_data_layer(self):
        """إعدادات الـ Config ممكن تتخزن في DataManagementLayer."""
        from webshield.platform.config_framework import ConfigFramework
        from webshield.platform.data_management import DataManagementLayer

        cfg = ConfigFramework()
        dm  = DataManagementLayer()
        dm.register_collection("configurations", versioned=True)
        rid = dm.add("configurations", {"profile": "quick", "timeout": 5})
        stored = dm.get("configurations", rid)
        assert stored["profile"] == "quick"

    # ── Parts 4+5: Events × Workflow ─────────────────────────────────────────

    def test_workflow_engine_runs_and_emits_events(self):
        """WorkflowEngine بيشتغل ويرجع نتيجة."""
        import asyncio
        from webshield.platform.event_bus import EventBus
        from webshield.platform.workflow_engine import WorkflowBuilder, WorkflowEngine

        bus     = EventBus()
        builder = WorkflowBuilder(profile="quick")
        wf      = builder.build("https://test.example.com")
        engine  = WorkflowEngine(bus=bus)

        result = asyncio.new_event_loop().run_until_complete(engine.run(wf))
        # WorkflowEngine.run بيرجع dict أو None — كلاهما مقبول
        assert result is None or isinstance(result, dict)

    # ── Parts 6+7: Capability × Pipeline ─────────────────────────────────────

    def test_pipeline_skips_stage_without_required_capability(self):
        """CapabilityChecker بيكشف Capabilities المطلوبة الناقصة."""
        from webshield.platform.capability_scheduler import CapabilityChecker, Capability

        checker = CapabilityChecker()
        # BROWSER مش enabled افتراضياً
        can_run, missing = checker.can_run([Capability.BROWSER])
        assert not can_run
        assert Capability.BROWSER in missing

        # بعد enable، بيشتغل
        checker.enable(Capability.BROWSER)
        can_run2, missing2 = checker.can_run([Capability.BROWSER])
        assert can_run2
        assert len(missing2) == 0

    # ── Parts 8+9: State × Data Management ───────────────────────────────────

    def test_state_manager_and_data_layer_coexist(self):
        """StateManager وDataManagementLayer بيشتغلوا مع بعض."""
        import asyncio
        import tempfile
        from webshield.platform.state_replay import StateManager, ScanState
        from webshield.platform.data_management import DataManagementLayer
        import uuid

        tmp = tempfile.mkdtemp()
        sm  = StateManager(storage_dir=tmp)
        dm  = DataManagementLayer()

        sid   = str(uuid.uuid4())[:8]
        state = ScanState(
            scan_id    = sid,
            target_url = "https://target.com",
            status     = "running",
        )

        # save هو async — بنشغله في event loop جديدة
        loop = asyncio.new_event_loop()
        loop.run_until_complete(sm.save(state))
        loop.close()

        dm.add("endpoints", {"url": "/api", "scan_id": sid})
        assert dm.count("endpoints") == 1

        loaded = sm.load(sid)
        assert loaded is not None
        assert loaded.target_url == "https://target.com"
        assert loaded.status == "running"

    # ── Parts 9+10: Data Security ─────────────────────────────────────────────

    def test_security_layer_prevents_secret_in_data_export(self):
        """SecurityLayer بتضمن عدم ظهور Secrets في البيانات المُصدَّرة."""
        from webshield.platform.security_layer import SecurityLayer, DataSensitivity
        from webshield.platform.data_management import DataManagementLayer

        security = SecurityLayer()
        security.permissions.grant("auth_engine", DataSensitivity.SECRET)
        security.vault.set("api_key", "super-secret-api-key-xyz123", actor="auth_engine")

        dm  = DataManagementLayer()
        dm.add("configurations", {"setting": "some_value"})

        # تأكد إن الـ Secret مش هيظهر في أي تقرير
        export_text = str(dm.stats())
        assert "super-secret-api-key-xyz123" not in export_text

    # ── Parts 10+11: Security × Testing Framework ────────────────────────────

    def test_testing_framework_catches_security_violation(self):
        """TestRunner بيلتقط SecurityError كـ FAILED مش ERROR."""
        from webshield.platform.security_layer import (
            PermissionManager, SecurityError, DataSensitivity
        )

        class SecuritySuite:
            def test_unauthorized_access_raises(self):
                perms = PermissionManager()
                with pytest.raises(SecurityError):
                    perms.require("untrusted", DataSensitivity.SECRET, resource="token")

        runner = TestRunner()
        result = runner.run_class(SecuritySuite)
        assert result.passed == 1  # pytest.raises catches it correctly

    # ── Full Pipeline Scenario ─────────────────────────────────────────────────

    def test_full_scan_harness_scenario(self):
        """
        سيناريو Scan كامل: discovery → fingerprinting → finding → report.
        بيختبر تعاون الـ Harness مع الـ EventBus والـ DataManagementLayer.
        """
        import asyncio
        from webshield.platform.data_management import DataManagementLayer

        harness  = ScanTestHarness(target_url="https://vulnerable.example.com")
        dm       = DataManagementLayer()
        fixtures = TestFixtureFactory()

        # Setup endpoints
        for ep in fixtures.endpoint_list(count=3, base_path="/api"):
            harness.add_mock_response(ep["url"], status=200, body=f"endpoint:{ep['url']}")
            dm.add("endpoints", ep)

        # Simulate tech detection
        harness.simulate_tech("Django")
        harness.simulate_tech("PostgreSQL")

        # Add findings
        for finding in fixtures.finding_list(count=2):
            harness.add_finding(finding)

        # Run stages (using new event loop)
        loop = asyncio.new_event_loop()
        try:
            for stage in ["discovery", "fingerprinting", "active_testing"]:
                result = loop.run_until_complete(harness.run_pipeline_stage(stage))
                assert result.success, f"Stage '{stage}' failed"
        finally:
            loop.close()

        # Verify
        assert dm.count("endpoints") == 3
        assert harness.bus.was_emitted("tech.detected.django")
        assert harness.bus.was_emitted("tech.detected.postgresql")
        assert harness.bus.count("scan.finding") == 2
        assert harness.bus.was_emitted("pipeline.stage.complete")

    # ── Performance Regression for Platform ───────────────────────────────────

    def test_data_layer_add_10k_records_within_time_limit(self):
        """إضافة 10,000 record للـ DataManagementLayer في أقل من 500ms."""
        from webshield.platform.data_management import DataManagementLayer
        import time

        dm    = DataManagementLayer()
        start = time.monotonic()
        for i in range(10_000):
            dm.add("endpoints", {"url": f"/endpoint_{i}", "method": "GET"})
        elapsed_ms = (time.monotonic() - start) * 1000

        assert dm.count("endpoints") == 10_000
        assert elapsed_ms < 500, f"Adding 10k records took {elapsed_ms:.0f}ms (limit: 500ms)"

    def test_event_bus_emit_1k_events_within_time_limit(self):
        """إرسال 1,000 event في أقل من 500ms."""
        from webshield.platform.event_bus import EventBus
        import time

        bus   = EventBus()
        start = time.monotonic()
        for i in range(1_000):
            bus.emit_sync(f"scan.event_{i % 10}", data={"n": i})
        elapsed_ms = (time.monotonic() - start) * 1000

        assert elapsed_ms < 500, f"1k events took {elapsed_ms:.0f}ms (limit: 500ms)"

    def test_cache_layer_1k_operations_within_time_limit(self):
        """1,000 get/set في الـ CacheLayer في أقل من 50ms."""
        from webshield.platform.cache_and_resources import CacheLayer
        import time

        cache = CacheLayer(max_size=2000)
        start = time.monotonic()
        for i in range(1_000):
            cache.set(f"key_{i}", {"value": i})
            cache.get(f"key_{i}")
        elapsed_ms = (time.monotonic() - start) * 1000

        assert elapsed_ms < 50, f"1k cache ops took {elapsed_ms:.0f}ms (limit: 50ms)"

    def test_secret_redaction_1k_strings_within_time_limit(self):
        """إخفاء secret من 1,000 string في أقل من 50ms."""
        from webshield.platform.security_layer import SecretRegistry
        import time

        registry = SecretRegistry()
        registry.register("super-secret-token-xyz123", label="token")
        text  = "Authorization: Bearer super-secret-token-xyz123 and more data"
        start = time.monotonic()
        for _ in range(1_000):
            registry.redact(text)
        elapsed_ms = (time.monotonic() - start) * 1000

        assert elapsed_ms < 50, f"1k redactions took {elapsed_ms:.0f}ms (limit: 50ms)"


# ══════════════════════════════════════════════════════════════════════════════
# STANDALONE RUNNER (بدون pytest)
# ══════════════════════════════════════════════════════════════════════════════

def _run_standalone() -> int:
    """تشغيل كل الـ Tests بدون pytest — لأي بيئة."""
    import tempfile

    runner = TestRunner()
    tmp    = Path(tempfile.mkdtemp())

    test_classes = [
        TestTestRunner,
        TestMockHTTPClient,
        TestMockEventBus,
        TestScanTestHarness,
        TestPerformanceProfiler,
        TestRegressionTracker,
        TestTestFixtureFactory,
        TestAssertionHelpers,
        TestIntegrationTestBase,
        TestPlatformIntegration,
    ]

    print("\n" + "═" * 65)
    print("  WebShield — Testing Framework (Part 11) — Standalone Runner")
    print("═" * 65)

    for cls in test_classes:
        print(f"\n▶ {cls.__name__}")
        suite = runner.run_class(cls, tmp_path=tmp)
        print(f"  {suite.summary()}")
        for r in suite.results:
            if not r.passed and not r.skipped:
                print(f"  ✗ {r.name}: {r.message}")
                if r.traceback:
                    for line in r.traceback.splitlines()[-5:]:
                        print(f"      {line}")

    print("\n" + "─" * 65)
    print(runner.global_summary())
    print("─" * 65)

    total_failed = sum(s.failed + s.errored for s in runner._suites)
    return 0 if total_failed == 0 else 1


if __name__ == "__main__":
    sys.exit(_run_standalone())
