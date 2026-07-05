"""
WebShield Tests — Phase 1, Parts 12 & 13
==========================================
اختبارات شاملة لـ:
    - Developer SDK  (Part 12): ScannerSDK, PayloadSDK, ReporterSDK, WorkflowSDK, SDKBuilder
    - Integration Layer (Part 13): CIIntegration, DockerIntegration, TicketIntegration,
                                    WebhookDispatcher, ExportManager, IntegrationRegistry

يشتغل بـ:
    pytest tests/test_platform_parts12_13.py -v --asyncio-mode=auto
أو بدون pytest:
    python tests/test_platform_parts12_13.py
"""
from __future__ import annotations
import asyncio
import json
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "stubs"))
sys.path.insert(1, str(Path(__file__).parent.parent))

from webshield.platform.developer_sdk import (
    SDKSeverity, SDKFinding, SDKResult, SDKContext,
    PluginManifest, ScannerSDK, PayloadSDK, ReporterSDK,
    WorkflowSDK, SDKBuilder, validate_plugin,
    SDKError, PluginValidationError,
)
from webshield.platform.integration_layer import (
    CIExitCode, CIPolicy, CIIntegration,
    DockerIntegration,
    TicketIntegration, TicketTemplate,
    WebhookConfig, WebhookDispatcher,
    ExportFormat, ExportManager,
    IntegrationRegistry, IntegrationConfig,
    IntegrationResult, IntegrationStatus,
)


# ── Helpers ───────────────────────────────────────────────────────────────────

def _ctx(target: str = "https://target.example.com") -> SDKContext:
    return SDKContext(scan_id="test001", target_url=target)


def _findings(n: int = 3) -> list:
    sev = [SDKSeverity.CRITICAL, SDKSeverity.HIGH, SDKSeverity.MEDIUM,
           SDKSeverity.LOW, SDKSeverity.INFO]
    return [
        SDKFinding(
            title       = f"Finding {i}",
            severity    = sev[i % len(sev)],
            url         = f"https://target.example.com/endpoint_{i}",
            description = f"Description for finding {i}",
            evidence    = f"<script>alert({i})</script>",
            remediation = "Fix this",
            cwe         = 79 + i,
        )
        for i in range(n)
    ]


# ══════════════════════════════════════════════════════════════════════════════
# Part 12.A: SDKFinding & SDKResult
# ══════════════════════════════════════════════════════════════════════════════

class TestSDKFindingAndResult:

    def test_finding_has_auto_id_and_timestamp(self):
        f = SDKFinding(title="XSS Found", severity=SDKSeverity.HIGH)
        assert len(f.finding_id) == 8
        assert "T" in f.discovered_at  # ISO format

    def test_result_add_finding(self):
        result = SDKResult(plugin_id="test")
        f = result.add_finding(title="SQLi", severity=SDKSeverity.CRITICAL, url="/login")
        assert result.has_findings
        assert result.critical_count == 1
        assert f.url == "/login"

    def test_result_counts_by_severity(self):
        result = SDKResult(plugin_id="test")
        result.add_finding(title="C1", severity=SDKSeverity.CRITICAL)
        result.add_finding(title="C2", severity=SDKSeverity.CRITICAL)
        result.add_finding(title="H1", severity=SDKSeverity.HIGH)
        assert result.critical_count == 2
        assert result.high_count == 1

    def test_result_no_findings_initially(self):
        result = SDKResult(plugin_id="test")
        assert not result.has_findings
        assert result.critical_count == 0

    def test_finding_extra_fields(self):
        f = SDKFinding(title="Test", extra={"payload": "<img>", "param": "q"})
        assert f.extra["payload"] == "<img>"

    def test_finding_cwe_and_cvss(self):
        f = SDKFinding(title="SQLi", cwe=89, cvss=9.8)
        assert f.cwe == 89
        assert f.cvss == 9.8


# ══════════════════════════════════════════════════════════════════════════════
# Part 12.B: SDKContext
# ══════════════════════════════════════════════════════════════════════════════

class TestSDKContext:

    def test_context_has_required_fields(self):
        ctx = _ctx()
        assert ctx.scan_id == "test001"
        assert ctx.target_url == "https://target.example.com"

    def test_has_tech_false_when_empty(self):
        ctx = _ctx()
        assert not ctx.has_tech("Django")

    def test_has_tech_true_when_detected(self):
        ctx = _ctx()
        ctx.fingerprints["technologies"] = ["Django 4.2", "PostgreSQL"]
        assert ctx.has_tech("Django")
        assert ctx.has_tech("postgresql")  # case-insensitive

    def test_get_endpoints_by_method(self):
        ctx = _ctx()
        ctx.endpoints = [
            {"url": "/api/users", "method": "GET"},
            {"url": "/api/create", "method": "POST"},
            {"url": "/api/list",   "method": "GET"},
        ]
        gets = ctx.get_endpoints_by_method("GET")
        assert len(gets) == 2
        posts = ctx.get_endpoints_by_method("POST")
        assert len(posts) == 1

    def test_get_config_with_default(self):
        ctx = _ctx()
        ctx.config = {"timeout": 30}
        assert ctx.get_config("timeout") == 30
        assert ctx.get_config("missing", default="fallback") == "fallback"

    def test_emit_with_bus(self):
        from webshield.platform.testing_framework import MockEventBus
        bus = MockEventBus()
        ctx = _ctx()
        ctx._bus = bus
        ctx.emit("scan.start", data={"target": ctx.target_url})
        assert bus.was_emitted("scan.start")

    def test_store_with_data_layer(self):
        from webshield.platform.data_management import DataManagementLayer
        dm  = DataManagementLayer()
        ctx = _ctx()
        ctx._dm = dm
        rid = ctx.store("endpoints", {"url": "/api"})
        assert dm.count("endpoints") == 1


# ══════════════════════════════════════════════════════════════════════════════
# Part 12.C: PluginManifest & validate_plugin
# ══════════════════════════════════════════════════════════════════════════════

class TestPluginManifestAndValidation:

    def _make_scanner(self, plugin_id="test_scanner", version="1.0.0"):
        @ScannerSDK.scanner(plugin_id=plugin_id, name="Test Scanner", version=version)
        async def scan(ctx, result):
            pass
        return scan()

    def test_manifest_to_plugin_info(self):
        m    = PluginManifest(plugin_id="my_scan", name="My Scanner")
        info = m.to_plugin_info()
        assert info.plugin_id == "my_scan"
        assert info.name      == "My Scanner"

    def test_validate_passes_for_valid_scanner(self):
        scanner = self._make_scanner()
        validate_plugin(scanner)  # should not raise

    def test_validate_fails_missing_plugin_id(self):
        scanner = self._make_scanner()
        scanner.manifest.plugin_id = ""
        with pytest.raises(PluginValidationError, match="plugin_id"):
            validate_plugin(scanner)

    def test_validate_fails_bad_version(self):
        scanner = self._make_scanner(version="v1.0")
        with pytest.raises(PluginValidationError, match="version"):
            validate_plugin(scanner)

    def test_validate_passes_good_semver(self):
        scanner = self._make_scanner(version="2.3.1")
        validate_plugin(scanner)  # no raise

    def test_manifest_safe_to_run_default_true(self):
        m = PluginManifest(plugin_id="safe", name="Safe")
        assert m.safe_to_run is True


# ══════════════════════════════════════════════════════════════════════════════
# Part 12.D: ScannerSDK
# ══════════════════════════════════════════════════════════════════════════════

class TestScannerSDK:

    @pytest.mark.asyncio
    async def test_decorator_creates_working_scanner(self):
        @ScannerSDK.scanner("xss_test", "XSS Test Scanner", version="1.0.0")
        async def scan(ctx: SDKContext, result: SDKResult) -> None:
            result.add_finding(
                title    = "Reflected XSS",
                severity = SDKSeverity.HIGH,
                url      = ctx.target_url + "/search",
            )

        scanner = scan()
        ctx     = _ctx()
        result  = await scanner.run(ctx)
        assert result.has_findings
        assert result.high_count == 1
        assert result.findings[0].title == "Reflected XSS"

    @pytest.mark.asyncio
    async def test_scanner_result_has_duration(self):
        @ScannerSDK.scanner("timing_test", "Timing Test")
        async def scan(ctx, result):
            await asyncio.sleep(0.01)

        scanner = scan()
        result  = await scanner.run(_ctx())
        assert result.duration_ms >= 5

    @pytest.mark.asyncio
    async def test_scanner_can_add_multiple_findings(self):
        @ScannerSDK.scanner("multi_find", "Multi Finding Scanner")
        async def scan(ctx, result):
            for i in range(5):
                result.add_finding(title=f"Finding {i}", severity=SDKSeverity.MEDIUM)

        scanner = scan()
        result  = await scanner.run(_ctx())
        assert len(result.findings) == 5

    def test_scanner_has_correct_manifest(self):
        @ScannerSDK.scanner("manifest_test", "Manifest Test", version="2.0.0",
                             description="Tests manifest", author="Tester")
        async def scan(ctx, result): pass

        scanner = scan()
        assert scanner.manifest.plugin_id   == "manifest_test"
        assert scanner.manifest.version     == "2.0.0"
        assert scanner.manifest.description == "Tests manifest"
        assert scanner.manifest.author      == "Tester"

    @pytest.mark.asyncio
    async def test_scanner_condition_on_tech(self):
        """Scanner بيشتغل بس لو tech معينة موجودة."""
        calls = []

        @ScannerSDK.scanner("django_scanner", "Django Scanner")
        async def scan(ctx, result):
            if not ctx.has_tech("django"):
                return
            calls.append("ran")
            result.add_finding(title="Django Debug Mode", severity=SDKSeverity.HIGH)

        scanner = scan()

        # بدون Django
        ctx1 = _ctx()
        r1   = await scanner.run(ctx1)
        assert len(r1.findings) == 0
        assert len(calls) == 0

        # مع Django
        ctx2 = _ctx()
        ctx2.fingerprints["technologies"] = ["Django 4.2"]
        r2   = await scanner.run(ctx2)
        assert len(r2.findings) == 1

    def test_to_plugin_class_creates_valid_class(self):
        @ScannerSDK.scanner("cls_test", "Class Test")
        async def scan(ctx, result): pass

        scanner    = scan()
        plugin_cls = scanner.to_plugin_class()
        assert plugin_cls.plugin_info.plugin_id == "cls_test"

    def test_register_in_plugin_registry(self):
        from webshield.platform.plugin_architecture import PluginRegistry

        @ScannerSDK.scanner("reg_test", "Registry Test")
        async def scan(ctx, result): pass

        scanner  = scan()
        registry = PluginRegistry()
        scanner.register(registry)
        assert any(p.plugin_id == "reg_test" for p in registry.list_all())


# ══════════════════════════════════════════════════════════════════════════════
# Part 12.E: PayloadSDK
# ══════════════════════════════════════════════════════════════════════════════

class TestPayloadSDK:

    def test_xss_returns_list(self):
        sdk      = PayloadSDK()
        payloads = sdk.xss()
        assert isinstance(payloads, list)
        assert len(payloads) > 0
        assert any("<script>" in p for p in payloads)

    def test_xss_count_limits(self):
        sdk      = PayloadSDK()
        payloads = sdk.xss(count=3)
        assert len(payloads) == 3

    def test_xss_evasion_adds_more_variants(self):
        sdk      = PayloadSDK()
        normal   = sdk.xss(evasion=False)
        evaded   = sdk.xss(evasion=True)
        assert len(evaded) > len(normal)

    def test_sqli_returns_payloads(self):
        sdk = PayloadSDK()
        assert len(sdk.sqli()) > 0

    def test_ssti_returns_template_payloads(self):
        sdk = PayloadSDK()
        p   = sdk.ssti()
        assert any("{{7*7}}" in x for x in p)

    def test_cmdi_returns_payloads(self):
        sdk = PayloadSDK()
        assert any("id" in p for p in sdk.cmdi())

    def test_path_traversal_returns_payloads(self):
        sdk = PayloadSDK()
        assert any("etc/passwd" in p for p in sdk.path_traversal())

    def test_custom_payloads(self):
        sdk    = PayloadSDK()
        result = sdk.custom(["payload1", "payload2"])
        assert "payload1" in result
        assert "payload2" in result

    def test_inject_into_url_replaces_param(self):
        sdk     = PayloadSDK()
        url     = "https://example.com/search?q=hello&page=1"
        payload = "PAYLOAD_TEST_XSS"
        result  = sdk.inject_into_url(url, payload, param="q")
        assert payload in result
        assert "search" in result

    def test_inject_into_url_without_param(self):
        sdk    = PayloadSDK()
        url    = "https://example.com/search?q=test"
        result = sdk.inject_into_url(url, "PAYLOAD")
        assert "PAYLOAD" in result

    def test_global_evasion_flag(self):
        sdk      = PayloadSDK(enable_evasion=True)
        payloads = sdk.xss()
        assert len(payloads) > 5  # evasion variants added


# ══════════════════════════════════════════════════════════════════════════════
# Part 12.F: ReporterSDK
# ══════════════════════════════════════════════════════════════════════════════

class TestReporterSDK:

    def _make_reporter(self):
        class TextReporter(ReporterSDK):
            format_name    = "text"
            file_extension = ".txt"

            def render(self, findings, metadata):
                lines = [f"# Report: {metadata.get('target', 'N/A')}"]
                for f in findings:
                    lines.append(f"[{f.severity.value.upper()}] {f.title} — {f.url}")
                return "\n".join(lines)

        return TextReporter()

    def test_render_returns_string(self):
        reporter = self._make_reporter()
        output   = reporter.render(_findings(3), {"target": "https://example.com"})
        assert isinstance(output, str)
        assert "Finding 0" in output

    def test_save_writes_file(self, tmp_path):
        reporter = self._make_reporter()
        path     = reporter.save(_findings(2), tmp_path, metadata={"scan_id": "abc"})
        assert path.exists()
        assert path.suffix == ".txt"
        content = path.read_text()
        assert "Finding" in content

    def test_render_summary(self):
        reporter = self._make_reporter()
        findings = _findings(5)
        summary  = reporter.render_summary(findings)
        assert "Total findings: 5" in summary

    def test_reporter_without_render_raises(self):
        reporter = ReporterSDK()
        with pytest.raises(NotImplementedError):
            reporter.render([], {})


# ══════════════════════════════════════════════════════════════════════════════
# Part 12.G: WorkflowSDK
# ══════════════════════════════════════════════════════════════════════════════

class TestWorkflowSDK:

    @pytest.mark.asyncio
    async def test_workflow_runs_steps_in_order(self):
        order = []
        wf    = WorkflowSDK("test_wf")

        async def step_a(ctx): order.append("a")
        async def step_b(ctx): order.append("b")

        wf.step("a", step_a)
        wf.step("b", step_b, depends_on=["a"])

        await wf.run(_ctx())
        assert order == ["a", "b"]

    @pytest.mark.asyncio
    async def test_workflow_skips_step_when_condition_false(self):
        ran = []
        wf  = WorkflowSDK("cond_wf")

        async def only_if_django(ctx): ran.append("ran")

        wf.step("check", only_if_django, condition=lambda ctx: ctx.has_tech("django"))
        await wf.run(_ctx())
        assert len(ran) == 0

    @pytest.mark.asyncio
    async def test_workflow_runs_step_when_condition_true(self):
        ran = []
        wf  = WorkflowSDK("cond_wf2")

        async def only_if_api(ctx): ran.append("ran")

        ctx = _ctx()
        ctx.fingerprints["technologies"] = ["Django"]
        wf.step("check", only_if_api, condition=lambda c: c.has_tech("django"))
        await wf.run(ctx)
        assert len(ran) == 1

    @pytest.mark.asyncio
    async def test_workflow_handles_sync_steps(self):
        results = []
        wf      = WorkflowSDK("sync_wf")

        def sync_step(ctx): results.append("sync")

        wf.step("sync", sync_step)
        await wf.run(_ctx())
        assert results == ["sync"]

    @pytest.mark.asyncio
    async def test_workflow_returns_completed_steps(self):
        wf = WorkflowSDK("result_wf")

        async def step_a(ctx): return {"found": 5}

        wf.step("discovery", step_a)
        completed = await wf.run(_ctx())
        assert "discovery" in completed
        assert completed["discovery"]["found"] == 5

    def test_workflow_step_names(self):
        wf = WorkflowSDK("names_wf")
        wf.step("a", lambda ctx: None)
        wf.step("b", lambda ctx: None)
        assert wf.step_names == ["a", "b"]
        assert wf.step_count == 2

    @pytest.mark.asyncio
    async def test_workflow_emits_events_via_context(self):
        from webshield.platform.testing_framework import MockEventBus
        bus = MockEventBus()
        ctx = _ctx()
        ctx._bus = bus

        wf = WorkflowSDK("event_wf")
        async def step(c): pass
        wf.step("discovery", step)

        await wf.run(ctx)
        assert bus.was_emitted("workflow.step.complete")


# ══════════════════════════════════════════════════════════════════════════════
# Part 12.H: SDKBuilder
# ══════════════════════════════════════════════════════════════════════════════

class TestSDKBuilder:

    @pytest.mark.asyncio
    async def test_builder_creates_working_scanner(self):
        async def my_scan(ctx, result):
            result.add_finding(title="Test Finding", severity=SDKSeverity.LOW)

        scanner = (
            SDKBuilder()
            .plugin_id("builder_test")
            .name("Builder Test Scanner")
            .version("1.0.0")
            .description("Built via SDKBuilder")
            .author("Test Author")
            .tags(["test", "builder"])
            .scan_logic(my_scan)
            .build()
        )

        result = await scanner.run(_ctx())
        assert result.has_findings
        assert result.findings[0].title == "Test Finding"

    def test_builder_fails_without_plugin_id(self):
        with pytest.raises(SDKError, match="plugin_id"):
            SDKBuilder().name("Test").scan_logic(lambda ctx, r: None).build()

    def test_builder_fails_without_scan_logic(self):
        with pytest.raises(SDKError, match="scan_logic"):
            SDKBuilder().plugin_id("x").name("Test").build()

    def test_builder_validates_on_build(self):
        async def scan(ctx, result): pass
        scanner = (
            SDKBuilder()
            .plugin_id("valid_builder")
            .name("Valid")
            .version("1.0.0")
            .scan_logic(scan)
            .build()
        )
        assert scanner.manifest.plugin_id == "valid_builder"


# ══════════════════════════════════════════════════════════════════════════════
# Part 13.A: CIIntegration
# ══════════════════════════════════════════════════════════════════════════════

class TestCIIntegration:

    def test_evaluate_policy_no_findings_returns_success(self):
        ci    = CIIntegration()
        code, msg = ci.evaluate_policy([])
        assert code == CIExitCode.SUCCESS
        assert "no findings" in msg.lower()

    def test_evaluate_policy_critical_exceeds_threshold(self):
        ci = CIIntegration(config={"fail_on_critical": True, "threshold_critical": 0})
        findings = [SDKFinding(title="C", severity=SDKSeverity.CRITICAL, url="/")]
        code, msg = ci.evaluate_policy(findings)
        assert code == CIExitCode.THRESHOLD_MET
        assert "CRITICAL" in msg

    def test_evaluate_policy_findings_within_threshold(self):
        ci = CIIntegration(config={"fail_on_critical": True, "threshold_critical": 5})
        findings = [SDKFinding(title="C", severity=SDKSeverity.CRITICAL, url="/")]
        code, msg = ci.evaluate_policy(findings)
        assert code == CIExitCode.FINDINGS  # within threshold

    def test_format_output_generic(self):
        ci = CIIntegration()
        findings = [SDKFinding(title="XSS Found", severity=SDKSeverity.HIGH, url="/search")]
        output = ci.format_output(findings, platform="generic")
        assert "XSS Found" in output
        assert "HIGH" in output

    def test_format_output_github_annotations(self):
        ci = CIIntegration()
        findings = [SDKFinding(title="SQLi", severity=SDKSeverity.CRITICAL, url="/api")]
        output = ci.format_output(findings, platform="github")
        assert "::error" in output
        assert "SQLi" in output

    def test_format_output_no_findings_notice(self):
        ci = CIIntegration()
        output = ci.format_output([], platform="github")
        assert "::notice" in output

    def test_format_output_gitlab(self):
        ci = CIIntegration()
        findings = [SDKFinding(title="CORS Issue", severity=SDKSeverity.MEDIUM, url="/api")]
        output = ci.format_output(findings, platform="gitlab")
        assert "CORS Issue" in output

    @pytest.mark.asyncio
    async def test_run_returns_integration_result(self):
        ci     = CIIntegration()
        result = await ci.run(_findings(2))
        assert isinstance(result, IntegrationResult)
        assert "exit_code" in result.data
        assert "findings_count" in result.data

    @pytest.mark.asyncio
    async def test_run_success_when_below_threshold(self):
        ci     = CIIntegration(config={"fail_on_critical": True, "threshold_critical": 10})
        result = await ci.run([SDKFinding(title="C", severity=SDKSeverity.CRITICAL, url="/")])
        assert result.success  # 1 critical, threshold is 10


# ══════════════════════════════════════════════════════════════════════════════
# Part 13.B: DockerIntegration
# ══════════════════════════════════════════════════════════════════════════════

class TestDockerIntegration:

    def test_generate_compose_contains_target(self):
        docker = DockerIntegration()
        compose = docker.generate_compose("https://app.example.com", profile="deep")
        assert "https://app.example.com" in compose
        assert "webshield" in compose
        assert "deep" in compose

    def test_generate_compose_has_volumes(self):
        docker  = DockerIntegration()
        compose = docker.generate_compose("https://app.example.com")
        assert "volumes:" in compose

    def test_generate_kubernetes_job(self):
        docker = DockerIntegration()
        k8s    = docker.generate_kubernetes_job("https://app.example.com", namespace="staging")
        assert "staging" in k8s
        assert "webshield" in k8s
        assert "batch/v1" in k8s
        assert "https://app.example.com" in k8s

    def test_generate_dockerfile(self):
        docker  = DockerIntegration()
        df      = docker.generate_dockerfile()
        assert "FROM python" in df
        assert "COPY requirements.txt" in df
        assert "ENTRYPOINT" in df

    @pytest.mark.asyncio
    async def test_run_returns_configs(self):
        docker = DockerIntegration()
        result = await docker.run([], metadata={"target_url": "https://app.io"})
        assert result.success
        assert "compose"    in result.data
        assert "k8s_job"    in result.data
        assert "dockerfile" in result.data


# ══════════════════════════════════════════════════════════════════════════════
# Part 13.C: TicketIntegration
# ══════════════════════════════════════════════════════════════════════════════

class TestTicketIntegration:

    def test_build_ticket_github_format(self):
        tickets = TicketIntegration(platform="github")
        f = SDKFinding(title="SQLi", severity=SDKSeverity.CRITICAL,
                       url="/login", description="SQL injection found",
                       evidence="' OR 1=1--", cwe=89)
        t = tickets.build_ticket(f)
        assert "SQLi" in t.title
        assert "CWE-89" in t.body
        assert "security" in t.labels
        assert "severity:critical" in t.labels

    def test_build_ticket_jira_format(self):
        tickets = TicketIntegration(platform="jira")
        f = SDKFinding(title="XSS", severity=SDKSeverity.HIGH, url="/search")
        t = tickets.build_ticket(f)
        assert "h2." in t.body   # Jira markup
        assert "XSS" in t.body

    def test_build_tickets_filters_by_severity(self):
        tickets = TicketIntegration()
        findings = _findings(5)
        # Only CRITICAL and HIGH should get tickets (min=HIGH)
        result = tickets.build_tickets_for_findings(findings, min_severity=SDKSeverity.HIGH)
        for t in result:
            assert "critical" in t.priority or "high" in t.priority

    def test_ticket_title_has_severity_emoji(self):
        tickets = TicketIntegration(platform="github")
        f = SDKFinding(title="Test", severity=SDKSeverity.CRITICAL, url="/")
        t = tickets.build_ticket(f)
        assert "🔴" in t.title

    @pytest.mark.asyncio
    async def test_run_returns_ticket_data(self):
        tickets = TicketIntegration()
        result  = await tickets.run(_findings(3))
        assert result.success
        assert "tickets" in result.data
        assert "tickets_count" in result.data


# ══════════════════════════════════════════════════════════════════════════════
# Part 13.D: WebhookDispatcher
# ══════════════════════════════════════════════════════════════════════════════

class TestWebhookDispatcher:

    def test_add_webhook_returns_self(self):
        d = WebhookDispatcher()
        result = d.add_webhook("https://hooks.slack.com/test")
        assert result is d  # fluent

    def test_webhook_count(self):
        d = WebhookDispatcher()
        d.add_webhook("https://wh1.example.com")
        d.add_webhook("https://wh2.example.com")
        assert d.webhook_count == 2

    def test_build_json_payload(self):
        d  = WebhookDispatcher()
        wh = WebhookConfig(url="https://example.com", format="json",
                           min_severity=SDKSeverity.LOW)
        payload = d.build_payload(wh, _findings(2), {"target_url": "https://target.com"})
        assert "findings" in payload
        assert payload["target"] == "https://target.com"

    def test_build_slack_payload(self):
        d  = WebhookDispatcher()
        wh = WebhookConfig(url="https://hooks.slack.com", format="slack",
                           min_severity=SDKSeverity.LOW)
        payload = d.build_payload(wh, _findings(2), {"target_url": "https://t.com"})
        assert "attachments" in payload
        assert payload["attachments"][0]["title"] is not None

    def test_build_teams_payload(self):
        d  = WebhookDispatcher()
        wh = WebhookConfig(url="https://teams.webhook", format="teams",
                           min_severity=SDKSeverity.LOW)
        payload = d.build_payload(wh, _findings(2), {})
        assert "@type" in payload
        assert "MessageCard" in payload["@type"]

    def test_severity_filter_in_payload(self):
        """Webhook بيحجب الـ findings الأقل من الـ min_severity."""
        d  = WebhookDispatcher()
        wh = WebhookConfig(url="https://example.com", format="json",
                           min_severity=SDKSeverity.CRITICAL)
        findings = [
            SDKFinding(title="C", severity=SDKSeverity.CRITICAL, url="/"),
            SDKFinding(title="M", severity=SDKSeverity.MEDIUM, url="/"),
        ]
        payload = d.build_payload(wh, findings, {})
        assert len(payload["findings"]) == 1
        assert payload["findings"][0]["title"] == "C"

    @pytest.mark.asyncio
    async def test_run_prepares_all_payloads(self):
        d = WebhookDispatcher()
        d.add_webhook("https://wh1.example.com", format="json")
        d.add_webhook("https://wh2.example.com", format="slack")
        result = await d.run(_findings(2), metadata={"target_url": "https://t.com"})
        assert result.success
        assert result.data["total"] == 2

    @pytest.mark.asyncio
    async def test_disabled_webhook_skipped(self):
        d  = WebhookDispatcher()
        wh = WebhookConfig(url="https://disabled.example.com", enabled=False)
        d._webhooks.append(wh)
        result = await d.run(_findings(1))
        assert result.data["total"] == 0


# ══════════════════════════════════════════════════════════════════════════════
# Part 13.E: ExportManager
# ══════════════════════════════════════════════════════════════════════════════

class TestExportManager:

    def test_render_json(self):
        em      = ExportManager()
        output  = em._render_json(_findings(3), {"scan_id": "x1", "target_url": "https://t.com"})
        data    = json.loads(output)
        assert data["schema"]  == "webshield/findings/v1"
        assert data["target"]  == "https://t.com"
        assert len(data["findings"]) == 3
        assert data["summary"]["total"] == 3

    def test_render_csv(self):
        em  = ExportManager()
        csv = em._render_csv(_findings(2), {})
        assert "title" in csv
        assert "severity" in csv
        assert "Finding 0" in csv

    def test_render_sarif_valid_structure(self):
        em    = ExportManager()
        sarif = json.loads(em._render_sarif(_findings(2), {}))
        assert sarif["version"]   == "2.1.0"
        assert "runs"             in sarif
        assert "results"          in sarif["runs"][0]
        assert "tool"             in sarif["runs"][0]

    def test_render_junit_xml(self):
        em  = ExportManager()
        xml = em._render_junit(_findings(3), {})
        assert "<?xml" in xml
        assert "testsuite" in xml
        assert "testcase" in xml

    def test_render_html(self):
        em   = ExportManager()
        html = em._render_html(_findings(2), {"target_url": "https://app.io"})
        assert "<!DOCTYPE html>" in html
        assert "https://app.io" in html
        assert "CRITICAL" in html or "HIGH" in html

    def test_render_markdown(self):
        em = ExportManager()
        md = em._render_markdown(_findings(3), {"target_url": "https://app.io"})
        assert "# WebShield" in md
        assert "https://app.io" in md
        assert "## Findings" in md

    def test_export_to_file(self, tmp_path):
        em   = ExportManager()
        path = em.export(_findings(2), format=ExportFormat.JSON,
                         output_dir=tmp_path, scan_id="test001")
        assert path.exists()
        assert path.suffix == ".json"
        data = json.loads(path.read_text())
        assert len(data["findings"]) == 2

    def test_export_csv_to_file(self, tmp_path):
        em   = ExportManager()
        path = em.export(_findings(2), format=ExportFormat.CSV,
                         output_dir=tmp_path, scan_id="csv001")
        assert path.exists()
        assert path.suffix == ".csv"

    def test_export_sarif_to_file(self, tmp_path):
        em   = ExportManager()
        path = em.export(_findings(2), format=ExportFormat.SARIF,
                         output_dir=tmp_path, scan_id="sarif001")
        assert path.exists()
        sarif = json.loads(path.read_text())
        assert sarif["version"] == "2.1.0"

    def test_export_all_formats(self, tmp_path):
        em     = ExportManager()
        paths  = em.export_all(
            _findings(2),
            formats   = [ExportFormat.JSON, ExportFormat.CSV, ExportFormat.MARKDOWN],
            output_dir = tmp_path,
            scan_id    = "all001",
        )
        assert "json"     in paths
        assert "csv"      in paths
        assert "markdown" in paths
        assert all(p.exists() for p in paths.values())

    def test_export_creates_output_dir(self, tmp_path):
        em     = ExportManager()
        newdir = tmp_path / "new_subdir" / "reports"
        em.export(_findings(1), format=ExportFormat.JSON, output_dir=newdir)
        assert newdir.exists()

    def test_json_summary_counts(self):
        em   = ExportManager()
        findings = [
            SDKFinding(title="C", severity=SDKSeverity.CRITICAL, url="/"),
            SDKFinding(title="H", severity=SDKSeverity.HIGH,     url="/"),
            SDKFinding(title="M", severity=SDKSeverity.MEDIUM,   url="/"),
        ]
        data = json.loads(em._render_json(findings, {}))
        assert data["summary"]["critical"] == 1
        assert data["summary"]["high"]     == 1
        assert data["summary"]["medium"]   == 1


# ══════════════════════════════════════════════════════════════════════════════
# Part 13.F: IntegrationRegistry
# ══════════════════════════════════════════════════════════════════════════════

class TestIntegrationRegistry:

    @pytest.mark.asyncio
    async def test_registry_runs_all_integrations(self):
        registry = IntegrationRegistry()
        # CI with threshold=10 so medium findings don't fail it
        registry.register(CIIntegration(config={"fail_on_critical": False}))
        registry.register(ExportManager())

        # Use only medium findings so CI doesn't fail
        medium_findings = [SDKFinding(title=f"M{i}", severity=SDKSeverity.MEDIUM, url="/")
                           for i in range(2)]
        results = await registry.run_all(medium_findings, {"target_url": "https://t.com"})
        assert "ci_cd"  in results
        assert "export" in results
        assert all(r.success for r in results.values())

    def test_registry_get_integration(self):
        registry = IntegrationRegistry()
        ci       = CIIntegration()
        registry.register(ci)
        assert registry.get("ci_cd") is ci

    def test_registry_list_all(self):
        registry = IntegrationRegistry()
        registry.register(CIIntegration())
        registry.register(DockerIntegration())
        ids = registry.list_all()
        assert "ci_cd"  in ids
        assert "docker" in ids

    def test_registry_count(self):
        registry = IntegrationRegistry()
        registry.register(CIIntegration())
        assert registry.count == 1

    def test_registry_disable_skips_integration(self):
        import asyncio
        registry = IntegrationRegistry()
        registry.register(CIIntegration())
        registry.disable("ci_cd")

        results = asyncio.new_event_loop().run_until_complete(
            registry.run_all([], {})
        )
        assert "ci_cd" not in results  # skipped

    def test_registry_enable_after_disable(self):
        registry = IntegrationRegistry()
        registry.register(CIIntegration())
        registry.disable("ci_cd")
        registry.enable("ci_cd")
        # status should be UNTESTED after re-enable
        assert registry.get("ci_cd").status == IntegrationStatus.UNTESTED

    @pytest.mark.asyncio
    async def test_registry_run_one(self):
        registry = IntegrationRegistry()
        registry.register(ExportManager())
        result = await registry.run_one("export", _findings(1))
        assert result is not None
        assert result.success

    def test_registry_test_all(self):
        registry = IntegrationRegistry()
        registry.register(CIIntegration())
        results = registry.test_all()
        assert "ci_cd" in results


# ══════════════════════════════════════════════════════════════════════════════
# Part 13.G: IntegrationConfig
# ══════════════════════════════════════════════════════════════════════════════

class TestIntegrationConfig:

    def test_from_env_defaults(self):
        config = IntegrationConfig.from_env()
        # Default: CI disabled, export format = json
        assert isinstance(config.export_formats, list)
        assert "json" in config.export_formats

    def test_from_dict(self):
        config = IntegrationConfig.from_dict({
            "ci_enabled":     True,
            "ci_max_high":    3,
            "export_formats": ["json", "sarif"],
        })
        assert config.ci_enabled    is True
        assert config.ci_max_high   == 3
        assert "sarif" in config.export_formats

    def test_from_dict_ignores_unknown_keys(self):
        config = IntegrationConfig.from_dict({
            "unknown_key":    "ignored",
            "ci_enabled":     False,
        })
        assert config.ci_enabled is False  # no error

    def test_build_registry_always_has_export(self):
        config   = IntegrationConfig()
        registry = config.build_registry()
        assert registry.get("export") is not None

    def test_build_registry_includes_ci_when_enabled(self):
        config   = IntegrationConfig(ci_enabled=True)
        registry = config.build_registry()
        assert registry.get("ci_cd") is not None

    def test_build_registry_excludes_ci_when_disabled(self):
        config   = IntegrationConfig(ci_enabled=False)
        registry = config.build_registry()
        assert registry.get("ci_cd") is None

    def test_build_registry_includes_docker_when_enabled(self):
        config   = IntegrationConfig(docker_enabled=True)
        registry = config.build_registry()
        assert registry.get("docker") is not None

    def test_build_registry_includes_tickets_when_enabled(self):
        config   = IntegrationConfig(tickets_enabled=True, tickets_platform="jira")
        registry = config.build_registry()
        ticket   = registry.get("tickets")
        assert ticket is not None
        assert ticket._platform == "jira"


# ══════════════════════════════════════════════════════════════════════════════
# Integration Test: SDK + Integration Layer Together
# ══════════════════════════════════════════════════════════════════════════════

class TestSDKAndIntegrationTogether:

    @pytest.mark.asyncio
    async def test_sdk_scanner_findings_flow_through_integration(self, tmp_path):
        """سيناريو كامل: Scanner يلاقي findings → Export → CI Policy."""

        # 1. بني Scanner بالـ SDK
        @ScannerSDK.scanner("full_flow_scanner", "Full Flow Scanner")
        async def scan(ctx: SDKContext, result: SDKResult) -> None:
            result.add_finding(
                title    = "SQL Injection",
                severity = SDKSeverity.CRITICAL,
                url      = ctx.target_url + "/login",
                evidence = "' OR 1=1--",
                cwe      = 89,
            )
            result.add_finding(
                title    = "Reflected XSS",
                severity = SDKSeverity.HIGH,
                url      = ctx.target_url + "/search",
                evidence = "<script>alert(1)</script>",
                cwe      = 79,
            )

        scanner = scan()
        ctx     = SDKContext(scan_id="flow001", target_url="https://test.example.com")
        result  = await scanner.run(ctx)

        assert result.critical_count == 1
        assert result.high_count     == 1

        # 2. Export النتائج
        em      = ExportManager()
        path    = em.export(result.findings, ExportFormat.JSON,
                            output_dir=tmp_path, scan_id="flow001")
        assert path.exists()
        data    = json.loads(path.read_text())
        assert len(data["findings"]) == 2

        # 3. تطبيق CI Policy
        ci      = CIIntegration(config={"fail_on_critical": True, "threshold_critical": 0})
        code, _ = ci.evaluate_policy(result.findings)
        assert code == CIExitCode.THRESHOLD_MET  # يجب أن يفشل البناء

        # 4. بناء Tickets
        tickets     = TicketIntegration(platform="github")
        ticket_list = tickets.build_tickets_for_findings(
            result.findings, min_severity=SDKSeverity.HIGH
        )
        assert len(ticket_list) == 2   # critical + high

        # 5. Build full registry — CI بـ threshold عالي عشان ما يفشلش في الـ test
        config   = IntegrationConfig(ci_enabled=True, ci_fail_on_critical=False)
        registry = config.build_registry()
        results  = await registry.run_all(
            result.findings,
            metadata={"target_url": "https://test.example.com", "scan_id": "flow001"}
        )
        assert all(r.success for r in results.values())

    @pytest.mark.asyncio
    async def test_workflow_sdk_with_scanner_sdk(self):
        """WorkflowSDK بيشغّل ScannerSDK كـ step."""
        all_findings = []

        @ScannerSDK.scanner("wf_scanner", "Workflow Scanner")
        async def scan(ctx, result):
            result.add_finding(title="SSRF", severity=SDKSeverity.HIGH, url=ctx.target_url)

        scanner = scan()
        wf      = WorkflowSDK("test_workflow")

        async def discovery_step(ctx):
            ctx.endpoints = [{"url": "/api", "method": "GET"}]

        async def scan_step(ctx):
            r = await scanner.run(ctx)
            all_findings.extend(r.findings)

        wf.step("discovery", discovery_step)
        wf.step("scan", scan_step, depends_on=["discovery"])

        ctx = SDKContext(scan_id="wf001", target_url="https://wf.example.com")
        await wf.run(ctx)

        assert len(ctx.endpoints) == 1
        assert len(all_findings) == 1
        assert all_findings[0].title == "SSRF"


# ══════════════════════════════════════════════════════════════════════════════
# STANDALONE RUNNER
# ══════════════════════════════════════════════════════════════════════════════

def _run_standalone() -> int:
    import tempfile, inspect
    from webshield.platform.testing_framework import TestRunner

    runner  = TestRunner()
    tmp     = Path(tempfile.mkdtemp())

    classes = [
        TestSDKFindingAndResult,
        TestSDKContext,
        TestPluginManifestAndValidation,
        TestScannerSDK,
        TestPayloadSDK,
        TestReporterSDK,
        TestWorkflowSDK,
        TestSDKBuilder,
        TestCIIntegration,
        TestDockerIntegration,
        TestTicketIntegration,
        TestWebhookDispatcher,
        TestExportManager,
        TestIntegrationRegistry,
        TestIntegrationConfig,
        TestSDKAndIntegrationTogether,
    ]

    print("\n" + "═" * 65)
    print("  WebShield — Parts 12 & 13 — Developer SDK + Integration Layer")
    print("═" * 65)

    for cls in classes:
        print(f"\n▶ {cls.__name__}")
        suite = runner.run_class(cls, tmp_path=tmp)
        icon  = "✓" if suite.all_passed else "✗"
        print(f"  {icon} {suite.passed}P {suite.failed}F {suite.errored}E  ({suite.total_ms:.0f}ms)")
        for r in suite.results:
            if not r.passed and not r.skipped:
                print(f"  ✗ {r.name}: {r.message}")
                if r.traceback:
                    for line in r.traceback.splitlines()[-5:]:
                        print(f"      {line}")

    print("\n" + "─" * 65)
    print(runner.global_summary())
    print("─" * 65)

    return 0 if all(s.all_passed for s in runner._suites) else 1


if __name__ == "__main__":
    sys.exit(_run_standalone())
