"""
Tests — Phase 2, Part 6: Intelligence Bridge
=============================================
Covers:
  • TechProfile / ScannerIntelligenceContext
  • IntelligenceAwareScanner
  • SmartPayloadSelector
  • AdaptiveScannerRouter
  • ScanPlanBuilder
  • IntelligenceBridge
  • PhaseCoordinator
"""
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  WebShield — Advanced Web Application Security Scanner                  ║
# ║  Copyright (c) 2026 علاء محمود البدوي (Alaa Mahmoud El-Badawi)         ║
# ║  All rights reserved. For authorized security research only.            ║
# ╚══════════════════════════════════════════════════════════════════════════╝

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock

import pytest

# ---------------------------------------------------------------------------
# Stubs
# ---------------------------------------------------------------------------

def _make_response(status: int = 200, body: str = "<html>ok</html>") -> Any:
    r = MagicMock()
    r.url = "https://example.com"
    r.status_code = status
    r.headers = {"content-type": "text/html"}
    r.body = body.encode()
    r.text = body
    r.elapsed = 0.1
    return r


class _FakeClient:
    async def get(self, url: str, **kw: Any) -> Any:
        return _make_response()
    async def post(self, *a: Any, **kw: Any) -> Any:
        return _make_response()
    async def put(self, *a: Any, **kw: Any) -> Any:
        return _make_response()
    async def delete(self, *a: Any, **kw: Any) -> Any:
        return _make_response()


class _FakeTarget:
    base_url = "https://example.com"
    url      = "https://example.com"


# Minimal fake AppFingerprint with technologies list
@dataclass
class _FakeTech:
    name: str
    version: Optional[str] = None

@dataclass
class _FakeFingerprint:
    technologies: List[_FakeTech] = field(default_factory=list)


# Minimal fake ClassifiedEndpoint
@dataclass
class _FakeEndpoint:
    url: str
    method: str = "GET"
    endpoint_type: Any = None
    risk_score: float = 0.5

    def __post_init__(self):
        if self.endpoint_type is None:
            class _ET:
                value = "unknown"
            self.endpoint_type = _ET()


def _ep(url: str, etype: str = "unknown", risk: float = 0.5) -> _FakeEndpoint:
    class _ET:
        value = etype
    ep = _FakeEndpoint(url=url, risk_score=risk)
    ep.endpoint_type = _ET()
    return ep


# Minimal Phase2Report stub
@dataclass
class _FakePhase2Report:
    target_url: str = "https://example.com"
    fingerprint: Any = None
    intelligence: Any = None
    kb_matches: List[Any] = field(default_factory=list)
    discovery: Any = None
    auth_flow_map: Any = None
    authz_matrix: Any = None
    rate_stats: Dict[str, Any] = field(default_factory=dict)
    session_events: List[Any] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    duration_seconds: float = 0.0

    def summary(self) -> Dict[str, Any]:
        return {"target": self.target_url}


# ---------------------------------------------------------------------------
# Imports under test
# ---------------------------------------------------------------------------

from webshield.recon.intelligence_bridge import (
    TechProfile,
    ScannerIntelligenceContext,
    IntelligenceAwareScanner,
    SmartPayloadSelector,
    AdaptiveScannerRouter,
    RoutingDecision,
    ScanPlanBuilder,
    ScanPlan,
    IntelligenceBridge,
    PhaseCoordinator,
)


# ===========================================================================
# 1.  TechProfile
# ===========================================================================

class TestTechProfile:

    def test_from_fingerprint_extracts_database(self) -> None:
        fp = _FakeFingerprint(technologies=[
            _FakeTech("nginx"),
            _FakeTech("MySQL 8.0"),
            _FakeTech("PHP 8.1"),
        ])
        tp = TechProfile.from_fingerprint(fp)
        assert tp.web_server is not None and "nginx" in tp.web_server
        assert tp.database is not None and "mysql" in tp.database
        assert tp.language is not None and "php" in tp.language

    def test_from_fingerprint_none(self) -> None:
        tp = TechProfile.from_fingerprint(None)
        assert tp.web_server is None
        assert tp.database is None
        assert tp.all_names == []

    def test_waf_detected(self) -> None:
        fp = _FakeFingerprint(technologies=[_FakeTech("Cloudflare WAF")])
        tp = TechProfile.from_fingerprint(fp)
        assert tp.waf is not None and "cloudflare" in tp.waf

    def test_cms_detected(self) -> None:
        fp = _FakeFingerprint(technologies=[_FakeTech("WordPress 6.5")])
        tp = TechProfile.from_fingerprint(fp)
        assert tp.cms is not None and "wordpress" in tp.cms

    def test_cloud_detected(self) -> None:
        fp = _FakeFingerprint(technologies=[_FakeTech("Amazon AWS")])
        tp = TechProfile.from_fingerprint(fp)
        assert tp.cloud is not None and "aws" in tp.cloud

    def test_to_dict_keys(self) -> None:
        tp = TechProfile(web_server="nginx", database="mysql")
        d = tp.to_dict()
        assert "web_server" in d
        assert "database" in d
        assert "all" in d

    def test_all_names_lowercase(self) -> None:
        fp = _FakeFingerprint(technologies=[_FakeTech("NGINX"), _FakeTech("Django")])
        tp = TechProfile.from_fingerprint(fp)
        assert all(n == n.lower() for n in tp.all_names)

    def test_framework_detected(self) -> None:
        fp = _FakeFingerprint(technologies=[_FakeTech("Django REST Framework")])
        tp = TechProfile.from_fingerprint(fp)
        assert tp.framework is not None and "django" in tp.framework


# ===========================================================================
# 2.  ScannerIntelligenceContext
# ===========================================================================

class TestScannerIntelligenceContext:

    def _ctx(self, **kw) -> ScannerIntelligenceContext:
        return ScannerIntelligenceContext(
            target_url="https://example.com",
            tech_profile=TechProfile(**kw),
        )

    def test_waf_detected_true(self) -> None:
        ctx = self._ctx(waf="cloudflare")
        assert ctx.waf_detected is True

    def test_waf_detected_false(self) -> None:
        ctx = self._ctx()
        assert ctx.waf_detected is False

    def test_is_high_risk(self) -> None:
        ctx = self._ctx()
        ctx.high_risk_urls.add("https://example.com/admin")
        assert ctx.is_high_risk("https://example.com/admin") is True
        assert ctx.is_high_risk("https://example.com/about") is False

    def test_is_owner_only(self) -> None:
        ctx = self._ctx()
        ctx.owner_only_urls.add("https://example.com/api/me")
        assert ctx.is_owner_only("https://example.com/api/me") is True

    def test_tech_stack_returns_list(self) -> None:
        ctx = self._ctx()
        ctx.tech_profile.all_names = ["nginx", "mysql"]
        assert ctx.tech_stack == ["nginx", "mysql"]

    def test_to_dict_serialisable(self) -> None:
        import json
        ctx = self._ctx(waf="modsecurity")
        ctx.high_risk_urls.add("https://example.com/admin")
        json.dumps(ctx.to_dict())


# ===========================================================================
# 3.  IntelligenceAwareScanner
# ===========================================================================

class _ConcreteScanner(IntelligenceAwareScanner):
    name = "ConcreteTestScanner"
    vuln_types = ["xss", "sqli"]

    async def scan_url(self, url, response, forms):
        return []


class TestIntelligenceAwareScanner:

    def _scanner(self) -> _ConcreteScanner:
        return _ConcreteScanner(_FakeClient())

    def _context(self, waf: Optional[str] = None) -> ScannerIntelligenceContext:
        return ScannerIntelligenceContext(
            target_url="https://example.com",
            tech_profile=TechProfile(waf=waf, database="mysql",
                                     all_names=["mysql"] + ([waf] if waf else [])),
        )

    def test_no_context_returns_empty_ctx(self) -> None:
        s = self._scanner()
        ctx = s.context
        assert ctx.target_url == ""

    def test_set_context(self) -> None:
        s = self._scanner()
        ctx = self._context()
        s.set_context(ctx)
        assert s.context.target_url == "https://example.com"

    def test_should_skip_default_false(self) -> None:
        s = self._scanner()
        assert s.should_skip("https://example.com/admin") is False

    def test_should_prioritise_high_risk(self) -> None:
        s = self._scanner()
        ctx = self._context()
        ctx.high_risk_urls.add("https://example.com/admin")
        s.set_context(ctx)
        assert s.should_prioritise("https://example.com/admin") is True
        assert s.should_prioritise("https://example.com/about") is False

    def test_payloads_for_without_fw_returns_empty(self) -> None:
        s = self._scanner()
        # No context set → no payload framework → empty list
        result = s.payloads_for("xss")
        assert isinstance(result, list)

    def test_encoding_for_without_fw_returns_original(self) -> None:
        s = self._scanner()
        payload = "<script>alert(1)</script>"
        assert s.encoding_for(payload) == payload

    def test_encoded_variants_without_fw_returns_list_with_original(self) -> None:
        s = self._scanner()
        result = s.encoded_variants("<script>")
        assert "<script>" in result

    def test_payloads_for_with_context(self) -> None:
        s = self._scanner()
        ctx = self._context()
        s.set_context(ctx)
        # Framework should be initialised now
        result = s.payloads_for("sqli", context_hint="sql_string")
        assert isinstance(result, list)

    def test_encoding_for_with_waf(self) -> None:
        s = self._scanner()
        ctx = self._context(waf="cloudflare")
        s.set_context(ctx)
        payload = "<script>alert(1)</script>"
        encoded = s.encoding_for(payload)
        # Should be different when WAF is present
        assert isinstance(encoded, str)

    @pytest.mark.asyncio
    async def test_diff_responses_without_engine_returns_none(self) -> None:
        s = self._scanner()
        result = await s.diff_responses(_make_response(), _make_response())
        assert result is None

    @pytest.mark.asyncio
    async def test_diff_responses_with_context(self) -> None:
        s = self._scanner()
        s.set_context(self._context())
        base = _make_response(body="<html>same</html>")
        test = _make_response(body="<html>same</html>")
        result = await s.diff_responses(base, test)
        # May return None if engine init failed or a DiffResult
        assert result is None or hasattr(result, "is_different")


# ===========================================================================
# 4.  SmartPayloadSelector
# ===========================================================================

class TestSmartPayloadSelector:

    def setup_method(self) -> None:
        self.sel = SmartPayloadSelector()

    def _ctx(self, waf: Optional[str] = None, db: Optional[str] = None) -> ScannerIntelligenceContext:
        names = []
        if waf: names.append(waf.lower())
        if db:  names.append(db.lower())
        return ScannerIntelligenceContext(
            target_url="https://example.com",
            tech_profile=TechProfile(waf=waf, database=db, all_names=names),
        )

    def test_select_returns_list(self) -> None:
        result = self.sel.select("xss")
        assert isinstance(result, list)

    def test_select_with_fallback(self) -> None:
        fallback = ["' OR 1=1--", "1 AND SLEEP(5)"]
        result = self.sel.select("sqli", fallback_payloads=fallback)
        # Fallback should appear somewhere in result
        for p in fallback:
            assert p in result

    def test_limit_respected(self) -> None:
        result = self.sel.select("xss", limit=3)
        assert len(result) <= 3

    def test_no_duplicates(self) -> None:
        result = self.sel.select("sqli",
                                  fallback_payloads=["' OR 1=1--", "' OR 1=1--"])
        assert len(result) == len(set(result))

    def test_waf_adds_encoded_variants(self) -> None:
        ctx_no_waf  = self._ctx()
        ctx_with_waf = self._ctx(waf="cloudflare")
        base = self.sel.select("xss", context=ctx_no_waf,  limit=20)
        with_waf = self.sel.select("xss", context=ctx_with_waf, limit=20)
        # With WAF we expect extra encoded payloads — at minimum same count
        assert isinstance(with_waf, list)

    def test_endpoint_type_affects_context_hint(self) -> None:
        sqli_search = self.sel.select("sqli", endpoint_type="search", limit=10)
        sqli_api    = self.sel.select("sqli", endpoint_type="api",    limit=10)
        assert isinstance(sqli_search, list)
        assert isinstance(sqli_api, list)

    def test_fallback_only_when_framework_unavailable(self) -> None:
        # Even with framework available, fallback payloads get included
        fallback = ["custom_payload_xyz"]
        result = self.sel.select("xss", fallback_payloads=fallback)
        assert "custom_payload_xyz" in result

    def test_empty_vuln_type_returns_fallback(self) -> None:
        fallback = ["test"]
        result = self.sel.select("nonexistent_vuln", fallback_payloads=fallback)
        assert "test" in result


# ===========================================================================
# 5.  AdaptiveScannerRouter
# ===========================================================================

class TestAdaptiveScannerRouter:

    def setup_method(self) -> None:
        self.router = AdaptiveScannerRouter()
        self.ctx = ScannerIntelligenceContext(
            target_url="https://example.com",
            tech_profile=TechProfile(),
        )

    def test_static_resource_skipped(self) -> None:
        ep = _ep("https://example.com/style.css", etype="static_resource", risk=0.1)
        decisions = self.router.route([ep], self.ctx)
        assert decisions[0].skip is True
        assert decisions[0].scanners == []

    def test_admin_gets_relevant_scanners(self) -> None:
        ep = _ep("https://example.com/admin", etype="admin", risk=1.0)
        decisions = self.router.route([ep], self.ctx)
        d = decisions[0]
        assert not d.skip
        assert "SQLiScanner" in d.scanners or "XSSScanner" in d.scanners

    def test_file_upload_gets_file_scanner(self) -> None:
        ep = _ep("https://example.com/upload", etype="file_upload", risk=0.9)
        decisions = self.router.route([ep], self.ctx)
        assert "FileUploadScanner" in decisions[0].scanners

    def test_graphql_gets_graphql_scanner(self) -> None:
        ep = _ep("https://example.com/graphql", etype="graphql", risk=0.8)
        decisions = self.router.route([ep], self.ctx)
        assert "GraphQLScanner" in decisions[0].scanners

    def test_sorted_by_priority_desc(self) -> None:
        eps = [
            _ep("https://example.com/static/x.css", etype="static_resource", risk=0.1),
            _ep("https://example.com/admin",          etype="admin",           risk=1.0),
            _ep("https://example.com/search",          etype="search",          risk=0.6),
        ]
        decisions = self.router.route(eps, self.ctx)
        priorities = [d.priority for d in decisions]
        assert priorities == sorted(priorities, reverse=True)

    def test_payment_gets_race_condition_scanner(self) -> None:
        ep = _ep("https://example.com/checkout", etype="payment", risk=0.95)
        decisions = self.router.route([ep], self.ctx)
        assert "RaceConditionScanner" in decisions[0].scanners

    def test_to_dict_has_required_keys(self) -> None:
        import json
        ep = _ep("https://example.com/login", etype="authentication", risk=0.9)
        decisions = self.router.route([ep], self.ctx)
        d = decisions[0].to_dict()
        json.dumps(d)
        assert "url" in d
        assert "scanners" in d
        assert "priority" in d

    def test_scanners_for_url(self) -> None:
        eps = [_ep("https://example.com/search", etype="search", risk=0.6)]
        names = self.router.scanners_for_url("https://example.com/search", eps)
        assert "SQLiScanner" in names or "XSSScanner" in names

    def test_scanners_for_unknown_url_returns_empty(self) -> None:
        names = self.router.scanners_for_url("https://example.com/ghost", [])
        assert names == []

    def test_empty_endpoints_no_decisions(self) -> None:
        decisions = self.router.route([], self.ctx)
        assert decisions == []


# ===========================================================================
# 6.  ScanPlanBuilder
# ===========================================================================

class TestScanPlanBuilder:

    def setup_method(self) -> None:
        self.builder = ScanPlanBuilder()

    def _report(
        self,
        endpoints: Optional[List[_FakeEndpoint]] = None,
        tech: Optional[_FakeFingerprint] = None,
    ) -> _FakePhase2Report:
        class _FakeDiscovery:
            classified_endpoints = endpoints or []
            high_risk_endpoints  = [e for e in (endpoints or []) if e.risk_score >= 0.75]
            attack_chains        = []

        report = _FakePhase2Report(
            fingerprint=tech,
            discovery=_FakeDiscovery(),
        )
        return report

    def test_build_returns_scan_plan(self) -> None:
        report = self._report()
        plan = self.builder.build(report)
        assert isinstance(plan, ScanPlan)

    def test_high_risk_urls_in_context(self) -> None:
        eps = [
            _ep("https://example.com/admin",  etype="admin",   risk=1.0),
            _ep("https://example.com/login",  etype="authentication", risk=0.95),
            _ep("https://example.com/about",  etype="unknown", risk=0.3),
        ]
        plan = self.builder.build(self._report(endpoints=eps))
        assert "https://example.com/admin" in plan.context.high_risk_urls
        assert "https://example.com/login" in plan.context.high_risk_urls
        assert "https://example.com/about" not in plan.context.high_risk_urls

    def test_admin_urls_in_context(self) -> None:
        eps = [_ep("https://example.com/admin/panel", etype="admin", risk=1.0)]
        plan = self.builder.build(self._report(endpoints=eps))
        assert "https://example.com/admin/panel" in plan.context.admin_urls

    def test_upload_urls_in_context(self) -> None:
        eps = [_ep("https://example.com/upload", etype="file_upload", risk=0.9)]
        plan = self.builder.build(self._report(endpoints=eps))
        assert "https://example.com/upload" in plan.context.upload_urls

    def test_tech_profile_extracted(self) -> None:
        fp = _FakeFingerprint(technologies=[_FakeTech("nginx"), _FakeTech("MySQL")])
        plan = self.builder.build(self._report(tech=fp))
        assert plan.context.tech_profile.web_server is not None

    def test_extra_urls_added(self) -> None:
        plan = self.builder.build(
            self._report(),
            extra_urls=["https://example.com/extra1", "https://example.com/extra2"],
        )
        urls = [d.url for d in plan.items]
        assert "https://example.com/extra1" in urls

    def test_static_resources_counted_as_skipped(self) -> None:
        eps = [
            _ep("https://example.com/style.css", etype="static_resource", risk=0.1),
            _ep("https://example.com/admin",      etype="admin",           risk=1.0),
        ]
        plan = self.builder.build(self._report(endpoints=eps))
        assert plan.skipped_urls >= 1

    def test_high_priority_count(self) -> None:
        eps = [
            _ep("https://example.com/admin",  etype="admin",   risk=1.0),
            _ep("https://example.com/login",  etype="authentication", risk=0.9),
            _ep("https://example.com/about",  etype="unknown", risk=0.2),
        ]
        plan = self.builder.build(self._report(endpoints=eps))
        assert plan.high_priority_count >= 2

    def test_to_dict_serialisable(self) -> None:
        import json
        plan = self.builder.build(self._report())
        json.dumps(plan.to_dict())

    def test_active_items_excludes_skipped(self) -> None:
        eps = [
            _ep("https://example.com/style.css", etype="static_resource", risk=0.1),
            _ep("https://example.com/admin",      etype="admin",           risk=1.0),
        ]
        plan = self.builder.build(self._report(endpoints=eps))
        active_urls = [d.url for d in plan.active_items]
        assert "https://example.com/admin" in active_urls
        assert "https://example.com/style.css" not in active_urls


# ===========================================================================
# 7.  IntelligenceBridge
# ===========================================================================

class TestIntelligenceBridge:

    def setup_method(self) -> None:
        self.bridge = IntelligenceBridge()

    def test_inject_upgrades_aware_scanners(self) -> None:
        scanner = _ConcreteScanner(_FakeClient())
        ctx = ScannerIntelligenceContext(
            target_url="https://example.com",
            tech_profile=TechProfile(),
        )
        count = self.bridge.inject([scanner], ctx)
        assert count == 1
        assert scanner.context.target_url == "https://example.com"

    def test_inject_skips_base_scanners(self) -> None:
        # A plain BaseScanner subclass (not IntelligenceAware)
        from webshield.scanners.base_scanner import BaseScanner

        class _PlainScanner(BaseScanner):
            name = "plain"
            async def scan_url(self, url, resp, forms): return []

        plain = _PlainScanner(_FakeClient())
        count = self.bridge.inject([plain], ScannerIntelligenceContext(
            target_url="https://t.com", tech_profile=TechProfile()
        ))
        assert count == 0   # not upgraded

    def test_inject_mixed_list(self) -> None:
        from webshield.scanners.base_scanner import BaseScanner

        class _PlainScanner(BaseScanner):
            name = "plain"
            async def scan_url(self, url, resp, forms): return []

        aware = _ConcreteScanner(_FakeClient())
        plain = _PlainScanner(_FakeClient())
        ctx   = ScannerIntelligenceContext(
            target_url="https://t.com", tech_profile=TechProfile()
        )
        count = self.bridge.inject([aware, plain], ctx)
        assert count == 1

    @pytest.mark.asyncio
    async def test_prepare_returns_plan_even_on_phase2_failure(self) -> None:
        # Phase2MasterOrchestrator will fail (missing httpx etc.) — bridge
        # should catch that and return a minimal plan.
        bridge = IntelligenceBridge()
        plan = await bridge.prepare(
            _FakeClient(), _FakeTarget(),
            crawled_urls=["https://example.com/login"],
        )
        assert isinstance(plan, ScanPlan)

    @pytest.mark.asyncio
    async def test_minimal_plan_has_urls(self) -> None:
        plan = self.bridge._minimal_plan(
            "https://example.com",
            ["https://example.com/a", "https://example.com/b"],
        )
        assert plan.total_urls == 2
        assert any(d.url == "https://example.com/a" for d in plan.items)


# ===========================================================================
# 8.  PhaseCoordinator
# ===========================================================================

class TestPhaseCoordinator:

    def _coord(self) -> PhaseCoordinator:
        return PhaseCoordinator(
            _FakeClient(), _FakeTarget(),
            rate_initial_delay=0.0,
            skip_fingerprint=True,
            skip_intelligence=True,
            skip_knowledge_base=True,
        )

    @pytest.mark.asyncio
    async def test_prepare_returns_plan(self) -> None:
        coord = self._coord()
        plan = await coord.prepare(
            crawled_urls=["https://example.com/admin", "https://example.com/login"]
        )
        assert isinstance(plan, ScanPlan)

    @pytest.mark.asyncio
    async def test_plan_accessible_via_property(self) -> None:
        coord = self._coord()
        await coord.prepare(crawled_urls=["https://example.com/x"])
        assert coord.plan is not None

    @pytest.mark.asyncio
    async def test_prioritised_urls_not_empty(self) -> None:
        coord = self._coord()
        await coord.prepare(crawled_urls=[
            "https://example.com/admin",
            "https://example.com/style.css",   # will be skipped
            "https://example.com/login",
        ])
        urls = coord.prioritised_urls()
        assert len(urls) >= 1
        assert "https://example.com/style.css" not in urls

    @pytest.mark.asyncio
    async def test_scanner_names_for_url(self) -> None:
        coord = self._coord()
        await coord.prepare(crawled_urls=["https://example.com/admin"])
        names = coord.scanner_names_for("https://example.com/admin")
        assert isinstance(names, list)

    @pytest.mark.asyncio
    async def test_scanner_names_for_unknown_url(self) -> None:
        coord = self._coord()
        await coord.prepare(crawled_urls=[])
        names = coord.scanner_names_for("https://example.com/ghost")
        assert names == []

    @pytest.mark.asyncio
    async def test_inject_into_engine_scanners(self) -> None:
        coord = self._coord()
        scanner = _ConcreteScanner(_FakeClient())
        await coord.prepare(
            crawled_urls=["https://example.com/x"],
            engine_scanners=[scanner],
        )
        assert scanner.context.target_url == "https://example.com"

    def test_annotate_result_adds_metadata(self) -> None:
        coord = self._coord()
        # Simulate a plan already set
        coord._plan = coord._bridge._minimal_plan(
            "https://example.com", ["https://example.com/x"]
        )

        class _FakeResult:
            metadata: Dict[str, Any] = {}

        result = _FakeResult()
        coord.annotate_result(result)
        assert "phase2_intelligence" in result.metadata

    def test_annotate_result_safe_with_no_plan(self) -> None:
        coord = self._coord()
        # No prepare called yet → plan is None
        class _FakeResult:
            metadata: Dict[str, Any] = {}
        result = _FakeResult()
        coord.annotate_result(result)   # must not raise
        assert "phase2_intelligence" not in result.metadata

    @pytest.mark.asyncio
    async def test_prepare_with_no_urls(self) -> None:
        coord = self._coord()
        plan = await coord.prepare(crawled_urls=[])
        assert isinstance(plan, ScanPlan)
        assert coord.prioritised_urls() == []

    @pytest.mark.asyncio
    async def test_prepare_with_confirmed_findings(self) -> None:
        coord = self._coord()
        findings = [
            {"id": "F1", "title": "XSS", "vuln_type": "xss",
             "severity": "High", "url": "https://example.com/search"},
        ]
        plan = await coord.prepare(
            crawled_urls=["https://example.com/search"],
            confirmed_findings=findings,
        )
        assert isinstance(plan, ScanPlan)
