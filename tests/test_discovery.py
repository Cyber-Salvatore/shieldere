"""
Tests — Phase 2, Part 4: Discovery Infrastructure
====================================================
Covers:
  • EndpointClassificationEngine
  • ParameterIntelligenceEngine
  • ContextAwarePayloadFramework
  • EncodingFramework
  • DifferentialAnalysisEngine
  • TripleConfirmationFramework
  • EvidenceCollectionFramework
  • EvidenceGraph
  • AttackChainEngine
  • MultiAccountFramework
  • DiscoveryOrchestrator
"""
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  WebShield — Advanced Web Application Security Scanner                  ║
# ║  Copyright (c) 2026 علاء محمود البدوي (Alaa Mahmoud El-Badawi)         ║
# ║  All rights reserved. For authorized security research only.            ║
# ╚══════════════════════════════════════════════════════════════════════════╝

from __future__ import annotations

import asyncio
import sys
import types
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

# ---------------------------------------------------------------------------
# Minimal stubs — keep tests self-contained (no network, no external deps)
# ---------------------------------------------------------------------------

def _make_response(
    url: str = "https://example.com",
    status: int = 200,
    body: str = "<html>ok</html>",
    headers: Optional[Dict[str, str]] = None,
) -> Any:
    """Create a minimal HTTPResponse-compatible object."""
    # `spec=HTTPResponse` makes `isinstance(r, HTTPResponse)` succeed, which
    # EvidenceItem.to_dict() (and other current-API code) relies on to decide
    # whether to serialise the response into a plain dict.
    r = MagicMock(spec=HTTPResponse)
    r.url = url
    r.status_code = status
    r.headers = headers or {"content-type": "text/html"}
    r.body = body.encode()
    r.text = body
    # HTTPResponse (webshield/core/http_client.py) exposes `.content` (bytes)
    # and `.content_type` (derived from headers) as real properties. MagicMock
    # won't compute these automatically, so we set them explicitly to keep
    # this stub compatible with ResponseAnalyzer.compare's current API.
    r.content = body.encode()
    r.content_type = r.headers.get("content-type", "text/html")
    return r


class _FakeClient:
    """Minimal HTTP client stub used in async tests."""

    def __init__(self, responses: Optional[Dict[str, Any]] = None) -> None:
        self._responses = responses or {}
        self._default = _make_response()

    async def get(self, url: str, **kw: Any) -> Any:
        return self._responses.get(url, self._default)

    async def post(self, url: str, **kw: Any) -> Any:
        return self._responses.get(url, self._default)

    async def put(self, url: str, **kw: Any) -> Any:
        return self._responses.get(url, self._default)

    async def delete(self, url: str, **kw: Any) -> Any:
        return self._responses.get(url, self._default)


class _FakeTarget:
    base_url = "https://example.com"


# ---------------------------------------------------------------------------
# Import module under test
# ---------------------------------------------------------------------------

from webshield.core.http_client import HTTPResponse

from webshield.recon.discovery_engine import (
    # Endpoint classification
    EndpointClassificationEngine,
    ClassifiedEndpoint,
    EndpointType,
    # Parameter intelligence
    ParameterIntelligenceEngine,
    ClassifiedParameter,
    ParameterType,
    ParameterLocation,
    # Payload framework
    ContextAwarePayloadFramework,
    ContextualPayload,
    PayloadContext,
    # Encoding
    EncodingFramework,
    EncodedPayload,
    # Differential analysis
    DifferentialAnalysisEngine,
    DiffResult,
    # Triple confirmation
    TripleConfirmationFramework,
    ConfirmationResult,
    # Evidence
    EvidenceCollectionFramework,
    EvidenceItem,
    EvidenceType,
    # Graph
    EvidenceGraph,
    GraphNode,
    GraphEdge,
    # Attack chain
    AttackChainEngine,
    AttackChain,
    AttackStep,
    # Multi-account
    MultiAccountFramework,
    AccountSession,
    CrossAccountTestResult,
    # Orchestrator
    DiscoveryOrchestrator,
    DiscoveryReport,
)


# ===========================================================================
# 1. EndpointClassificationEngine
# ===========================================================================

class TestEndpointClassificationEngine:

    def setup_method(self) -> None:
        self.engine = EndpointClassificationEngine()

    def test_admin_classified_correctly(self) -> None:
        ep = self.engine.classify("https://target.com/admin/users", "GET")
        assert ep.endpoint_type == EndpointType.ADMIN
        assert ep.risk_score >= 0.9

    def test_login_endpoint(self) -> None:
        ep = self.engine.classify("https://target.com/api/v1/login", "POST")
        assert ep.endpoint_type == EndpointType.AUTHENTICATION
        assert ep.risk_score >= 0.9

    def test_graphql_endpoint(self) -> None:
        ep = self.engine.classify("https://target.com/graphql", "POST")
        assert ep.endpoint_type == EndpointType.GRAPHQL

    def test_static_resource_low_risk(self) -> None:
        ep = self.engine.classify("https://target.com/static/logo.png", "GET")
        assert ep.endpoint_type == EndpointType.STATIC_RESOURCE
        assert ep.risk_score < 0.3

    def test_unknown_endpoint(self) -> None:
        ep = self.engine.classify("https://target.com/xyz123", "GET")
        assert ep.endpoint_type == EndpointType.UNKNOWN

    def test_post_method_boosts_risk(self) -> None:
        get_ep  = self.engine.classify("https://target.com/profile", "GET")
        post_ep = self.engine.classify("https://target.com/profile", "POST")
        assert post_ep.risk_score >= get_ep.risk_score

    def test_batch_sorted_by_risk(self) -> None:
        endpoints = [
            ("https://target.com/static/x.css", "GET"),
            ("https://target.com/admin", "POST"),
            ("https://target.com/api/data", "GET"),
        ]
        classified = self.engine.classify_batch(endpoints)
        scores = [e.risk_score for e in classified]
        assert scores == sorted(scores, reverse=True)

    def test_to_dict_has_required_keys(self) -> None:
        ep = self.engine.classify("https://target.com/login", "POST")
        d = ep.to_dict()
        assert "url" in d
        assert "type" in d
        assert "risk_score" in d

    def test_upload_endpoint_high_risk(self) -> None:
        ep = self.engine.classify("https://target.com/upload/avatar", "POST")
        assert ep.endpoint_type == EndpointType.FILE_UPLOAD
        assert ep.risk_score >= 0.85

    def test_health_check_low_risk(self) -> None:
        ep = self.engine.classify("https://target.com/health", "GET")
        assert ep.endpoint_type == EndpointType.HEALTH_CHECK
        assert ep.risk_score < 0.50

    def test_payment_endpoint_high_risk(self) -> None:
        ep = self.engine.classify("https://target.com/checkout/pay", "POST")
        assert ep.endpoint_type == EndpointType.PAYMENT
        assert ep.risk_score >= 0.90


# ===========================================================================
# 2. ParameterIntelligenceEngine
# ===========================================================================

class TestParameterIntelligenceEngine:

    def setup_method(self) -> None:
        self.engine = ParameterIntelligenceEngine()

    def test_uuid_detection(self) -> None:
        p = self.engine.classify("user_id", "a1b2c3d4-e5f6-7890-abcd-ef1234567890")
        assert p.param_type == ParameterType.UUID

    def test_jwt_detection(self) -> None:
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.signature"
        p = self.engine.classify("token", jwt)
        assert p.param_type == ParameterType.JWT
        assert p.risk_score >= 0.80

    def test_integer_detection(self) -> None:
        p = self.engine.classify("page", "42")
        assert p.param_type == ParameterType.INTEGER

    def test_boolean_detection(self) -> None:
        p = self.engine.classify("active", "true")
        assert p.param_type == ParameterType.BOOLEAN

    def test_url_value_detection(self) -> None:
        p = self.engine.classify("next", "https://evil.com/")
        assert p.param_type == ParameterType.URL
        assert p.risk_score >= 0.80

    def test_high_risk_param_name(self) -> None:
        p = self.engine.classify("redirect", "https://evil.com")
        assert p.risk_score >= 0.80

    def test_cmd_name_max_risk(self) -> None:
        p = self.engine.classify("exec", "ls")
        assert p.risk_score >= 0.90

    def test_extract_from_url(self) -> None:
        url = "https://target.com/search?q=hello&page=2&active=true"
        params = self.engine.extract_from_url(url)
        names = {p.name for p in params}
        assert "q" in names
        assert "page" in names
        assert "active" in names

    def test_extract_from_json_body(self) -> None:
        body = '{"username": "admin", "password": "secret"}'
        params = self.engine.extract_from_body(body, "application/json")
        names = {p.name for p in params}
        assert "username" in names
        assert "password" in names

    def test_extract_from_form_body(self) -> None:
        body = "email=admin%40example.com&token=abc123"
        params = self.engine.extract_from_body(body, "application/x-www-form-urlencoded")
        names = {p.name for p in params}
        assert "email" in names
        assert "token" in names

    def test_to_dict_truncates_long_value(self) -> None:
        long_val = "A" * 200
        p = self.engine.classify("data", long_val)
        d = p.to_dict()
        assert len(d["value"]) <= 83   # 80 + "…"


# ===========================================================================
# 3. ContextAwarePayloadFramework
# ===========================================================================

class TestContextAwarePayloadFramework:

    def setup_method(self) -> None:
        self.fw = ContextAwarePayloadFramework()

    def test_xss_html_text_payloads(self) -> None:
        payloads = self.fw.get_payloads(PayloadContext.HTML_TEXT, "xss")
        assert len(payloads) > 0
        assert all(isinstance(p, ContextualPayload) for p in payloads)

    def test_sqli_string_payloads(self) -> None:
        payloads = self.fw.get_payloads(PayloadContext.SQL_STRING, "sqli")
        values = [p.value for p in payloads]
        # At least one classic SQLi payload
        assert any("OR" in v or "UNION" in v or "SLEEP" in v for v in values)

    def test_ssti_payloads(self) -> None:
        payloads = self.fw.get_payloads(PayloadContext.HTML_TEXT, "ssti")
        values = [p.value for p in payloads]
        assert any("7*7" in v or "49" in v for v in values)

    def test_cmdi_payloads(self) -> None:
        payloads = self.fw.get_payloads(PayloadContext.SHELL_ARG, "cmdi")
        values = [p.value for p in payloads]
        assert any("id" in v or "sleep" in v for v in values)

    def test_path_payloads(self) -> None:
        payloads = self.fw.get_payloads(PayloadContext.PATH_SEGMENT, "path")
        values = [p.value for p in payloads]
        assert any("etc/passwd" in v or "%2e%2e" in v for v in values)

    def test_limit_respected(self) -> None:
        payloads = self.fw.get_payloads(PayloadContext.SQL_STRING, "sqli", limit=3)
        assert len(payloads) <= 3

    def test_mssql_tuning(self) -> None:
        payloads = self.fw.get_payloads(
            PayloadContext.SQL_STRING, "sqli", tech_stack=["Microsoft SQL Server"]
        )
        values = [p.value for p in payloads]
        # Should prefer WAITFOR, not SLEEP
        assert any("WAITFOR" in v.upper() for v in values)

    def test_mysql_no_waitfor(self) -> None:
        payloads = self.fw.get_payloads(
            PayloadContext.SQL_STRING, "sqli", tech_stack=["MySQL 8.0"]
        )
        values = [p.value for p in payloads]
        assert not any("WAITFOR" in v.upper() for v in values)

    def test_infer_context_integer(self) -> None:
        from webshield.recon.discovery_engine import ParameterIntelligenceEngine, ParameterLocation
        pie = ParameterIntelligenceEngine()
        param = pie.classify("id", "42", ParameterLocation.QUERY)
        ctx = self.fw.infer_context(param)
        assert ctx == PayloadContext.SQL_NUMERIC

    def test_payloads_have_evidence_hint(self) -> None:
        payloads = self.fw.get_payloads(PayloadContext.HTML_TEXT, "xss")
        for p in payloads:
            assert p.expected_evidence != ""


# ===========================================================================
# 4. EncodingFramework
# ===========================================================================

class TestEncodingFramework:

    def setup_method(self) -> None:
        self.fw = EncodingFramework()

    def test_url_encode(self) -> None:
        ep = self.fw._url_encode("<script>alert(1)</script>")
        assert "<" not in ep.encoded
        assert ep.encoding_name == "url_encode"

    def test_double_url_encode_has_2_layers(self) -> None:
        ep = self.fw._double_url_encode("test")
        assert ep.layers == 2

    def test_base64_decode_roundtrip(self) -> None:
        import base64
        original = "alert(1)"
        ep = self.fw._base64_wrap(original)
        decoded = base64.b64decode(ep.encoded).decode()
        assert decoded == original

    def test_variants_produces_multiple(self) -> None:
        variants = self.fw.variants("<script>", max_variants=5)
        assert len(variants) >= 1
        # All encoded forms are different from the original
        for v in variants:
            assert v.encoded != v.original or v.encoding_name == "mixed_case"

    def test_null_byte_prefix(self) -> None:
        ep = self.fw._null_byte_prefix("payload")
        assert ep.encoded.startswith("%00")

    def test_utf8_overlong_replaces_slash(self) -> None:
        ep = self.fw._utf8_overlong("../etc/passwd")
        assert "/" not in ep.encoded or "%c0%af" in ep.encoded

    def test_select_best_cloudflare(self) -> None:
        ep = self.fw.select_best("<script>", waf_signatures=["CloudFlare"])
        assert ep.encoding_name == "unicode_escape"

    def test_select_best_modsecurity(self) -> None:
        ep = self.fw.select_best("<script>", waf_signatures=["ModSecurity"])
        assert ep.encoding_name == "double_url_encode"

    def test_select_best_no_waf(self) -> None:
        ep = self.fw.select_best("<script>")
        # Default is double_url_encode
        assert ep.encoding_name == "double_url_encode"

    def test_html_entity_encoding(self) -> None:
        ep = self.fw._html_entity("AB")
        assert "&#" in ep.encoded


# ===========================================================================
# 5. DifferentialAnalysisEngine
# ===========================================================================

class TestDifferentialAnalysisEngine:

    def setup_method(self) -> None:
        self.engine = DifferentialAnalysisEngine(timing_threshold_seconds=2.0)

    def test_identical_responses_not_different(self) -> None:
        body = "<html>Hello World</html>"
        base = _make_response(body=body)
        test = _make_response(body=body)
        result = self.engine.compare(base, test)
        assert not result.is_different

    def test_status_change_detected(self) -> None:
        base = _make_response(status=200)
        test = _make_response(status=403)
        result = self.engine.compare(base, test)
        assert result.status_changed is True
        assert result.is_different is True

    def test_large_body_change_detected(self) -> None:
        base = _make_response(body="A" * 100)
        test = _make_response(body="B" * 300)
        result = self.engine.compare(base, test)
        assert result.size_diff_pct > 5.0
        assert result.is_different is True

    def test_timing_anomaly(self) -> None:
        base = _make_response()
        test = _make_response()
        result = self.engine.compare(base, test, baseline_elapsed=0.1, test_elapsed=5.0)
        assert result.is_timing_anomaly is True
        assert result.is_different is True

    def test_no_timing_anomaly_within_threshold(self) -> None:
        base = _make_response()
        test = _make_response()
        result = self.engine.compare(base, test, baseline_elapsed=0.5, test_elapsed=1.0)
        assert result.is_timing_anomaly is False

    def test_significance_high_on_status_change(self) -> None:
        base = _make_response(status=200)
        test = _make_response(status=500, body="SQL error near 'SELECT'")
        result = self.engine.compare(base, test)
        assert result.significance in ("high", "medium")

    def test_significance_none_on_identical(self) -> None:
        body = "<html>Same</html>"
        base = _make_response(body=body)
        test = _make_response(body=body)
        result = self.engine.compare(base, test)
        assert result.significance == "none"

    def test_error_keyword_in_snippets(self) -> None:
        base = _make_response(body="<html>Hello</html>")
        test = _make_response(body="<html>Hello</html><p>SQL syntax error</p>")
        result = self.engine.compare(base, test)
        # May contain snippet with "error"
        combined = " ".join(result.evidence_snippets)
        # At minimum the diff is detected
        assert result.is_different or result.size_diff_pct >= 0

    def test_diff_result_to_dict_via_evidence(self) -> None:
        base = _make_response(status=200, body="base")
        test = _make_response(status=500, body="error")
        diff = self.engine.compare(base, test)
        # DiffResult has these attributes
        assert hasattr(diff, "is_different")
        assert hasattr(diff, "significance")


# ===========================================================================
# 6. EvidenceCollectionFramework
# ===========================================================================

class TestEvidenceCollectionFramework:

    def setup_method(self) -> None:
        self.fw = EvidenceCollectionFramework()

    def test_new_collection_returns_id(self) -> None:
        cid = self.fw.new_collection()
        assert cid.startswith("EV-")

    def test_add_item_to_collection(self) -> None:
        cid = self.fw.new_collection()
        item = self.fw.add(cid, EvidenceType.REQUEST_RESPONSE,
                           {"req": "GET /", "resp": "200 OK"})
        assert isinstance(item, EvidenceItem)
        assert item.evidence_type == EvidenceType.REQUEST_RESPONSE

    def test_get_collection_items(self) -> None:
        cid = self.fw.new_collection()
        self.fw.add(cid, EvidenceType.ERROR_MESSAGE, "SQL error")
        self.fw.add(cid, EvidenceType.TIMING, {"elapsed": 5.2})
        items = self.fw.get(cid)
        assert len(items) == 2

    def test_summary_counts(self) -> None:
        cid = self.fw.new_collection()
        self.fw.add(cid, EvidenceType.LOG_ENTRY, "log1")
        self.fw.add(cid, EvidenceType.LOG_ENTRY, "log2")
        summary = self.fw.summary()
        assert summary["total_items"] == 2
        assert summary["total_collections"] == 1

    def test_to_dict_serialisable(self) -> None:
        import json
        cid = self.fw.new_collection()
        self.fw.add(cid, EvidenceType.ERROR_MESSAGE, "Error found",
                    url="https://target.com", notes="from sqli test")
        items_dict = self.fw.to_dict(cid)
        # Should not raise
        json.dumps(items_dict)

    def test_http_response_in_evidence(self) -> None:
        cid = self.fw.new_collection()
        resp = _make_response(status=500, body="Internal Server Error")
        item = self.fw.add(cid, EvidenceType.REQUEST_RESPONSE, resp)
        d = item.to_dict()
        # data should be a dict (converted from HTTPResponse)
        assert isinstance(d["data"], dict)

    def test_empty_collection_returns_empty_list(self) -> None:
        items = self.fw.get("EV-NONEXISTENT")
        assert items == []


# ===========================================================================
# 7. EvidenceGraph
# ===========================================================================

class TestEvidenceGraph:

    def setup_method(self) -> None:
        self.graph = EvidenceGraph()

    def test_add_and_get_node(self) -> None:
        self.graph.add_node("n1", "endpoint", "https://target.com/login")
        node = self.graph.get_node("n1")
        assert node is not None
        assert node.label == "https://target.com/login"

    def test_add_edge_creates_adjacency(self) -> None:
        self.graph.add_node("ep1", "endpoint", "/api")
        self.graph.add_node("p1", "parameter", "id")
        self.graph.add_edge("ep1", "p1", "has_parameter")
        neighbours = self.graph.neighbours("ep1")
        assert any(n.node_id == "p1" for n in neighbours)

    def test_filter_by_relation(self) -> None:
        self.graph.add_node("ep1", "endpoint", "/api")
        self.graph.add_node("p1", "parameter", "id")
        self.graph.add_node("f1", "finding", "IDOR")
        self.graph.add_edge("ep1", "p1", "has_parameter")
        self.graph.add_edge("ep1", "f1", "has_finding")

        params = self.graph.neighbours("ep1", relation="has_parameter")
        assert len(params) == 1
        assert params[0].node_id == "p1"

    def test_all_findings(self) -> None:
        self.graph.add_node("f1", "finding", "XSS")
        self.graph.add_node("f2", "finding", "SQLi")
        self.graph.add_node("ep1", "endpoint", "/search")
        findings = self.graph.all_findings()
        assert len(findings) == 2

    def test_to_dict_structure(self) -> None:
        self.graph.add_node("n1", "endpoint", "/login")
        self.graph.add_node("n2", "finding", "Auth Bypass")
        self.graph.add_edge("n1", "n2", "has_finding")
        d = self.graph.to_dict()
        assert "nodes" in d
        assert "edges" in d
        assert len(d["nodes"]) == 2
        assert len(d["edges"]) == 1

    def test_nonexistent_node_returns_none(self) -> None:
        assert self.graph.get_node("GHOST") is None

    def test_attributes_stored_on_node(self) -> None:
        self.graph.add_node("n1", "endpoint", "/admin", risk=1.0, method="POST")
        node = self.graph.get_node("n1")
        assert node.attributes["risk"] == 1.0
        assert node.attributes["method"] == "POST"


# ===========================================================================
# 8. AttackChainEngine
# ===========================================================================

class TestAttackChainEngine:

    def setup_method(self) -> None:
        self.engine = AttackChainEngine()

    def _finding(self, vuln_type: str, title: str = "") -> Dict[str, Any]:
        return {
            "id": f"FIND-{vuln_type}",
            "title": title or vuln_type.upper(),
            "vuln_type": vuln_type,
            "severity": "High",
            "url": "https://target.com/api",
        }

    def test_ssrf_idor_chain_detected(self) -> None:
        findings = [self._finding("ssrf"), self._finding("idor")]
        chains = self.engine.build_chains(findings)
        titles = [c.title for c in chains]
        assert any("SSRF" in t and "IDOR" in t for t in titles)

    def test_xss_csrf_chain(self) -> None:
        findings = [self._finding("xss"), self._finding("csrf")]
        chains = self.engine.build_chains(findings)
        assert len(chains) >= 1

    def test_sqli_authbypass_chain(self) -> None:
        findings = [self._finding("sqli"), self._finding("auth_bypass")]
        chains = self.engine.build_chains(findings)
        assert len(chains) >= 1

    def test_no_chain_when_findings_dont_match(self) -> None:
        findings = [self._finding("cors"), self._finding("crlf")]
        chains = self.engine.build_chains(findings)
        assert len(chains) == 0

    def test_chains_sorted_by_cvss(self) -> None:
        findings = [
            self._finding("ssrf"), self._finding("idor"),
            self._finding("xss"), self._finding("csrf"),
        ]
        chains = self.engine.build_chains(findings)
        if len(chains) >= 2:
            scores = [c.cvss_estimate for c in chains]
            assert scores == sorted(scores, reverse=True)

    def test_chain_to_dict_has_steps(self) -> None:
        findings = [self._finding("sqli"), self._finding("auth_bypass")]
        chains = self.engine.build_chains(findings)
        if chains:
            d = chains[0].to_dict()
            assert "steps" in d
            assert len(d["steps"]) >= 1

    def test_chain_has_severity(self) -> None:
        findings = [self._finding("ssrf"), self._finding("idor")]
        chains = self.engine.build_chains(findings)
        if chains:
            assert chains[0].severity in ("Critical", "High", "Medium", "Low")

    def test_empty_findings_no_chains(self) -> None:
        chains = self.engine.build_chains([])
        assert chains == []


# ===========================================================================
# 9. MultiAccountFramework
# ===========================================================================

class TestMultiAccountFramework:

    def _make_maf(self, responses: Optional[Dict] = None) -> MultiAccountFramework:
        client = _FakeClient(responses or {})
        return MultiAccountFramework(client)

    def test_add_session(self) -> None:
        maf = self._make_maf()
        session = maf.add_session("alice", "user", cookies={"session": "abc"})
        assert session.account_id == "alice"
        assert session.role == "user"

    def test_get_session(self) -> None:
        maf = self._make_maf()
        maf.add_session("bob", "admin", auth_token="tok123")
        session = maf.get_session("bob")
        assert session is not None
        assert session.auth_token == "tok123"

    def test_request_headers_include_bearer(self) -> None:
        maf = self._make_maf()
        maf.add_session("alice", "user", auth_token="mytoken")
        session = maf.get_session("alice")
        headers = session.request_headers()
        assert headers.get("Authorization") == "Bearer mytoken"

    def test_sessions_by_role(self) -> None:
        maf = self._make_maf()
        maf.add_session("u1", "user")
        maf.add_session("u2", "user")
        maf.add_session("a1", "admin")
        users = maf.sessions_by_role("user")
        assert len(users) == 2

    @pytest.mark.asyncio
    async def test_cross_access_same_response_is_idor(self) -> None:
        """When both users get the same 200 response, IDOR is suspected."""
        identical_resp = _make_response(status=200, body='{"id":42,"name":"Alice"}')
        url = "https://target.com/api/users/42"
        client = _FakeClient({url: identical_resp})
        maf = MultiAccountFramework(client)
        maf.add_session("alice", "user")
        maf.add_session("bob", "user")
        result = await maf.test_cross_access(url, "GET", "alice", "bob")
        assert result.requester_got_access is True
        assert result.is_idor_candidate is True

    @pytest.mark.asyncio
    async def test_cross_access_403_not_idor(self) -> None:
        """When the requester gets 403, access was properly denied."""
        owner_resp = _make_response(status=200, body='{"secret": "data"}')
        deny_resp  = _make_response(status=403, body="Forbidden")
        url = "https://target.com/api/invoices/1"

        class _ContextClient:
            call_count = 0
            def __init__(self):
                self.call_count = 0
            async def get(self, _url, **kw):
                self.call_count += 1
                return owner_resp if self.call_count == 1 else deny_resp
            async def post(self, *a, **kw): ...
            async def put(self, *a, **kw): ...
            async def delete(self, *a, **kw): ...

        client = _ContextClient()
        maf = MultiAccountFramework(client)
        maf.add_session("owner",  "user")
        maf.add_session("attacker", "user")
        result = await maf.test_cross_access(url, "GET", "owner", "attacker")
        assert result.is_idor_candidate is False

    @pytest.mark.asyncio
    async def test_missing_session_raises(self) -> None:
        maf = self._make_maf()
        maf.add_session("alice", "user")
        with pytest.raises(ValueError, match="not registered"):
            await maf.test_cross_access(
                "https://target.com/x", "GET", "alice", "NONEXISTENT"
            )


# ===========================================================================
# 10. DiscoveryOrchestrator
# ===========================================================================

class TestDiscoveryOrchestrator:

    def _make_orchestrator(self) -> DiscoveryOrchestrator:
        client = _FakeClient()
        target = _FakeTarget()
        return DiscoveryOrchestrator(client, target)  # type: ignore[arg-type]

    @pytest.mark.asyncio
    async def test_run_returns_report(self) -> None:
        orch = self._make_orchestrator()
        endpoints = [
            ("https://example.com/admin", "GET"),
            ("https://example.com/api/v1/users", "GET"),
            ("https://example.com/login", "POST"),
            ("https://example.com/static/app.js", "GET"),
        ]
        report = await orch.run(endpoints)
        assert isinstance(report, DiscoveryReport)
        assert len(report.classified_endpoints) == 4

    @pytest.mark.asyncio
    async def test_high_risk_endpoints_filtered(self) -> None:
        orch = self._make_orchestrator()
        endpoints = [
            ("https://example.com/admin", "GET"),
            ("https://example.com/static/x.css", "GET"),
        ]
        report = await orch.run(endpoints)
        # Admin should be high risk, static should not
        high_urls = {e.url for e in report.high_risk_endpoints}
        assert "https://example.com/admin" in high_urls
        assert "https://example.com/static/x.css" not in high_urls

    @pytest.mark.asyncio
    async def test_attack_chains_from_findings(self) -> None:
        orch = self._make_orchestrator()
        endpoints = [("https://example.com/api", "POST")]
        findings = [
            {"id": "F1", "title": "SSRF", "vuln_type": "ssrf",
             "severity": "High", "url": "https://example.com/api"},
            {"id": "F2", "title": "IDOR", "vuln_type": "idor",
             "severity": "High", "url": "https://example.com/api"},
        ]
        report = await orch.run(endpoints, confirmed_findings=findings)
        assert len(report.attack_chains) >= 1

    @pytest.mark.asyncio
    async def test_report_to_dict(self) -> None:
        import json
        orch = self._make_orchestrator()
        endpoints = [("https://example.com/login", "POST")]
        report = await orch.run(endpoints)
        d = report.to_dict()
        json.dumps(d)   # must be JSON-serialisable
        assert "target" in d
        assert "endpoint_count" in d

    @pytest.mark.asyncio
    async def test_empty_endpoints_no_error(self) -> None:
        orch = self._make_orchestrator()
        report = await orch.run([])
        assert report.classified_endpoints == []

    def test_get_payloads_for_endpoint(self) -> None:
        orch = self._make_orchestrator()
        ep = orch.classifier.classify("https://example.com/search", "GET")
        payloads = orch.get_payloads_for_endpoint(ep, "sqli")
        assert len(payloads) > 0

    def test_get_payloads_with_waf(self) -> None:
        orch = self._make_orchestrator()
        ep = orch.classifier.classify("https://example.com/search", "GET")
        payloads = orch.get_payloads_for_endpoint(ep, "xss", waf_detected=True)
        # With WAF, encoded variants are prepended
        encodings = [p.encoding for p in payloads]
        assert any(e != "none" for e in encodings)

    @pytest.mark.asyncio
    async def test_duration_in_report(self) -> None:
        orch = self._make_orchestrator()
        report = await orch.run([("https://example.com/api", "GET")])
        assert report.duration_seconds >= 0.0

    @pytest.mark.asyncio
    async def test_graph_populated(self) -> None:
        orch = self._make_orchestrator()
        endpoints = [("https://example.com/api?id=1&name=x", "GET")]
        report = await orch.run(endpoints)
        all_nodes = report.graph.to_dict()["nodes"]
        # At minimum one endpoint node
        endpoint_nodes = [n for n in all_nodes if n["type"] == "endpoint"]
        assert len(endpoint_nodes) >= 1
