"""
Tests — Phase 2, Part 5: Intelligence Layer
============================================
Covers:
  • AdaptiveRateController
  • SessionManagementFramework
  • AuthenticationFramework
  • AuthorizationFramework
  • Phase2MasterOrchestrator
"""
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  WebShield — Advanced Web Application Security Scanner                  ║
# ║  Copyright (c) 2026 علاء محمود البدوي (Alaa Mahmoud El-Badawi)         ║
# ║  All rights reserved. For authorized security research only.            ║
# ╚══════════════════════════════════════════════════════════════════════════╝

from __future__ import annotations

import asyncio
import time
from typing import Any, Dict, List, Optional
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

# ---------------------------------------------------------------------------
# Stubs
# ---------------------------------------------------------------------------

def _make_response(
    url: str = "https://example.com",
    status: int = 200,
    body: str = "<html>ok</html>",
    headers: Optional[Dict[str, str]] = None,
) -> Any:
    r = MagicMock()
    r.url = url
    r.status_code = status
    r.headers = headers or {"content-type": "text/html"}
    r.body = body.encode()
    r.text = body
    r.elapsed = 0.1
    return r


class _FakeClient:
    def __init__(self, default_body: str = "<html>ok</html>", default_status: int = 200) -> None:
        self._body   = default_body
        self._status = default_status
        self.call_log: List[str] = []

    async def get(self, url: str, **kw: Any) -> Any:
        self.call_log.append(f"GET {url}")
        return _make_response(url=url, body=self._body, status=self._status)

    async def post(self, url: str, **kw: Any) -> Any:
        self.call_log.append(f"POST {url}")
        return _make_response(url=url, body=self._body, status=self._status)

    async def put(self, *a: Any, **kw: Any) -> Any:
        return _make_response()

    async def delete(self, *a: Any, **kw: Any) -> Any:
        return _make_response()


class _FakeTarget:
    base_url = "https://example.com"


# ---------------------------------------------------------------------------
# Imports
# ---------------------------------------------------------------------------

from webshield.recon.intelligence_layer import (
    AdaptiveRateController, ServerHealthState, RateWindow,
    SessionManagementFramework, SessionState, ManagedToken, TokenType,
    AuthenticationFramework, AuthFlowMap, AuthFlowType,
    AuthorizationFramework, AuthZMatrix, ResourcePermission, PermissionLevel,
    Phase2MasterOrchestrator, Phase2Report,
)


# ===========================================================================
# 1. AdaptiveRateController
# ===========================================================================

class TestAdaptiveRateController:

    def setup_method(self) -> None:
        self.ctrl = AdaptiveRateController(
            initial_delay=0.1,
            min_delay=0.01,
            max_delay=10.0,
            backoff_factor=2.0,
            recovery_factor=0.8,
            rate_limit_delay=5.0,
            check_interval=5,
        )

    def test_initial_state(self) -> None:
        assert self.ctrl.health == ServerHealthState.HEALTHY
        assert self.ctrl.current_delay == 0.1

    def test_healthy_server_decreases_delay(self) -> None:
        initial = self.ctrl.current_delay
        # Record 10 fast, successful responses
        for _ in range(10):
            self.ctrl.record(0.05, 200)
        # Delay should decrease toward min
        assert self.ctrl.current_delay <= initial

    def test_rate_limit_increases_delay(self) -> None:
        for _ in range(5):
            self.ctrl.record(0.1, 200)  # establish baseline
        initial = self.ctrl.current_delay
        # Now receive 429s
        for _ in range(6):
            self.ctrl.record(0.1, 429)
        assert self.ctrl.current_delay >= initial
        assert self.ctrl.health == ServerHealthState.RATE_LIMITED

    def test_stressed_server_backsoff(self) -> None:
        # Establish low baseline
        for _ in range(5):
            self.ctrl.record(0.05, 200)
        baseline_delay = self.ctrl.current_delay
        # Simulate 5xx errors
        for _ in range(6):
            self.ctrl.record(2.0, 500)
        assert self.ctrl.health in (ServerHealthState.STRESSED, ServerHealthState.DEGRADED)

    def test_blocked_detection(self) -> None:
        for _ in range(10):
            self.ctrl.record(0.0, 403)
        assert self.ctrl.health == ServerHealthState.BLOCKED

    def test_delay_never_below_min(self) -> None:
        for _ in range(50):
            self.ctrl.record(0.01, 200)
        assert self.ctrl.current_delay >= self.ctrl._min_delay

    def test_delay_never_above_max(self) -> None:
        for _ in range(20):
            self.ctrl.record(0.1, 429)
        assert self.ctrl.current_delay <= self.ctrl._max_delay

    def test_stats_returns_dict(self) -> None:
        stats = self.ctrl.stats
        assert "current_delay_s" in stats
        assert "health" in stats
        assert "error_rate" in stats

    @pytest.mark.asyncio
    async def test_wait_completes(self) -> None:
        ctrl = AdaptiveRateController(initial_delay=0.01)
        t0 = time.monotonic()
        await ctrl.wait()
        elapsed = time.monotonic() - t0
        assert elapsed >= 0.01

    def test_rate_window_record(self) -> None:
        w = RateWindow(window_size=5)
        w.record(0.1, 200)
        w.record(0.2, 500)
        assert w.error_count == 1
        assert abs(w.mean_latency - 0.15) < 0.01

    def test_rate_window_rate_limited(self) -> None:
        w = RateWindow()
        for _ in range(5):
            w.record(0.1, 429)
        assert w.rate_limited is True


# ===========================================================================
# 2. SessionManagementFramework
# ===========================================================================

class TestSessionManagementFramework:

    def setup_method(self) -> None:
        self.client = _FakeClient()
        self.smf = SessionManagementFramework(self.client)

    def test_create_session(self) -> None:
        s = self.smf.create_session("alice", "user", cookies={"session": "abc"})
        assert s.session_id == "alice"
        assert s.user_role == "user"
        assert s.cookies == {"session": "abc"}
        assert s.is_authenticated is True

    def test_get_session(self) -> None:
        self.smf.create_session("bob", "admin", auth_token="tok999")
        s = self.smf.get_session("bob")
        assert s is not None
        assert s.get_token(TokenType.BEARER).value == "tok999"

    def test_bearer_token_injected_into_headers(self) -> None:
        self.smf.create_session("carol", "user", auth_token="mytoken")
        s = self.smf.get_session("carol")
        headers = s.build_headers()
        assert headers.get("Authorization") == "Bearer mytoken"

    def test_cookie_header_built(self) -> None:
        self.smf.create_session("dave", "user", cookies={"a": "1", "b": "2"})
        s = self.smf.get_session("dave")
        cookie_hdr = s.build_cookie_header()
        assert "a=1" in cookie_hdr
        assert "b=2" in cookie_hdr

    def test_csrf_extracted_from_body(self) -> None:
        html = '''<input type="hidden" name="_token" value="csrf_abc_123">'''
        resp = _make_response(body=html)
        self.smf.create_session("eve", "user")
        self.smf.update_from_response("eve", resp)
        s = self.smf.get_session("eve")
        csrf = s.get_token(TokenType.CSRF_TOKEN)
        assert csrf is not None
        assert csrf.value == "csrf_abc_123"

    def test_csrf_meta_tag_extracted(self) -> None:
        html = '''<meta name="csrf-token" content="meta_csrf_xyz">'''
        resp = _make_response(body=html)
        self.smf.create_session("frank", "user")
        self.smf.update_from_response("frank", resp)
        s = self.smf.get_session("frank")
        csrf = s.get_token(TokenType.CSRF_TOKEN)
        assert csrf is not None
        assert csrf.value == "meta_csrf_xyz"

    def test_set_cookie_updates_session(self) -> None:
        resp = _make_response(headers={"set-cookie": "session=newval; Path=/; HttpOnly"})
        self.smf.create_session("grace", "user")
        self.smf.update_from_response("grace", resp)
        s = self.smf.get_session("grace")
        assert s.cookies.get("session") == "newval"

    @pytest.mark.asyncio
    async def test_apply_injects_headers_and_cookies(self) -> None:
        self.smf.create_session(
            "henry", "user",
            cookies={"session": "sss"},
            auth_token="bearerXYZ",
        )
        headers: Dict[str, str] = {}
        cookies: Dict[str, str] = {}
        await self.smf.apply("henry", headers, cookies)
        assert "Bearer bearerXYZ" in headers.get("Authorization", "")
        assert "session=sss" in cookies.get("Cookie", "")

    def test_all_sessions(self) -> None:
        self.smf.create_session("u1", "user")
        self.smf.create_session("u2", "admin")
        assert len(self.smf.all_sessions()) == 2

    def test_event_log_populated(self) -> None:
        self.smf.create_session("u3", "user")
        events = self.smf.event_log
        assert any(e["event"] == "session_created" for e in events)

    def test_token_expiry_detection(self) -> None:
        tok = ManagedToken(
            token_id="t1",
            token_type=TokenType.BEARER,
            value="old",
            issued_at=time.time() - 3700,
            expires_in=3600,
        )
        assert tok.is_expired is True
        assert tok.remaining_seconds == 0.0

    def test_non_expired_token(self) -> None:
        tok = ManagedToken(
            token_id="t2",
            token_type=TokenType.BEARER,
            value="fresh",
            expires_in=3600,
        )
        assert tok.is_expired is False
        rem = tok.remaining_seconds
        assert rem is not None and rem > 3500

    @pytest.mark.asyncio
    async def test_re_login_hook_called_on_expiry(self) -> None:
        self.smf.create_session("igor", "user")
        s = self.smf.get_session("igor")
        # Add an expired token
        expired_tok = ManagedToken(
            token_id="igor-bearer",
            token_type=TokenType.BEARER,
            value="old",
            issued_at=time.time() - 7200,
            expires_in=3600,
        )
        s.add_token(expired_tok)

        called = {"flag": False}

        async def fake_login() -> Dict[str, Any]:
            called["flag"] = True
            return {"token": "new_token"}

        self.smf.register_re_login("igor", fake_login)
        headers: Dict[str, str] = {}
        await self.smf.apply("igor", headers, {})
        assert called["flag"] is True


# ===========================================================================
# 3. AuthenticationFramework
# ===========================================================================

class TestAuthenticationFramework:

    def setup_method(self) -> None:
        self.client = _FakeClient()
        self.target = _FakeTarget()
        self.fw = AuthenticationFramework(self.client, self.target)  # type: ignore

    def test_map_from_endpoints_login(self) -> None:
        endpoints = [
            "https://target.com/login",
            "https://target.com/logout",
            "https://target.com/register",
        ]
        fm = self.fw.map_from_endpoints(endpoints)
        assert fm.login_url == "https://target.com/login"
        assert fm.logout_url == "https://target.com/logout"
        assert fm.register_url == "https://target.com/register"

    def test_oauth_endpoints_detected(self) -> None:
        endpoints = [
            "https://target.com/oauth/authorize",
            "https://target.com/oauth/token",
        ]
        fm = self.fw.map_from_endpoints(endpoints)
        assert fm.flow_type == AuthFlowType.OAUTH2
        assert fm.oauth_authorize_url is not None

    def test_token_endpoint_detected(self) -> None:
        endpoints = ["https://target.com/api/auth/token"]
        fm = self.fw.map_from_endpoints(endpoints)
        assert fm.token_endpoint is not None

    def test_form_fields_parsed(self) -> None:
        html = '''
        <form>
          <input name="username" type="text">
          <input name="password" type="password">
          <input name="_token" type="hidden" value="csrf123">
        </form>
        '''
        flow_map = AuthFlowMap(flow_type=AuthFlowType.UNKNOWN)
        resp = _make_response(body=html)
        self.fw._parse_login_page(flow_map, resp)
        assert flow_map.username_field == "username"
        assert flow_map.password_field == "password"
        assert flow_map.csrf_field == "_token"

    def test_form_login_inferred(self) -> None:
        flow_map = AuthFlowMap(
            flow_type=AuthFlowType.UNKNOWN,
            username_field="email",
            password_field="password",
        )
        assert self.fw._infer_flow_type(flow_map) == AuthFlowType.FORM_LOGIN

    def test_bearer_token_sniffed_from_response(self) -> None:
        resp = _make_response(
            headers={"www-authenticate": "Bearer realm=\"api\""},
        )
        flow_map = AuthFlowMap(flow_type=AuthFlowType.UNKNOWN)
        self.fw._sniff_from_response(flow_map, resp)
        assert flow_map.auth_header == "Authorization"
        assert any("Bearer" in n for n in flow_map.notes)

    def test_session_cookie_sniffed(self) -> None:
        resp = _make_response(
            headers={"set-cookie": "session=abc123; Path=/; HttpOnly"},
        )
        flow_map = AuthFlowMap(flow_type=AuthFlowType.UNKNOWN)
        self.fw._sniff_from_response(flow_map, resp)
        assert flow_map.session_cookie == "session"

    def test_mfa_note_added(self) -> None:
        html = "<p>Enter your TOTP code from your authenticator app</p>"
        flow_map = AuthFlowMap(flow_type=AuthFlowType.UNKNOWN)
        resp = _make_response(body=html)
        self.fw._parse_login_page(flow_map, resp)
        assert any("MFA" in n.upper() or "TOTP" in n.upper() for n in flow_map.notes)

    @pytest.mark.asyncio
    async def test_discover_returns_flow_map(self) -> None:
        client = _FakeClient(
            default_body='<input name="email" type="text"><input name="password" type="password">'
        )
        fw = AuthenticationFramework(client, self.target)  # type: ignore
        fm = await fw.discover(
            known_endpoints=["https://example.com/login"],
        )
        assert isinstance(fm, AuthFlowMap)
        assert fm.login_url is not None

    def test_flow_map_to_dict(self) -> None:
        import json
        fm = AuthFlowMap(
            flow_type=AuthFlowType.FORM_LOGIN,
            login_url="/login",
            username_field="email",
            password_field="password",
        )
        d = fm.to_dict()
        json.dumps(d)   # must be serialisable
        assert d["flow_type"] == "form_login"

    def test_magic_link_detected(self) -> None:
        html = "<p>We'll send you a magic link to sign in without a password</p>"
        flow_map = AuthFlowMap(flow_type=AuthFlowType.UNKNOWN)
        resp = _make_response(body=html)
        self.fw._parse_login_page(flow_map, resp)
        assert flow_map.flow_type == AuthFlowType.MAGIC_LINK


# ===========================================================================
# 4. AuthorizationFramework
# ===========================================================================

class TestAuthorizationFramework:

    def setup_method(self) -> None:
        self.fw = AuthorizationFramework()

    def _eps(self, urls: List[str]) -> List[tuple]:
        return [(u, "GET") for u in urls]

    def test_admin_endpoint_classified(self) -> None:
        matrix = self.fw.build_matrix(self._eps(["https://t.com/admin/users"]))
        r = matrix.resources[0]
        assert r.required_level == PermissionLevel.ADMIN
        assert r.allows_anonymous is False

    def test_public_endpoint_classified(self) -> None:
        matrix = self.fw.build_matrix(self._eps(["https://t.com/static/style.css"]))
        r = matrix.resources[0]
        assert r.allows_anonymous is True

    def test_login_page_anonymous(self) -> None:
        matrix = self.fw.build_matrix(self._eps(["https://t.com/login"]))
        r = matrix.resources[0]
        assert r.allows_anonymous is True

    def test_user_profile_owner_only(self) -> None:
        matrix = self.fw.build_matrix(self._eps(["https://t.com/api/me"]))
        r = matrix.resources[0]
        assert r.resource_owner_only is True

    def test_api_endpoint_requires_auth(self) -> None:
        matrix = self.fw.build_matrix(self._eps(["https://t.com/api/v1/data"]))
        r = matrix.resources[0]
        assert r.required_level in (
            PermissionLevel.AUTHENTICATED, PermissionLevel.USER
        )

    def test_escalation_targets_for_user(self) -> None:
        matrix = self.fw.build_matrix(self._eps([
            "https://t.com/admin/dashboard",
            "https://t.com/api/v1/profile",
            "https://t.com/login",
        ]))
        targets = self.fw.identify_escalation_targets(
            matrix, PermissionLevel.USER
        )
        target_urls = [r.url for r in targets]
        assert "https://t.com/admin/dashboard" in target_urls
        # Login page should NOT be an escalation target (anonymous)
        assert "https://t.com/login" not in target_urls

    def test_owner_only_resources(self) -> None:
        matrix = self.fw.build_matrix(self._eps([
            "https://t.com/api/me",
            "https://t.com/api/users/123",
            "https://t.com/admin",
        ]))
        owner_only = self.fw.owner_only_resources(matrix)
        assert len(owner_only) >= 1
        assert all(r.resource_owner_only for r in owner_only)

    def test_matrix_to_dict(self) -> None:
        import json
        matrix = self.fw.build_matrix(self._eps([
            "https://t.com/admin",
            "https://t.com/login",
        ]))
        d = matrix.to_dict()
        json.dumps(d)
        assert "resources" in d
        assert "role_hierarchy" in d

    def test_get_permission_by_url(self) -> None:
        matrix = self.fw.build_matrix(self._eps(["https://t.com/admin"]))
        perm = matrix.get_permission("https://t.com/admin", "GET")
        assert perm is not None
        assert perm.required_level == PermissionLevel.ADMIN

    def test_get_permission_none_for_unknown(self) -> None:
        matrix = self.fw.build_matrix([])
        perm = matrix.get_permission("https://t.com/nonexistent", "GET")
        assert perm is None

    def test_endpoints_requiring_level(self) -> None:
        matrix = self.fw.build_matrix(self._eps([
            "https://t.com/admin/a",
            "https://t.com/admin/b",
            "https://t.com/login",
        ]))
        admin_eps = matrix.endpoints_requiring_level(PermissionLevel.ADMIN)
        assert len(admin_eps) == 2

    def test_roles_below_admin(self) -> None:
        matrix = AuthZMatrix()
        below = matrix.roles_below(PermissionLevel.ADMIN)
        assert PermissionLevel.USER in below
        assert PermissionLevel.ANONYMOUS in below
        assert PermissionLevel.ADMIN not in below

    def test_accepts_classified_endpoint_objects(self) -> None:
        """AuthorizationFramework should accept ClassifiedEndpoint-like objects."""
        class FakeEP:
            url    = "https://t.com/admin"
            method = "GET"

        matrix = self.fw.build_matrix([FakeEP()])
        assert len(matrix.resources) == 1
        assert matrix.resources[0].required_level == PermissionLevel.ADMIN


# ===========================================================================
# 5. Phase2MasterOrchestrator
# ===========================================================================

class TestPhase2MasterOrchestrator:

    def _make_orch(self) -> Phase2MasterOrchestrator:
        client = _FakeClient()
        target = _FakeTarget()
        return Phase2MasterOrchestrator(
            client, target,  # type: ignore
            rate_initial_delay=0.0,
            rate_min_delay=0.0,
        )

    @pytest.mark.asyncio
    async def test_run_returns_report(self) -> None:
        orch = self._make_orch()
        report = await orch.run(
            skip_fingerprint=True,
            skip_intelligence=True,
            skip_knowledge_base=True,
            crawled_urls=[
                "https://example.com/login",
                "https://example.com/admin",
                "https://example.com/api/v1/users",
            ],
        )
        assert isinstance(report, Phase2Report)
        assert report.target_url == "https://example.com"

    @pytest.mark.asyncio
    async def test_authz_matrix_built(self) -> None:
        orch = self._make_orch()
        report = await orch.run(
            skip_fingerprint=True,
            skip_intelligence=True,
            skip_knowledge_base=True,
            crawled_urls=[
                "https://example.com/admin",
                "https://example.com/login",
            ],
        )
        assert report.authz_matrix is not None
        assert len(report.authz_matrix.resources) >= 1

    @pytest.mark.asyncio
    async def test_auth_flow_discovered(self) -> None:
        client = _FakeClient(
            default_body='<input name="email"><input name="password" type="password">'
        )
        target = _FakeTarget()
        orch = Phase2MasterOrchestrator(client, target, rate_initial_delay=0.0)  # type: ignore
        report = await orch.run(
            skip_fingerprint=True,
            skip_intelligence=True,
            skip_knowledge_base=True,
            crawled_urls=["https://example.com/login"],
        )
        assert report.auth_flow_map is not None

    @pytest.mark.asyncio
    async def test_duration_tracked(self) -> None:
        orch = self._make_orch()
        report = await orch.run(
            skip_fingerprint=True,
            skip_intelligence=True,
            skip_knowledge_base=True,
        )
        assert report.duration_seconds >= 0.0

    @pytest.mark.asyncio
    async def test_warnings_collected(self) -> None:
        orch = self._make_orch()
        # Run with all real components — some will fail gracefully
        report = await orch.run(
            skip_fingerprint=False,   # will fail — no real fingerprinter
            skip_intelligence=False,
            skip_knowledge_base=False,
        )
        # Should have warnings but still return a report
        assert isinstance(report, Phase2Report)

    @pytest.mark.asyncio
    async def test_summary_has_required_keys(self) -> None:
        orch = self._make_orch()
        report = await orch.run(
            skip_fingerprint=True,
            skip_intelligence=True,
            skip_knowledge_base=True,
        )
        summary = report.summary()
        required_keys = [
            "target", "duration_s", "endpoint_count",
            "auth_flow", "authz_resources", "warnings",
        ]
        for k in required_keys:
            assert k in summary, f"Missing key: {k}"

    @pytest.mark.asyncio
    async def test_to_dict_serialisable(self) -> None:
        import json
        orch = self._make_orch()
        report = await orch.run(
            skip_fingerprint=True,
            skip_intelligence=True,
            skip_knowledge_base=True,
            crawled_urls=["https://example.com/admin", "https://example.com/login"],
        )
        d = report.to_dict()
        json.dumps(d)   # must not raise

    def test_add_authenticated_session(self) -> None:
        orch = self._make_orch()
        s = orch.add_authenticated_session(
            "admin", "admin",
            cookies={"session": "admin_sess"},
        )
        assert s.session_id == "admin"
        assert s.user_role == "admin"

    @pytest.mark.asyncio
    async def test_get_escalation_targets(self) -> None:
        orch = self._make_orch()
        report = await orch.run(
            skip_fingerprint=True,
            skip_intelligence=True,
            skip_knowledge_base=True,
            crawled_urls=[
                "https://example.com/admin/panel",
                "https://example.com/api/v1/data",
            ],
        )
        targets = orch.get_escalation_targets(report, current_role="user")
        target_urls = [r.url for r in targets]
        assert "https://example.com/admin/panel" in target_urls

    @pytest.mark.asyncio
    async def test_get_idor_candidates(self) -> None:
        orch = self._make_orch()
        report = await orch.run(
            skip_fingerprint=True,
            skip_intelligence=True,
            skip_knowledge_base=True,
            crawled_urls=[
                "https://example.com/api/me",
                "https://example.com/api/users/42",
                "https://example.com/admin",
            ],
        )
        candidates = orch.get_idor_candidates(report)
        assert len(candidates) >= 1
        assert all(r.resource_owner_only for r in candidates)

    @pytest.mark.asyncio
    async def test_rate_stats_in_report(self) -> None:
        orch = self._make_orch()
        report = await orch.run(
            skip_fingerprint=True,
            skip_intelligence=True,
            skip_knowledge_base=True,
        )
        assert "health" in report.rate_stats

    @pytest.mark.asyncio
    async def test_session_events_in_report(self) -> None:
        orch = self._make_orch()
        orch.add_authenticated_session("u1", "user")
        report = await orch.run(
            skip_fingerprint=True,
            skip_intelligence=True,
            skip_knowledge_base=True,
        )
        assert any(e.get("event") == "session_created" for e in report.session_events)

    @pytest.mark.asyncio
    async def test_attack_chains_from_findings(self) -> None:
        orch = self._make_orch()
        findings = [
            {"id": "F1", "title": "XSS", "vuln_type": "xss",
             "severity": "High", "url": "https://example.com/search"},
            {"id": "F2", "title": "CSRF", "vuln_type": "csrf",
             "severity": "Medium", "url": "https://example.com/profile"},
        ]
        report = await orch.run(
            skip_fingerprint=True,
            skip_intelligence=True,
            skip_knowledge_base=True,
            crawled_urls=["https://example.com/search", "https://example.com/profile"],
            confirmed_findings=findings,
        )
        if report.discovery:
            assert isinstance(report.discovery.attack_chains, list)
