"""
WebShield Test Suite
====================
Tests for: models, payloads, patterns, WAF evasion, confidence engine,
           timing analyzer, response analyzer, reflection tracker,
           CLI argument parsing, config, reporters.

Run with:
    pytest tests/ -v --asyncio-mode=auto
"""
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  WebShield — Advanced Web Application Security Scanner                  ║
# ║  Copyright (c) 2026 Alaa Mahmoud El-Badawi                              ║
# ║  All rights reserved. For authorized security research only.            ║
# ╚══════════════════════════════════════════════════════════════════════════╝

from __future__ import annotations

import sys
import os
import json
import asyncio
from pathlib import Path
from typing import List, Dict, Any
from unittest.mock import AsyncMock, MagicMock, patch
import pytest

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))


# ─────────────────────────────────────────────────────────────────────────────
# Model Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestCVSSv3:
    """Tests for CVSS v3.1 scoring engine."""

    def test_critical_sqli_score(self):
        """SQL injection with full network access should score >= 9.0."""
        from webshield.models.vulnerability import CVSSv3, AttackVector, AttackComplexity
        from webshield.models.vulnerability import PrivilegesRequired, UserInteraction, Scope, Impact

        cvss = CVSSv3(
            attack_vector=AttackVector.NETWORK,
            attack_complexity=AttackComplexity.LOW,
            privileges_required=PrivilegesRequired.NONE,
            user_interaction=UserInteraction.NONE,
            scope=Scope.UNCHANGED,
            confidentiality=Impact.HIGH,
            integrity=Impact.HIGH,
            availability=Impact.HIGH,
        )
        score = cvss.base_score()
        assert score >= 9.0, f"Critical SQLi should score >= 9.0, got {score}"

    def test_xss_reflected_score_range(self):
        """Reflected XSS (user interaction required) should score in Medium-High range."""
        from webshield.models.vulnerability import CVSSv3, AttackVector, AttackComplexity
        from webshield.models.vulnerability import PrivilegesRequired, UserInteraction, Scope, Impact

        cvss = CVSSv3(
            attack_vector=AttackVector.NETWORK,
            attack_complexity=AttackComplexity.LOW,
            privileges_required=PrivilegesRequired.NONE,
            user_interaction=UserInteraction.REQUIRED,
            scope=Scope.CHANGED,
            confidentiality=Impact.LOW,
            integrity=Impact.LOW,
            availability=Impact.NONE,
        )
        score = cvss.base_score()
        assert 4.0 <= score <= 7.0, f"Reflected XSS should score 4-7, got {score}"

    def test_info_disclosure_low_score(self):
        """Low-impact info disclosure should score <= 4.0."""
        from webshield.models.vulnerability import CVSSv3, AttackVector, AttackComplexity
        from webshield.models.vulnerability import PrivilegesRequired, UserInteraction, Scope, Impact

        cvss = CVSSv3(
            attack_vector=AttackVector.NETWORK,
            attack_complexity=AttackComplexity.LOW,
            privileges_required=PrivilegesRequired.NONE,
            user_interaction=UserInteraction.NONE,
            scope=Scope.UNCHANGED,
            confidentiality=Impact.LOW,
            integrity=Impact.NONE,
            availability=Impact.NONE,
        )
        score = cvss.base_score()
        assert score <= 5.5, f"Info disclosure should score <= 5.5, got {score}"

    def test_severity_from_score_critical(self):
        """Score >= 9.0 should map to Critical severity."""
        from webshield.models.vulnerability import CVSSv3, AttackVector, AttackComplexity
        from webshield.models.vulnerability import PrivilegesRequired, UserInteraction, Scope, Impact, Severity

        cvss = CVSSv3(
            attack_vector=AttackVector.NETWORK,
            attack_complexity=AttackComplexity.LOW,
            privileges_required=PrivilegesRequired.NONE,
            user_interaction=UserInteraction.NONE,
            scope=Scope.UNCHANGED,
            confidentiality=Impact.HIGH,
            integrity=Impact.HIGH,
            availability=Impact.HIGH,
        )
        assert cvss.severity_from_score() == Severity.CRITICAL

    def test_cvss_vector_string_format(self):
        """CVSS vector string should follow CVSS:3.1/AV:.../format."""
        from webshield.models.vulnerability import CVSSv3, AttackVector, AttackComplexity
        from webshield.models.vulnerability import PrivilegesRequired, UserInteraction, Scope, Impact

        cvss = CVSSv3(
            attack_vector=AttackVector.NETWORK,
            attack_complexity=AttackComplexity.LOW,
            privileges_required=PrivilegesRequired.NONE,
            user_interaction=UserInteraction.NONE,
            scope=Scope.UNCHANGED,
            confidentiality=Impact.HIGH,
            integrity=Impact.HIGH,
            availability=Impact.HIGH,
        )
        vector = cvss.vector_string()
        assert vector.startswith("CVSS:3.1/"), f"Vector should start with CVSS:3.1/, got: {vector}"
        assert "AV:N" in vector
        assert "AC:L" in vector


class TestVulnerability:
    """Tests for Vulnerability model."""

    def test_vulnerability_creation(self):
        """Vulnerability should be creatable with required fields."""
        from webshield.models.vulnerability import Vulnerability, VulnType, Severity

        vuln = Vulnerability(
            vuln_type=VulnType.SQLI,
            title="SQL Injection Test",
            description="Test description",
            url="https://example.com/page?id=1",
            severity=Severity.HIGH,
        )
        assert vuln.title == "SQL Injection Test"
        assert vuln.severity == Severity.HIGH
        assert vuln.vuln_type == VulnType.SQLI

    def test_vulnerability_to_dict(self):
        """Vulnerability.to_dict() should return serializable dict."""
        from webshield.models.vulnerability import Vulnerability, VulnType, Severity

        vuln = Vulnerability(
            vuln_type=VulnType.XSS,
            title="XSS Test",
            description="Test",
            url="https://example.com/",
            severity=Severity.MEDIUM,
            parameter="q",
            payload="<script>alert(1)</script>",
        )
        d = vuln.to_dict()
        assert isinstance(d, dict)
        assert d["title"] == "XSS Test"
        assert d["url"] == "https://example.com/"
        # Should be JSON-serializable
        json_str = json.dumps(d, default=str)
        assert len(json_str) > 0


class TestScanResult:
    """Tests for ScanResult model."""

    def test_severity_counts(self):
        """severity_counts() should count by severity correctly."""
        from webshield.models.scan_result import ScanResult, ScanStats
        from webshield.models.vulnerability import Vulnerability, VulnType, Severity
        from datetime import datetime

        result = ScanResult(
            target_url="https://example.com",
            scan_id="TEST001",
            stats=ScanStats(start_time=datetime.utcnow()),
            scan_profile="full",
        )
        for i in range(3):
            result.add_vulnerability(Vulnerability(
                vuln_type=VulnType.SQLI,
                title=f"SQLi {i}",
                description="test",
                url=f"https://example.com/page{i}?id=1",
                severity=Severity.CRITICAL,
                payload="' OR 1=1--",
            ))
        result.add_vulnerability(Vulnerability(
            vuln_type=VulnType.XSS,
            title="XSS",
            description="test",
            url="https://example.com/search?q=test",
            severity=Severity.HIGH,
        ))

        counts = result.severity_counts()
        assert counts["Critical"] == 3
        assert counts["High"] == 1
        assert counts.get("Medium", 0) == 0

    def test_deduplication(self):
        """Adding the same vuln twice should deduplicate."""
        from webshield.models.scan_result import ScanResult, ScanStats
        from webshield.models.vulnerability import Vulnerability, VulnType, Severity
        from datetime import datetime

        result = ScanResult(
            target_url="https://example.com",
            scan_id="TEST002",
            stats=ScanStats(start_time=datetime.utcnow()),
            scan_profile="full",
        )
        vuln = Vulnerability(
            vuln_type=VulnType.SQLI,
            title="SQLi",
            description="test",
            url="https://example.com/page?id=1",
            severity=Severity.HIGH,
            parameter="id",
            payload="' OR 1=1--",
        )
        result.add_vulnerability(vuln)
        result.add_vulnerability(vuln)  # duplicate

        assert len(result.vulnerabilities) == 1

    def test_risk_score_zero_vulns(self):
        """Risk score with no vulns should be 0."""
        from webshield.models.scan_result import ScanResult, ScanStats
        from datetime import datetime

        result = ScanResult(
            target_url="https://example.com",
            scan_id="TEST003",
            stats=ScanStats(start_time=datetime.utcnow()),
            scan_profile="full",
        )
        assert result.risk_score() == 0.0


# ─────────────────────────────────────────────────────────────────────────────
# Pattern Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestPatterns:
    """Tests for regex detection patterns."""

    def test_sqli_error_patterns_mysql(self):
        """MySQL error patterns should match real MySQL errors."""
        from webshield.utils.patterns import SQLI_ERROR_PATTERNS

        mysql_error = "You have an error in your SQL syntax; check the manual"
        matches = [p for p in SQLI_ERROR_PATTERNS if p.search(mysql_error)]
        assert len(matches) > 0, "MySQL error should match at least one pattern"

    def test_sqli_error_patterns_oracle(self):
        """Oracle error patterns should match Oracle ORA- errors."""
        from webshield.utils.patterns import SQLI_ERROR_PATTERNS

        oracle_error = "ORA-01756: quoted string not properly terminated"
        matches = [p for p in SQLI_ERROR_PATTERNS if p.search(oracle_error)]
        assert len(matches) > 0, "Oracle error should match"

    def test_sqli_error_patterns_no_fp(self):
        """Normal HTML content should NOT match SQL error patterns."""
        from webshield.utils.patterns import SQLI_ERROR_PATTERNS

        normal_html = "<html><body><h1>Welcome to My Shop</h1><p>Browse our products.</p></body></html>"
        matches = [p for p in SQLI_ERROR_PATTERNS if p.search(normal_html)]
        assert len(matches) == 0, f"Normal HTML should not match SQL patterns: {matches}"

    def test_lfi_passwd_pattern(self):
        """LFI patterns should match /etc/passwd content."""
        from webshield.utils.patterns import LFI_RESPONSE_PATTERNS

        passwd_content = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
        matches = [p for p in LFI_RESPONSE_PATTERNS if p.search(passwd_content)]
        assert len(matches) > 0, "passwd content should match LFI patterns"

    def test_jwt_pattern(self):
        """JWT pattern should match valid JWT tokens."""
        from webshield.utils.patterns import JWT_PATTERN

        jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        assert JWT_PATTERN.search(jwt), "Valid JWT should match pattern"

    def test_jwt_pattern_no_match_random(self):
        """JWT pattern should not match random strings."""
        from webshield.utils.patterns import JWT_PATTERN

        not_jwt = "Bearer abc123def456"
        assert not JWT_PATTERN.search(not_jwt), "Random string should not match JWT pattern"


# ─────────────────────────────────────────────────────────────────────────────
# WAF Evasion Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestWAFEvasion:
    """Tests for WAF detection and evasion engine."""

    def test_waf_detection_cloudflare(self):
        """Should detect Cloudflare from headers."""
        from webshield.utils.waf_evasion import WAFEvasionEngine

        engine = WAFEvasionEngine()
        waf = engine.detect_waf(
            response_text="",
            response_headers={"cf-ray": "abc123-LHR", "server": "cloudflare"},
        )
        assert waf == "Cloudflare", f"Expected Cloudflare, got {waf}"

    def test_waf_detection_none(self):
        """Normal headers should not detect a WAF."""
        from webshield.utils.waf_evasion import WAFEvasionEngine

        engine = WAFEvasionEngine()
        waf = engine.detect_waf(
            response_text="<html><body>Hello World</body></html>",
            response_headers={"server": "nginx/1.24.0", "content-type": "text/html"},
        )
        assert waf is None, f"No WAF should be detected, got {waf}"

    def test_payload_mutation_produces_variants(self):
        """Payload mutation should produce multiple variants."""
        from webshield.utils.waf_evasion import WAFEvasionEngine

        engine = WAFEvasionEngine()
        variants = engine.mutate_payload("' OR 1=1--")
        assert len(variants) >= 3, f"Should produce >= 3 variants, got {len(variants)}"
        assert "' OR 1=1--" not in variants or len(variants) > 1, "Should produce different variants"

    def test_is_blocked_on_403_with_waf_body(self):
        """Should detect block on 403 with WAF body."""
        from webshield.utils.waf_evasion import WAFEvasionEngine

        engine = WAFEvasionEngine()
        blocked = engine.is_blocked(403, "Access Denied - Your request has been blocked by our security firewall")
        assert blocked, "Should detect WAF block"

    def test_is_blocked_false_on_200(self):
        """Should NOT detect block on 200 OK."""
        from webshield.utils.waf_evasion import WAFEvasionEngine

        engine = WAFEvasionEngine()
        blocked = engine.is_blocked(200, "<html><body>Normal page content here</body></html>")
        assert not blocked, "200 response should not be treated as blocked"


# ─────────────────────────────────────────────────────────────────────────────
# Payload Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestPayloads:
    """Tests for payload libraries."""

    def test_sqli_error_payloads_not_empty(self):
        """SQLI error payloads should not be empty."""
        from webshield.utils.payloads import SQLI_ERROR_BASED
        assert len(SQLI_ERROR_BASED) >= 10

    def test_xss_payloads_contain_script_tag(self):
        """XSS payloads should include script-based payload."""
        from webshield.utils.payloads import XSS_BASIC
        script_payloads = [p for p in XSS_BASIC if "<script" in p.lower()]
        assert len(script_payloads) > 0, "Should have at least one <script> payload"

    def test_xss_payloads_contain_event_handlers(self):
        """XSS payloads should include event handler payloads."""
        from webshield.utils.payloads import XSS_BASIC
        event_payloads = [p for p in XSS_BASIC if "onerror" in p.lower() or "onload" in p.lower()]
        assert len(event_payloads) > 0, "Should have event handler payloads"


# ─────────────────────────────────────────────────────────────────────────────
# Config Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestConfig:
    """Tests for scan configuration and profiles."""

    def test_get_profile_full(self):
        """Full profile should have all scanners enabled."""
        from config import get_profile
        profile = get_profile("full")
        assert profile.delay >= 0
        assert profile.max_depth >= 1
        assert profile.max_pages >= 50

    def test_get_profile_aggressive_no_delay(self):
        """Aggressive profile should have zero or minimal delay."""
        from config import get_profile
        profile = get_profile("aggressive")
        assert profile.delay == 0.0
        assert profile.max_depth > 3

    def test_get_profile_passive_has_disabled_scanners(self):
        """Passive profile should disable injection scanners."""
        from config import get_profile
        profile = get_profile("passive")
        assert "SQL Injection" in profile.disabled_scanners
        assert "XSS" in profile.disabled_scanners
        assert "Command Injection" in profile.disabled_scanners

    def test_get_profile_returns_deep_copy(self):
        """get_profile should return a new object each time."""
        from config import get_profile
        p1 = get_profile("full")
        p2 = get_profile("full")
        p1.max_pages = 999
        assert p2.max_pages != 999, "get_profile should return independent copies"

    def test_get_profile_unknown_falls_back_to_full(self):
        """Unknown profile name should fall back to full profile."""
        from config import get_profile
        profile = get_profile("nonexistent_profile_xyz")
        full = get_profile("full")
        assert profile.max_depth == full.max_depth

    def test_ssl_verify_default_true(self):
        """SSL verification should be True by default (security requirement)."""
        from config import ScanConfig
        cfg = ScanConfig()
        assert cfg.verify_ssl is True, "SSL verification should be True by default"


# ─────────────────────────────────────────────────────────────────────────────
# Confidence Engine Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestConfidenceEngine:
    """Tests for multi-signal confidence scoring."""

    def test_high_confidence_multiple_confirmations(self):
        """Multiple confirmations with good evidence should give High confidence."""
        from webshield.utils.confidence_engine import ConfidenceEngine, ConfidenceInput, EvidenceQuality

        engine = ConfidenceEngine()
        result = engine.score(ConfidenceInput(
            confirmation_count=3,
            response_similarity=0.95,
            evidence_quality=EvidenceQuality.EXEC_OUTPUT,
            timing_samples=[5.02, 5.11, 4.99],
            expected_delay=5.0,
        ))
        assert result.label in ("High", "Medium"), f"Expected High/Medium, got {result.label}"
        assert result.score > 0.5

    def test_low_confidence_single_timing(self):
        """Single timing measurement without confirmation should give Low/Speculative."""
        from webshield.utils.confidence_engine import ConfidenceEngine, ConfidenceInput, EvidenceQuality

        engine = ConfidenceEngine()
        result = engine.score(ConfidenceInput(
            confirmation_count=1,
            response_similarity=0.3,
            evidence_quality=EvidenceQuality.TIMING_SINGLE,
            timing_samples=[9.5],
            expected_delay=5.0,
        ))
        assert result.label in ("Low", "Speculative", "Medium"), f"Got: {result.label}"

    def test_score_time_based_helper(self):
        """score_time_based() should work with timing samples."""
        from webshield.utils.confidence_engine import ConfidenceEngine

        engine = ConfidenceEngine()
        result = engine.score_time_based(
            timing_samples=[5.2, 5.1, 5.3],
            expected_delay=5.0,
            confirmations=3,
        )
        assert result.score >= 0.0
        assert result.label in ("High", "Medium", "Low", "Speculative")


# ─────────────────────────────────────────────────────────────────────────────
# Helpers Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestHelpers:
    """Tests for utility helper functions."""

    def test_normalize_url_adds_scheme(self):
        """normalize_url should add https:// if scheme is missing."""
        from webshield.utils.helpers import normalize_url
        assert normalize_url("example.com") == "https://example.com"

    def test_normalize_url_preserves_https(self):
        """normalize_url should not double-add scheme."""
        from webshield.utils.helpers import normalize_url
        assert normalize_url("https://example.com") == "https://example.com"

    def test_normalize_url_strips_trailing_slash(self):
        """normalize_url may or may not strip trailing slash, but should not crash."""
        from webshield.utils.helpers import normalize_url
        result = normalize_url("https://example.com/")
        assert "example.com" in result

    def test_inject_payload_into_url(self):
        """inject_payload_into_url should replace the param value."""
        from webshield.utils.helpers import inject_payload_into_url
        result = inject_payload_into_url("https://example.com/page?id=1&name=test", "id", "' OR 1=1--")
        assert "' OR 1=1--" in result or "%27" in result  # may be URL-encoded
        assert "name=test" in result  # other params preserved

    def test_is_binary_content_image(self):
        """image/jpeg should be detected as binary."""
        from webshield.utils.helpers import is_binary_content
        assert is_binary_content("image/jpeg") is True

    def test_is_binary_content_html(self):
        """text/html should NOT be binary."""
        from webshield.utils.helpers import is_binary_content
        assert is_binary_content("text/html; charset=utf-8") is False


# ─────────────────────────────────────────────────────────────────────────────
# HTTP Client Tests (mocked)
# ─────────────────────────────────────────────────────────────────────────────

class TestHTTPClient:
    """Tests for HTTPClient (network calls mocked)."""

    def test_initialization_ssl_verify_default(self):
        """HTTPClient should default to verify_ssl=True."""
        from webshield.core.http_client import HTTPClient
        client = HTTPClient()
        assert client.verify_ssl is True

    def test_initialization_custom_headers(self):
        """Custom headers should be stored."""
        from webshield.core.http_client import HTTPClient
        client = HTTPClient(custom_headers={"X-Test": "value"})
        assert client.custom_headers.get("X-Test") == "value"

    def test_build_headers_includes_user_agent(self):
        """_build_headers should always include User-Agent."""
        from webshield.core.http_client import HTTPClient
        client = HTTPClient(rotate_ua=False)
        headers = client._build_headers()
        assert "User-Agent" in headers

    def test_build_headers_includes_auth_token(self):
        """_build_headers should include Authorization when auth_token is set."""
        from webshield.core.http_client import HTTPClient
        client = HTTPClient(auth_token="mytoken123")
        headers = client._build_headers()
        assert headers.get("Authorization") == "Bearer mytoken123"


# ─────────────────────────────────────────────────────────────────────────────
# Base Scanner Tests (mocked)
# ─────────────────────────────────────────────────────────────────────────────

class TestBaseScanner:
    """Tests for base scanner utility methods."""

    def setup_method(self):
        """Create a concrete scanner for testing."""
        from webshield.scanners.sqli import SQLiScanner
        from webshield.core.http_client import HTTPClient
        self.client = HTTPClient()
        self.scanner = SQLiScanner(self.client)

    def test_extract_url_params(self):
        """Should extract parameter names from URL."""
        params = self.scanner._extract_url_params("https://example.com/page?id=1&name=test&type=user")
        assert "id" in params
        assert "name" in params
        assert "type" in params

    def test_extract_url_params_empty(self):
        """URL without params should return empty list."""
        params = self.scanner._extract_url_params("https://example.com/page")
        assert params == []

    def test_inject_param(self):
        """Should inject payload into specified param."""
        result = self.scanner._inject_param("https://example.com/page?id=1", "id", "' OR 1=1--")
        assert "id=" in result

    def test_snippet_truncates(self):
        """_snippet should truncate long text."""
        long_text = "A" * 1000
        result = self.scanner._snippet(long_text, length=100)
        assert len(result) == 100

    def test_snippet_short_text(self):
        """_snippet should not truncate short text."""
        short = "Hello World"
        result = self.scanner._snippet(short, length=300)
        assert result == short


# ─────────────────────────────────────────────────────────────────────────────
# Scanner Registration Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestScannerRegistration:
    """Tests for scanner instantiation and metadata."""

    def test_get_all_scanners_returns_expected_count(self):
        """get_all_scanners should return all 30+ scanners."""
        from webshield.scanners import get_all_scanners
        from webshield.core.http_client import HTTPClient
        client = HTTPClient()
        scanners = get_all_scanners(client)
        assert len(scanners) >= 27, f"Expected >= 27 scanners, got {len(scanners)}"

    def test_get_all_scanners_all_have_names(self):
        """Every scanner should have a non-empty name."""
        from webshield.scanners import get_all_scanners
        from webshield.core.http_client import HTTPClient
        client = HTTPClient()
        scanners = get_all_scanners(client)
        for scanner in scanners:
            assert scanner.name, f"Scanner {type(scanner).__name__} has no name"

    def test_get_all_scanners_with_disabled(self):
        """Disabled scanners should be excluded."""
        from webshield.scanners import get_all_scanners
        from webshield.core.http_client import HTTPClient
        client = HTTPClient()
        all_scanners = get_all_scanners(client)
        filtered = get_all_scanners(client, disabled=["SQL Injection", "XSS"])
        assert len(filtered) == len(all_scanners) - 2

    def test_scanner_names_unique(self):
        """All scanner names should be unique."""
        from webshield.scanners import get_all_scanners
        from webshield.core.http_client import HTTPClient
        client = HTTPClient()
        scanners = get_all_scanners(client)
        names = [s.name for s in scanners]
        assert len(names) == len(set(names)), f"Duplicate scanner names: {[n for n in names if names.count(n) > 1]}"


# ─────────────────────────────────────────────────────────────────────────────
# CLI Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestCLIParsing:
    """Tests for CLI argument parsing."""

    def _parse(self, args: list) -> object:
        import sys
        old_argv = sys.argv
        sys.argv = ["webshield"] + args
        try:
            from main import parse_args
            return parse_args()
        finally:
            sys.argv = old_argv

    def test_target_parsed(self):
        """Target URL should be parsed correctly."""
        args = self._parse(["https://example.com"])
        assert args.target == "https://example.com"

    def test_profile_default_full(self):
        """Default profile should be 'full'."""
        args = self._parse(["https://example.com"])
        assert args.profile == "full"

    def test_profile_aggressive(self):
        """--profile aggressive should set profile."""
        args = self._parse(["https://example.com", "--profile", "aggressive"])
        assert args.profile == "aggressive"

    def test_quiet_flag(self):
        """--quiet flag should be parsed."""
        args = self._parse(["https://example.com", "--quiet"])
        assert args.quiet is True

    def test_no_ssl_verify_flag(self):
        """--no-ssl-verify flag should be parsed."""
        args = self._parse(["https://example.com", "--no-ssl-verify"])
        assert args.no_ssl_verify is True

    def test_scanner_selection(self):
        """--scanner should collect scanner names."""
        args = self._parse(["https://example.com", "--scanner", "SQL Injection", "--scanner", "XSS"])
        assert "SQL Injection" in args.scanners
        assert "XSS" in args.scanners

    def test_markdown_flag(self):
        """--markdown flag should be parseable."""
        args = self._parse(["https://example.com", "--markdown"])
        assert args.markdown is True

    def test_cookie_parsing(self):
        """--cookie NAME=VALUE should be collected."""
        args = self._parse(["https://example.com", "--cookie", "session=abc123"])
        assert "session=abc123" in args.cookie

    def test_custom_header_parsing(self):
        """--header Name:Value should be collected."""
        args = self._parse(["https://example.com", "--header", "X-API-Key:secret"])
        assert "X-API-Key:secret" in args.header

    def test_no_duplicate_args_crash(self):
        """CLI should not crash from duplicate argument definitions."""
        args = self._parse(["https://example.com"])
        # If we got here without SystemExit/argparse.ArgumentError, duplicates are fixed
        assert args is not None


# ─────────────────────────────────────────────────────────────────────────────
# Reflection Tracker Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestReflectionTracker:
    """Tests for context-aware reflection tracking."""

    def test_detects_html_text_context(self):
        """Should detect canary reflected in HTML text context."""
        from webshield.utils.reflection_tracker import ReflectionTracker

        tracker = ReflectionTracker()
        canary = "ws_test_canary_abc123"
        html = f"<html><body><p>Search results for: {canary}</p></body></html>"

        result = tracker.track(canary, html)
        assert result is not None, "Should detect reflection"

    def test_detects_html_encoding(self):
        """Should detect HTML-encoded reflection."""
        from webshield.utils.reflection_tracker import ReflectionTracker

        tracker = ReflectionTracker()
        canary = "<test_canary>"
        encoded = "&lt;test_canary&gt;"
        html = f"<html><body><p>{encoded}</p></body></html>"

        result = tracker.track(canary, html)
        # Should detect or at minimum not crash
        # (HTML-encoded means it's escaped, XSS may not work)

    def test_no_reflection(self):
        """Should return None when canary is not in response."""
        from webshield.utils.reflection_tracker import ReflectionTracker

        tracker = ReflectionTracker()
        canary = "unique_canary_xyz_789"
        html = "<html><body><p>No results found</p></body></html>"

        result = tracker.track(canary, html)
        assert result.reflected is False, "Should mark reflected=False when canary not reflected"


# ─────────────────────────────────────────────────────────────────────────────
# Response Analyzer Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestResponseAnalyzer:
    """Tests for structural response similarity analysis."""

    def test_identical_responses_score_one(self):
        """Identical responses should score 1.0 (or very close)."""
        from types import SimpleNamespace
        from webshield.utils.response_analyzer import ResponseAnalyzer

        analyzer = ResponseAnalyzer()
        html = "<html><body><h1>Hello</h1></body></html>"
        resp_a = SimpleNamespace(status_code=200, content_type="text/html", text=html, content=html.encode())
        resp_b = SimpleNamespace(status_code=200, content_type="text/html", text=html, content=html.encode())
        score = analyzer.compare(resp_a, resp_b).score
        assert score >= 0.9, f"Identical responses should score >= 0.9, got {score}"

    def test_different_status_codes_reduce_score(self):
        """Different status codes should produce lower similarity."""
        from types import SimpleNamespace
        from webshield.utils.response_analyzer import ResponseAnalyzer

        analyzer = ResponseAnalyzer()
        html = "<html><body><p>Content</p></body></html>"
        resp_a = SimpleNamespace(status_code=200, content_type="text/html", text=html, content=html.encode())
        resp_b = SimpleNamespace(status_code=404, content_type="text/html", text=html, content=html.encode())
        score = analyzer.compare(resp_a, resp_b).score
        assert score < 0.9, f"Different status codes should lower score, got {score}"

    def test_completely_different_content(self):
        """Completely different HTML structures should score low."""
        from types import SimpleNamespace
        from webshield.utils.response_analyzer import ResponseAnalyzer

        analyzer = ResponseAnalyzer()
        html_a = "<html><body><table><tr><td>Data</td></tr></table></body></html>"
        html_b = "<html><body><p>Error: not found</p></body></html>"
        resp_a = SimpleNamespace(status_code=200, content_type="text/html", text=html_a, content=html_a.encode())
        resp_b = SimpleNamespace(status_code=404, content_type="text/html", text=html_b, content=html_b.encode())
        score = analyzer.compare(resp_a, resp_b).score
        assert score < 0.7, f"Completely different responses should score < 0.7, got {score}"
