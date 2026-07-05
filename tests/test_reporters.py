"""
Regression tests for Phase 1 (critical crash fixes) in the report generators.

Bug 1 — HTMLReporter._crawl_map (formerly): ``set(...)[:3]`` is invalid
        because a set is not subscriptable/sliceable. This crashed the
        HTML report whenever a single URL had 3+ distinct vulnerability
        types recorded against it (e.g. SQLi + XSS + SSTI on the same
        parameter).

Bug 2 — PDFReporter._pdf_css: the CSS template referenced the local
        variable ``risk`` to size the risk-meter bar width, but ``risk``
        was never passed into ``_pdf_css`` (only ``risk_color`` was),
        raising ``NameError: name 'risk' is not defined`` on every PDF
        report generation.

These tests build a synthetic ScanResult that reproduces each failure
mode and assert that every reporter can generate a report without
raising, both when vulnerabilities are present and when the scan found
nothing at all (empty-report edge case).
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from webshield.models.scan_result import ScanResult, ScanStats
from webshield.models.vulnerability import Vulnerability, VulnType, Severity
from webshield.reporters.html_reporter import HTMLReporter
from webshield.reporters.json_reporter import JSONReporter
from webshield.reporters.markdown_reporter import MarkdownReporter
from webshield.reporters.sarif_reporter import SARIFReporter
from webshield.reporters.pdf_reporter import PDFReporter

ALL_REPORTERS = (HTMLReporter, JSONReporter, MarkdownReporter, SARIFReporter, PDFReporter)


@pytest.fixture
def multi_vuln_result() -> ScanResult:
    """A scan result with one URL carrying 4 distinct vulnerability types.

    This is the exact shape of data that used to crash HTMLReporter:
    the URL-tree view groups vuln_type values per URL into a set and
    (before the fix) tried to slice that set directly.
    """
    result = ScanResult(target_url="http://testphp.example.com", scan_id="TEST01")
    result.crawled_urls = [
        "http://testphp.example.com/",
        "http://testphp.example.com/product?id=1",
        "http://testphp.example.com/login",
    ]
    same_url = "http://testphp.example.com/product?id=1"
    result.add_vulnerability(Vulnerability(
        vuln_type=VulnType.SQLI, title="SQL Injection (UNION-based)",
        description="d", url=same_url, parameter="id", severity=Severity.HIGH,
    ))
    result.add_vulnerability(Vulnerability(
        vuln_type=VulnType.XSS, title="Reflected XSS",
        description="d", url=same_url, parameter="id", severity=Severity.MEDIUM,
    ))
    result.add_vulnerability(Vulnerability(
        vuln_type=VulnType.SSTI, title="SSTI (Handlebars)",
        description="d", url=same_url, parameter="id", severity=Severity.CRITICAL,
    ))
    result.add_vulnerability(Vulnerability(
        vuln_type=VulnType.CSRF, title="Missing CSRF Token",
        description="d", url=same_url, parameter=None, severity=Severity.LOW,
    ))
    result.add_vulnerability(Vulnerability(
        vuln_type=VulnType.OPEN_REDIRECT, title="Open Redirect",
        description="d", url="http://testphp.example.com/login",
        parameter="next", severity=Severity.INFO,
    ))
    result.stats = ScanStats(urls_crawled=3, urls_scanned=3, requests_sent=42)
    return result


@pytest.fixture
def empty_result() -> ScanResult:
    return ScanResult(target_url="http://empty.example.com", scan_id="TEST02")


class TestReportersDoNotCrash:
    """Bug 1 & Bug 2 regression: every reporter must generate successfully."""

    @pytest.mark.parametrize("reporter_cls", ALL_REPORTERS)
    def test_generate_with_multiple_vuln_types_on_same_url(
        self, reporter_cls, multi_vuln_result, tmp_path
    ):
        path = reporter_cls(output_dir=str(tmp_path)).generate(multi_vuln_result)
        assert Path(path).exists()
        assert Path(path).stat().st_size > 0

    @pytest.mark.parametrize("reporter_cls", ALL_REPORTERS)
    def test_generate_with_no_vulnerabilities(self, reporter_cls, empty_result, tmp_path):
        path = reporter_cls(output_dir=str(tmp_path)).generate(empty_result)
        assert Path(path).exists()
        assert Path(path).stat().st_size > 0


class TestHTMLReporterCrawlTreeVulnBadge:
    """Bug 1 specifics: the vuln-type badge in the URL tree view."""

    def test_html_report_lists_multiple_vuln_types_for_same_url(
        self, multi_vuln_result, tmp_path
    ):
        path = HTMLReporter(output_dir=str(tmp_path)).generate(multi_vuln_result)
        html = Path(path).read_text(encoding="utf-8")
        # The badge shows at most 3 distinct vuln type names, comma separated.
        assert "tree-vuln" in html
        # sanity: report actually mentions at least one of the injected types
        assert any(name in html for name in ("SQL Injection", "Cross-Site", "Server-Side"))


class TestPDFReporterRiskMeter:
    """Bug 2 specifics: the risk-meter width must render without NameError."""

    def test_pdf_report_renders_risk_meter(self, multi_vuln_result, tmp_path):
        path = PDFReporter(output_dir=str(tmp_path)).generate(multi_vuln_result)
        html = Path(path).read_text(encoding="utf-8")
        assert "risk-fill" in html

    def test_pdf_report_renders_for_zero_risk_empty_scan(self, empty_result, tmp_path):
        path = PDFReporter(output_dir=str(tmp_path)).generate(empty_result)
        html = Path(path).read_text(encoding="utf-8")
        assert "risk-fill" in html


class TestJSONReporterValidJSON:
    def test_json_report_is_parseable(self, multi_vuln_result, tmp_path):
        path = JSONReporter(output_dir=str(tmp_path)).generate(multi_vuln_result)
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        assert data["scan_id"] == "TEST01"
        assert data["total_vulnerabilities"] == 5
