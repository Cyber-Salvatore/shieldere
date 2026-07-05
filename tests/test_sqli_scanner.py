"""
Regression tests for Phase 2 (detection-accuracy fixes) in the SQLi scanner.

Bug — UNION-based SQL injection detection reported a finding purely on
"the marker string appears somewhere in the response", with no baseline
or negative control. Any page that reflects the raw query string back
(search results, "no results found for: <query>", certain error pages,
etc.) would echo the syntactically-broken UNION SELECT payload verbatim,
including the marker embedded in it — producing a false positive with
zero actual SQL execution involved.

The fix requires a candidate hit to survive the Triple Confirmation
Framework: REPEAT (same payload again), VARIANT (a different UNION
payload from the same family, fresh marker), and — critically — a
CONTROL probe that sends the *same marker as a plain literal value with
no SQL syntax at all*. If the control marker is reflected too, the page
just echoes arbitrary input and the finding is suppressed.

These tests model two backends:
  1. A "reflective" backend that echoes ANY parameter value verbatim,
     regardless of whether it looks like SQL — the scanner must NOT
     report UNION-based SQLi against it.
  2. A genuinely UNION-vulnerable backend that only reflects the marker
     when a syntactically valid UNION SELECT (matching the real column
     count) is submitted, and does NOT reflect an arbitrary plain-text
     control value — the scanner MUST still detect this correctly.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse, parse_qs

import pytest

from webshield.scanners.sqli import SQLiScanner


def _param_value(url: str, name: str = "id") -> str:
    qs = parse_qs(urlparse(url).query)
    return qs.get(name, [""])[0]


class FakeResponse:
    def __init__(self, text: str, status_code: int = 200):
        self.text = text
        self.status_code = status_code
        self.content_type = "text/html"
        self.cookies = {}


class ReflectiveClient:
    """Echoes the raw parameter value verbatim, no SQL ever executes."""

    cookies: dict = {}

    async def get(self, url: str, headers=None, params=None):
        value = _param_value(url)
        return FakeResponse(f"<html><body>Results for: {value}</body></html>")

    async def post(self, url, data=None, **kw):
        return FakeResponse("<html></html>")

    async def request(self, method, url, **kw):
        return FakeResponse("<html></html>")


class UnionVulnerableClient:
    """
    Simulates a backend whose query genuinely has 3 columns. A UNION
    SELECT is only "executed" (i.e. the marker value appears in the
    output, in the right column) when the payload has exactly 3 columns
    with valid syntax. A plain literal control value is NEVER reflected
    (this backend renders a product list, not an echo of the input).
    """

    cookies: dict = {}
    REAL_NUM_COLS = 3

    _UNION_RE = re.compile(
        r"' UNION SELECT ([^-]+?)(?:--|#)", re.IGNORECASE
    )

    async def get(self, url: str, headers=None, params=None):
        value = _param_value(url)
        m = self._UNION_RE.search(value)
        if m:
            cols = [c.strip() for c in m.group(1).split(",")]
            if len(cols) == self.REAL_NUM_COLS:
                # "Execute" the union: any column holding a quoted marker
                # string gets reflected into the page.
                rendered = []
                for c in cols:
                    if c.startswith("'") and c.endswith("'"):
                        rendered.append(c.strip("'"))
                return FakeResponse(
                    f"<html><body>Product: {' '.join(rendered)}</body></html>"
                )
            # Wrong column count -> real DB would error out; no reflection.
            return FakeResponse("<html><body>An error occurred</body></html>", status_code=200)
        # Non-UNION / plain literal value: normal product page, input NOT reflected.
        return FakeResponse("<html><body>Product: Widget #42</body></html>")

    async def post(self, url, data=None, **kw):
        return FakeResponse("<html></html>")

    async def request(self, method, url, **kw):
        return FakeResponse("<html></html>")


class TestUnionSqliNoFalsePositiveOnReflectiveSite:
    @pytest.mark.asyncio
    async def test_reflective_site_is_not_flagged(self):
        scanner = SQLiScanner(client=ReflectiveClient())
        vulns = await scanner._test_union_based(
            "http://example.com/search?id=1", "id", "GET"
        )
        assert vulns == [], f"pure-reflection site should not be flagged, got: {vulns}"


class TestUnionSqliTruePositiveStillDetected:
    @pytest.mark.asyncio
    async def test_genuine_union_injection_is_detected(self):
        scanner = SQLiScanner(client=UnionVulnerableClient())
        vulns = await scanner._test_union_based(
            "http://example.com/product?id=1", "id", "GET"
        )
        assert vulns, "genuine UNION-based SQLi (3-column backend) should still be detected"
        assert vulns[0].vuln_type.value == "SQL Injection"
        assert vulns[0].confidence in ("High", "Medium")


class TestUnionSqliScanUrlEndToEnd:
    @pytest.mark.asyncio
    async def test_scan_url_on_reflective_site_reports_nothing(self):
        scanner = SQLiScanner(client=ReflectiveClient())
        base_response = FakeResponse("<html><body>Results for: test</body></html>")
        vulns = await scanner.scan_url(
            "http://example.com/search?id=1", base_response, forms=[]
        )
        assert vulns == []
