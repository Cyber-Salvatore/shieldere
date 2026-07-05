"""
Regression tests for Phase 2 (detection-accuracy fixes) in the SSTI scanner.

Bug — Handlebars & Go-template arithmetic probes used an `expected` value
that could be produced by a page that simply reflects user input verbatim,
with NO template engine ever evaluating anything:

  * Handlebars probe ``{{#with '7'}}{{this}}{{/with}}`` expected ``"7"``,
    which is trivially a substring of the raw, un-evaluated payload
    itself — any page that echoes the input back "contains 7" too.
  * Go-template probe ``{{.}}`` expected ``""``, and `"" not in text` is
    always False — this probe "confirmed" SSTI on literally every scan.

These tests build a fake HTTP client that models two backends:
  1. A "reflective" backend that ONLY ever echoes the raw injected value
     back verbatim (no template engine at all) — the scanner must NOT
     report SSTI against it.
  2. A "vulnerable" backend that actually evaluates Handlebars-style
     `{{#with}}...{{/with}}` block helpers — the scanner MUST still
     detect this correctly (no false negative introduced by the fix).
"""
from __future__ import annotations

import re
from types import SimpleNamespace
from urllib.parse import urlparse, parse_qs

import pytest

from webshield.scanners.ssti import SSTIScanner, _ARITHMETIC_PROBES


def _param_value(url: str, name: str) -> str:
    qs = parse_qs(urlparse(url).query)
    return qs.get(name, [""])[0]


class FakeResponse:
    def __init__(self, text: str, status_code: int = 200):
        self.text = text
        self.status_code = status_code
        self.content_type = "text/html"
        self.cookies = {}


class ReflectiveClient:
    """Echoes the raw parameter value into the page. Never evaluates templates."""

    cookies: dict = {}

    async def get(self, url: str, headers=None, params=None):
        value = _param_value(url, "q")
        return FakeResponse(f"<html><body>You searched for: {value}</body></html>")

    async def post(self, url, data=None, **kw):
        value = (data or {}).get("q", "")
        return FakeResponse(f"<html><body>You searched for: {value}</body></html>")

    async def request(self, method, url, **kw):
        return FakeResponse("<html></html>")


class HandlebarsVulnerableClient:
    """Simulates a real Handlebars engine evaluating {{#with}}...{{/with}}."""

    cookies: dict = {}

    _WITH_RE = re.compile(r'\{\{#with\s+"([^"]*)"\}\}\{\{this\}\}(.*?)\{\{/with\}\}')

    def _render(self, value: str) -> str:
        m = self._WITH_RE.search(value)
        if m:
            inner, trailing = m.group(1), m.group(2)
            rendered = value[:m.start()] + inner + trailing + value[m.end():]
            return f"<html><body>{rendered}</body></html>"
        return f"<html><body>{value}</body></html>"

    async def get(self, url: str, headers=None, params=None):
        value = _param_value(url, "q")
        return FakeResponse(self._render(value))

    async def post(self, url, data=None, **kw):
        value = (data or {}).get("q", "")
        return FakeResponse(self._render(value))

    async def request(self, method, url, **kw):
        return FakeResponse("<html></html>")


class TestArithmeticProbeInvariant:
    """Structural guard: no probe's `expected` can be produced by naive reflection."""

    @pytest.mark.parametrize("probe,expected,engine", _ARITHMETIC_PROBES)
    def test_expected_is_not_empty(self, probe, expected, engine):
        assert expected != "", f"{engine}: empty `expected` always vacuously matches"

    @pytest.mark.parametrize("probe,expected,engine", _ARITHMETIC_PROBES)
    def test_expected_not_substring_of_probe(self, probe, expected, engine):
        assert expected not in probe, (
            f"{engine}: expected {expected!r} is a substring of probe {probe!r} — "
            f"raw reflection would false-positive"
        )


class TestHandlebarsNoFalsePositiveOnReflectiveSite:
    @pytest.mark.asyncio
    async def test_reflective_site_is_not_flagged_as_ssti(self):
        scanner = SSTIScanner(client=ReflectiveClient())
        base_response = FakeResponse("<html><body>You searched for: hello</body></html>")
        vulns = await scanner.scan_url(
            "http://example.com/search?q=hello", base_response, forms=[]
        )
        assert vulns == [], f"reflective-only site should not be flagged, got: {vulns}"


class TestHandlebarsTruePositiveStillDetected:
    @pytest.mark.asyncio
    async def test_real_handlebars_evaluation_is_detected(self):
        scanner = SSTIScanner(client=HandlebarsVulnerableClient())
        base_response = FakeResponse("<html><body>hello</body></html>")
        vulns = await scanner.scan_url(
            "http://example.com/search?q=hello", base_response, forms=[]
        )
        assert vulns, "real Handlebars block-helper evaluation should still be detected"
        assert any("Handlebars" in v.title or "Handlebars" in (v.evidence or "") for v in vulns)
