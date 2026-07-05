"""
Manual smoke-check that instantiates every Reporter with a synthetic
ScanResult (including edge cases like a URL with 2+ vuln types, which is
what previously crashed HTMLReporter) and confirms `generate()` succeeds
without raising.

Not a pytest test (kept separate so it can be run standalone), but the
same scenarios are codified as real regression tests in
tests/test_reporters.py.
"""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from webshield.models.scan_result import ScanResult, ScanStats
from webshield.models.vulnerability import Vulnerability, VulnType, Severity
from webshield.reporters.html_reporter import HTMLReporter
from webshield.reporters.json_reporter import JSONReporter
from webshield.reporters.markdown_reporter import MarkdownReporter
from webshield.reporters.sarif_reporter import SARIFReporter
from webshield.reporters.pdf_reporter import PDFReporter


def build_result() -> ScanResult:
    result = ScanResult(target_url="http://testphp.example.com", scan_id="SMOKE01")
    result.crawled_urls = [
        "http://testphp.example.com/",
        "http://testphp.example.com/product?id=1",
        "http://testphp.example.com/login",
    ]
    # Same URL with 3+ distinct vuln types -> exercises the set()[:3] path.
    result.add_vulnerability(Vulnerability(
        vuln_type=VulnType.SQLI, title="SQL Injection (UNION-based)",
        description="d", url="http://testphp.example.com/product?id=1",
        parameter="id", severity=Severity.HIGH,
    ))
    result.add_vulnerability(Vulnerability(
        vuln_type=VulnType.XSS, title="Reflected XSS",
        description="d", url="http://testphp.example.com/product?id=1",
        parameter="id", severity=Severity.MEDIUM,
    ))
    result.add_vulnerability(Vulnerability(
        vuln_type=VulnType.SSTI, title="SSTI (Handlebars)",
        description="d", url="http://testphp.example.com/product?id=1",
        parameter="id", severity=Severity.CRITICAL,
    ))
    result.add_vulnerability(Vulnerability(
        vuln_type=VulnType.CSRF, title="Missing CSRF Token",
        description="d", url="http://testphp.example.com/product?id=1",
        parameter=None, severity=Severity.LOW,
    ))
    result.add_vulnerability(Vulnerability(
        vuln_type=VulnType.OPEN_REDIRECT, title="Open Redirect",
        description="d", url="http://testphp.example.com/login",
        parameter="next", severity=Severity.INFO,
    ))
    result.stats = ScanStats(urls_crawled=3, urls_scanned=3, requests_sent=42)
    return result


def main() -> int:
    result = build_result()
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        for cls in (HTMLReporter, JSONReporter, MarkdownReporter, SARIFReporter, PDFReporter):
            name = cls.__name__
            try:
                path = cls(output_dir=tmp).generate(result)
                assert Path(path).exists(), f"{name} did not create a file"
                print(f"OK   {name} -> {path}")
            except Exception as exc:  # noqa: BLE001
                failures.append((name, exc))
                print(f"FAIL {name}: {exc!r}")

        # Empty-result edge case (no vulnerabilities / no crawled URLs).
        empty = ScanResult(target_url="http://empty.example.com", scan_id="SMOKE02")
        for cls in (HTMLReporter, JSONReporter, MarkdownReporter, SARIFReporter, PDFReporter):
            name = cls.__name__ + " (empty)"
            try:
                path = cls(output_dir=tmp).generate(empty)
                assert Path(path).exists()
                print(f"OK   {name} -> {path}")
            except Exception as exc:  # noqa: BLE001
                failures.append((name, exc))
                print(f"FAIL {name}: {exc!r}")

    if failures:
        print(f"\n{len(failures)} reporter(s) failed.")
        return 1
    print("\nAll reporters generated successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
