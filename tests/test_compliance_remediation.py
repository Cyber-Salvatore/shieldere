# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  WebShield — Advanced Web Application Security Scanner                  ║
# ║  Copyright (c) 2026 علاء محمود البدوي (Alaa Mahmoud El-Badawi)         ║
# ║  All rights reserved. For authorized security research only.            ║
# ╚══════════════════════════════════════════════════════════════════════════╝
"""Tests for the Phase 3 Compliance Framework and Remediation Framework."""
from __future__ import annotations

import json

from webshield.analysis import (
    ComplianceFramework,
    RemediationFramework,
)
from webshield.models.vulnerability import (
    CVSS_PROFILES,
    Severity,
    Vulnerability,
    VulnType,
)


def _vuln(vuln_type: VulnType, url: str = "https://target.test/x",
          cwe: str = None, owasp: str = None, severity: Severity = None,
          remediation: str = "") -> Vulnerability:
    return Vulnerability(
        vuln_type=vuln_type,
        title=f"{vuln_type.value} finding",
        description="d",
        url=url,
        cvss=CVSS_PROFILES.get(vuln_type),
        cwe_id=cwe,
        owasp_category=owasp,
        severity=severity or Severity.HIGH,
        remediation=remediation,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Compliance framework
# ─────────────────────────────────────────────────────────────────────────────

def test_sqli_maps_to_expected_standards():
    report = ComplianceFramework().map([_vuln(VulnType.SQLI)])
    std = report.mappings[0].standards
    assert "A03:2021 — Injection" in std["owasp_top10"]
    assert any("6.2.4" in c for c in std["pci_dss"])
    assert any("Art. 32" in c for c in std["gdpr"])
    assert "CWE-89" in std["cwe"]


def test_ssrf_maps_to_api_top10_and_owasp_a10():
    report = ComplianceFramework().map([_vuln(VulnType.SSRF)])
    std = report.mappings[0].standards
    assert any("A10:2021" in c for c in std["owasp_top10"])
    assert any("API7:2023" in c for c in std["owasp_api_top10"])


def test_finding_cwe_is_merged_into_mapping():
    report = ComplianceFramework().map([_vuln(VulnType.IDOR, cwe="CWE-639")])
    assert "CWE-639" in report.mappings[0].standards["cwe"]


def test_owasp_category_endash_normalised_and_deduped():
    # scanner uses en-dash; base map uses em-dash — must not create two entries
    v = _vuln(VulnType.SQLI, owasp="A03:2021 – Injection")
    report = ComplianceFramework().map([v])
    top10 = report.mappings[0].standards["owasp_top10"]
    assert top10.count("A03:2021 — Injection") == 1


def test_rollup_counts_findings_per_control():
    vulns = [_vuln(VulnType.SQLI, url="https://a.test/1"),
             _vuln(VulnType.XSS, url="https://a.test/2")]  # both A03 Injection
    report = ComplianceFramework().map(vulns)
    injection = next(h for h in report.rollups["owasp_top10"]
                     if "Injection" in h.control)
    assert injection.finding_ids and len(injection.finding_ids) == 2


def test_standards_covered_and_json_serialisable():
    report = ComplianceFramework().map([_vuln(VulnType.SSL_TLS), _vuln(VulnType.SQLI)])
    covered = report.standards_covered()
    assert "OWASP Top 10 (2021)" in covered
    dumped = json.loads(json.dumps(report.to_dict()))
    assert dumped["summary"]  # non-empty rollup summary
    assert "standards_failed" in dumped


def test_empty_findings_compliance():
    report = ComplianceFramework().map([])
    assert report.mappings == []
    assert report.standards_covered() == []


# ─────────────────────────────────────────────────────────────────────────────
# Remediation framework
# ─────────────────────────────────────────────────────────────────────────────

def test_sqli_guidance_has_steps_and_python_example():
    report = RemediationFramework().generate([_vuln(VulnType.SQLI)],
                                             tech_profile={"language": "python"})
    g = report.guidance[0]
    assert g.steps
    assert g.code_language == "python"
    assert "%s" in g.code_example or "param" in g.code_example.lower()
    assert report.detected_language == "python"


def test_language_alias_maps_to_example():
    report = RemediationFramework().generate([_vuln(VulnType.SQLI)],
                                             tech_profile={"language": "Django"})
    assert report.guidance[0].code_language == "python"


def test_unknown_language_falls_back_to_generic():
    report = RemediationFramework().generate([_vuln(VulnType.SQLI)],
                                             tech_profile={"language": "cobol"})
    assert report.guidance[0].code_language == "generic"


def test_no_tech_profile_still_generates_guidance():
    report = RemediationFramework().generate([_vuln(VulnType.XSS)])
    g = report.guidance[0]
    assert g.summary
    assert g.priority in {"Immediate", "Planned", "Backlog"}


def test_priority_follows_severity():
    fw = RemediationFramework()
    crit = fw.generate([_vuln(VulnType.SQLI, severity=Severity.CRITICAL)]).guidance[0]
    low = fw.generate([_vuln(VulnType.INFO_DISCLOSURE, severity=Severity.LOW)]).guidance[0]
    assert crit.priority == "Immediate"
    assert low.priority == "Backlog"


def test_scanner_remediation_string_used_as_summary_when_present():
    v = _vuln(VulnType.SQLI, remediation="Custom scanner remediation text.")
    g = RemediationFramework().generate([v]).guidance[0]
    assert g.summary == "Custom scanner remediation text."


def test_type_without_template_uses_generic():
    g = RemediationFramework().generate([_vuln(VulnType.MISC)]).guidance[0]
    assert g.steps  # generic template still provides steps


def test_remediation_report_json_serialisable():
    report = RemediationFramework().generate(
        [_vuln(VulnType.SQLI), _vuln(VulnType.SQLI, url="https://b.test/2")],
        tech_profile={"language": "php"},
    )
    dumped = json.loads(json.dumps(report.to_dict()))
    assert dumped["by_type"]["SQL Injection"] == 2
    assert dumped["detected_language"] == "php"
