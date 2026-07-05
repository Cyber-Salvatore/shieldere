# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  WebShield — Advanced Web Application Security Scanner                  ║
# ║  Copyright (c) 2026 علاء محمود البدوي (Alaa Mahmoud El-Badawi)         ║
# ║  All rights reserved. For authorized security research only.            ║
# ╚══════════════════════════════════════════════════════════════════════════╝
"""Tests for the Phase 3 analysis layer: correlation engine + risk framework."""
from __future__ import annotations

import json

import pytest

from webshield.analysis import (
    RiskAnalysisFramework,
    VulnerabilityCorrelationEngine,
)
from webshield.models.vulnerability import (
    CVSS_PROFILES,
    Severity,
    Vulnerability,
    VulnType,
)


def _vuln(vuln_type: VulnType, url: str = "https://target.test/x",
          title: str = None, confidence: str = "High",
          fpr: str = "Low") -> Vulnerability:
    v = Vulnerability(
        vuln_type=vuln_type,
        title=title or f"{vuln_type.value} finding",
        description="d",
        url=url,
        cvss=CVSS_PROFILES.get(vuln_type),
        confidence=confidence,
    )
    v.false_positive_risk = fpr
    return v


# ─────────────────────────────────────────────────────────────────────────────
# Correlation engine
# ─────────────────────────────────────────────────────────────────────────────

def test_ssrf_plus_secret_fires_confirmed_critical_chain():
    vulns = [
        _vuln(VulnType.SSRF, "https://app.test/fetch"),
        _vuln(VulnType.SECRET_EXPOSURE, "https://app.test/main.js"),
    ]
    report = VulnerabilityCorrelationEngine().correlate(vulns)
    confirmed = report.confirmed_chains
    assert any(c.rule_id == "ssrf-to-metadata-creds" for c in confirmed)
    chain = next(c for c in confirmed if c.rule_id == "ssrf-to-metadata-creds")
    assert chain.severity == Severity.CRITICAL
    assert len(chain.member_finding_ids) == 2
    assert not chain.is_potential


def test_upload_plus_traversal_fires_rce_chain():
    vulns = [
        _vuln(VulnType.FILE_UPLOAD, "https://app.test/upload"),
        _vuln(VulnType.PATH_TRAVERSAL, "https://app.test/download"),
    ]
    report = VulnerabilityCorrelationEngine().correlate(vulns)
    assert any(c.rule_id == "upload-traversal-rce" for c in report.confirmed_chains)


def test_combo_requires_same_host():
    vulns = [
        _vuln(VulnType.SSRF, "https://a.test/fetch"),
        _vuln(VulnType.SECRET_EXPOSURE, "https://b.test/main.js"),
    ]
    report = VulnerabilityCorrelationEngine().correlate(vulns)
    # Different hosts → no cross-host combination chain
    assert all(c.rule_id != "ssrf-to-metadata-creds" for c in report.confirmed_chains)


def test_lone_ssrf_emits_potential_amplifier():
    report = VulnerabilityCorrelationEngine().correlate([_vuln(VulnType.SSRF)])
    potentials = [c for c in report.chains if c.is_potential]
    assert any(c.rule_id == "ssrf-metadata-potential" for c in potentials)
    assert report.confirmed_chains == []


def test_amplifier_suppressed_when_finding_in_confirmed_chain():
    vulns = [
        _vuln(VulnType.SSRF, "https://app.test/fetch"),
        _vuln(VulnType.SECRET_EXPOSURE, "https://app.test/main.js"),
    ]
    report = VulnerabilityCorrelationEngine().correlate(vulns)
    # SSRF is already inside the confirmed chain → no separate potential SSRF chain
    assert all(c.rule_id != "ssrf-metadata-potential" for c in report.chains)


def test_include_potential_toggle():
    engine = VulnerabilityCorrelationEngine(include_potential=False)
    report = engine.correlate([_vuln(VulnType.SSRF)])
    assert report.chains == []


def test_correlation_groups_collapse_same_endpoint():
    vulns = [
        _vuln(VulnType.XSS, "https://app.test/search?q=1", title="XSS"),
        _vuln(VulnType.SQLI, "https://app.test/search?q=1", title="SQLi"),
    ]
    report = VulnerabilityCorrelationEngine().correlate(vulns)
    assert len(report.groups) == 1
    g = report.groups[0]
    assert g.count == 2
    assert set(g.vuln_types) == {"Cross-Site Scripting", "SQL Injection"}


def test_no_group_for_single_finding():
    report = VulnerabilityCorrelationEngine().correlate([_vuln(VulnType.XSS)])
    assert report.groups == []


def test_correlation_report_is_json_serialisable():
    vulns = [
        _vuln(VulnType.SSRF, "https://app.test/fetch"),
        _vuln(VulnType.SECRET_EXPOSURE, "https://app.test/main.js"),
    ]
    report = VulnerabilityCorrelationEngine().correlate(vulns)
    # must round-trip through json without a custom encoder
    dumped = json.dumps(report.to_dict())
    assert "ssrf-to-metadata-creds" in dumped
    assert report.to_dict()["graph"]["node_count"] > 0


def test_empty_findings_yield_empty_report():
    report = VulnerabilityCorrelationEngine().correlate([])
    assert report.chains == []
    assert report.groups == []
    assert report.total_findings == 0


# ─────────────────────────────────────────────────────────────────────────────
# Risk analysis framework
# ─────────────────────────────────────────────────────────────────────────────

def test_chain_membership_raises_risk_above_baseline():
    fw = RiskAnalysisFramework()
    # Same SSRF finding, scored with and without a confirming chain.
    ssrf = _vuln(VulnType.SSRF, "https://app.test/fetch")
    secret = _vuln(VulnType.SECRET_EXPOSURE, "https://app.test/main.js")

    baseline = fw.analyze([ssrf]).scores[0].risk_score

    corr = VulnerabilityCorrelationEngine().correlate([ssrf, secret])
    with_chain = fw.analyze([ssrf, secret], corr.chains)
    ssrf_score = next(s for s in with_chain.scores if s.finding_id == ssrf.vuln_id)

    assert ssrf_score.in_confirmed_chain
    assert ssrf_score.factors.chain_multiplier > 1.0
    assert ssrf_score.risk_score > baseline


def test_low_confidence_finding_is_discounted():
    fw = RiskAnalysisFramework()
    high = fw.analyze([_vuln(VulnType.SQLI, confidence="High")]).scores[0].risk_score
    low = fw.analyze([_vuln(VulnType.SQLI, confidence="Tentative", fpr="High")]).scores[0].risk_score
    assert low < high


def test_aggregate_reflects_worst_path_not_headcount():
    fw = RiskAnalysisFramework()
    single = fw.analyze([_vuln(VulnType.SQLI)]).aggregate_risk
    many = fw.analyze([
        _vuln(VulnType.SQLI),
        _vuln(VulnType.INFO_DISCLOSURE),
        _vuln(VulnType.SECURITY_HEADERS),
    ]).aggregate_risk
    # More findings never lowers risk, but volume alone shouldn't add much.
    assert many >= single
    assert many <= single + 1.5


def test_aggregate_empty_is_zero():
    report = RiskAnalysisFramework().analyze([])
    assert report.aggregate_risk == 0.0
    assert report.aggregate_level == "Info"


def test_risk_report_json_serialisable_and_sorted():
    fw = RiskAnalysisFramework()
    report = fw.analyze([
        _vuln(VulnType.SECURITY_HEADERS),
        _vuln(VulnType.SQLI),
    ])
    dumped = json.loads(json.dumps(report.to_dict()))
    scores = dumped["scores"]
    # sorted descending by risk_score
    assert scores == sorted(scores, key=lambda s: s["risk_score"], reverse=True)
    assert dumped["aggregate_level"] in {"Critical", "High", "Medium", "Low", "Info"}


def test_score_has_rationale():
    report = RiskAnalysisFramework().analyze([_vuln(VulnType.SQLI)])
    assert report.scores[0].rationale.endswith(".")
    assert len(report.scores[0].rationale) > 0
