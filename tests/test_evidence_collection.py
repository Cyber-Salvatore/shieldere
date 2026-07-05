"""
Tests for the Evidence Collection Framework (Part 19 of the Intelligence Layer).
"""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from webshield.core.confidence_framework import EvidenceType
from webshield.core.evidence_collection import (
    ArtifactType,
    EvidenceCollector,
    ReplayPackage,
)


class _FakeResponse:
    def __init__(self, status_code=200, url="https://target.test/api/x", headers=None,
                 text="ok", elapsed=0.12):
        self.status_code = status_code
        self.url = url
        self.headers = headers or {"content-type": "application/json"}
        self.text = text
        self.elapsed = elapsed


# ---------------------------------------------------------------------------
# Basic capture
# ---------------------------------------------------------------------------

class TestCaptureBasics:
    def test_capture_request_response_pair(self):
        ec = EvidenceCollector()
        req, resp = ec.capture_exchange(
            "f1", "GET", "https://target.test/api/x?id=1' OR '1'='1",
            response=_FakeResponse(), request_headers={"Authorization": "Bearer secret123"},
        )
        assert req.type == ArtifactType.REQUEST
        assert resp.type == ArtifactType.RESPONSE
        assert req.request_id == resp.request_id
        bundle = ec.get_bundle("f1")
        assert len(bundle.artifacts) == 2

    def test_duplicate_artifact_is_deduped(self):
        ec = EvidenceCollector()
        ec.capture_note("f1", "same note")
        added = ec.bundle("f1").add(ec._artifact_index[list(ec._artifact_index)[0]])
        assert added is False  # already present -> dedup

    def test_all_artifact_types_capturable(self):
        ec = EvidenceCollector()
        ec.capture_request("f1", "POST", "https://t/login", {"X": "1"}, "user=a&pass=b")
        ec.capture_response("f1", _FakeResponse())
        ec.capture_screenshot("f1", image_bytes=b"\x89PNG...", caption="xss popup")
        ec.capture_header_snapshot("f1", {"Server": "nginx"}, label="before")
        ec.capture_cookie_snapshot("f1", {"session": "abc123"})
        ec.capture_dom_snapshot("f1", "<html></html>", label="baseline")
        ec.capture_dom_diff("f1", "<a></a>", "<a><script>x</script></a>")
        ec.capture_timing("f1", [100.0, 105.0, 980.0], baseline_ms=102.0, label="sqli timing")
        ec.capture_log("f1", "scanner started", level="info")
        ec.capture_stack_trace("f1", "Traceback (most recent call last):\n  File ...")
        ec.capture_error_message("f1", "Internal Server Error", status_code=500)
        ec.capture_network_event("f1", {"type": "fetch", "url": "https://t/api"})
        ec.capture_console_message("f1", "Uncaught TypeError")
        ec.capture_note("f1", "manual observation")

        bundle = ec.get_bundle("f1")
        present_types = {a.type for a in bundle.artifacts}
        assert ArtifactType.REQUEST in present_types
        assert ArtifactType.SCREENSHOT in present_types
        assert ArtifactType.TIMING_SAMPLE in present_types
        assert len(present_types) >= 10


# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------

class TestRedaction:
    def test_authorization_header_redacted(self):
        ec = EvidenceCollector(redact=True)
        artifact = ec.capture_request("f1", "GET", "https://t/", {"Authorization": "Bearer abc.def.ghi"})
        assert artifact.data["headers"]["Authorization"] == "[REDACTED]"
        assert artifact.redacted is True

    def test_password_in_body_redacted(self):
        ec = EvidenceCollector(redact=True)
        artifact = ec.capture_request("f1", "POST", "https://t/login", body='{"password": "hunter2"}')
        assert "hunter2" not in artifact.data["body"]
        assert "[REDACTED]" in artifact.data["body"]

    def test_jwt_in_response_redacted(self):
        ec = EvidenceCollector(redact=True)
        resp = _FakeResponse(text='{"token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123signature"}')
        artifact = ec.capture_response("f1", resp)
        assert "REDACTED" in artifact.data["body"]

    def test_redaction_can_be_disabled(self):
        ec = EvidenceCollector(redact=False)
        artifact = ec.capture_request("f1", "GET", "https://t/", {"Authorization": "Bearer abc"})
        assert artifact.data["headers"]["Authorization"] == "Bearer abc"

    def test_long_body_is_truncated(self):
        ec = EvidenceCollector(redact=True, max_text_bytes=100)
        artifact = ec.capture_request("f1", "POST", "https://t/", body="A" * 5000)
        assert artifact.truncated is True
        assert len(artifact.data["body"]) < 5000


# ---------------------------------------------------------------------------
# Bundle integrity / chain of custody
# ---------------------------------------------------------------------------

class TestBundleIntegrity:
    def test_integrity_hash_changes_when_artifact_added(self):
        ec = EvidenceCollector()
        ec.capture_note("f1", "first")
        bundle = ec.get_bundle("f1")
        h1 = bundle.integrity_hash()
        ec.capture_note("f1", "second")
        h2 = bundle.integrity_hash()
        assert h1 != h2

    def test_chain_of_custody_is_ordered(self):
        ec = EvidenceCollector()
        ec.capture_note("f1", "a")
        ec.capture_note("f1", "b")
        ec.capture_note("f1", "c")
        custody = ec.get_bundle("f1").chain_of_custody()
        sequences = [c["sequence"] for c in custody]
        assert sequences == sorted(sequences)

    def test_reassign_moves_artifacts(self):
        ec = EvidenceCollector()
        ec.capture_note("provisional", "observed something")
        ec.reassign("provisional", "finding-42")
        assert ec.get_bundle("provisional") is None
        assert len(ec.get_bundle("finding-42").artifacts) == 1


# ---------------------------------------------------------------------------
# Confidence Framework bridge
# ---------------------------------------------------------------------------

class TestConfidenceBridge:
    def test_to_confidence_evidence_links_back_to_bundle(self):
        ec = EvidenceCollector()
        ec.capture_exchange("f1", "GET", "https://t/x", _FakeResponse(text="<script>alert(1)</script>"))
        bundle = ec.get_bundle("f1")
        evidence = bundle.to_confidence_evidence(
            EvidenceType.REFLECTION, "payload reflected unencoded in response body", strength=0.8,
        )
        assert evidence.finding_id == "f1"
        assert evidence.raw_ref["integrity_hash"] == bundle.integrity_hash()
        assert len(evidence.raw_ref["artifact_ids"]) == 2


# ---------------------------------------------------------------------------
# Replay
# ---------------------------------------------------------------------------

class TestReplay:
    def test_replay_package_from_request_artifact(self):
        ec = EvidenceCollector(redact=False)
        artifact = ec.capture_request("f1", "POST", "https://t/api", {"Content-Type": "application/json"}, '{"a":1}')
        pkg = ec.replay_package(artifact.id)
        assert isinstance(pkg, ReplayPackage)
        assert "curl" in pkg.as_curl()
        assert "httpx" in pkg.as_python_httpx()

    def test_replay_package_none_for_non_request_artifact(self):
        ec = EvidenceCollector()
        artifact = ec.capture_note("f1", "not a request")
        assert ec.replay_package(artifact.id) is None

    def test_replay_warns_when_redacted(self):
        ec = EvidenceCollector(redact=True)
        artifact = ec.capture_request("f1", "GET", "https://t/", {"Authorization": "Bearer xyz"})
        pkg = ec.replay_package(artifact.id)
        assert "redacted" in pkg.note


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------

class TestExport:
    def test_export_all_writes_manifest_and_bundles(self):
        ec = EvidenceCollector()
        ec.capture_note("f1", "alpha")
        ec.capture_note("f2", "beta")
        with tempfile.TemporaryDirectory() as tmp:
            manifest_path = ec.export_all(tmp)
            assert manifest_path.exists()
            manifest = json.loads(manifest_path.read_text())
            assert manifest["bundle_count"] == 2
            for info in manifest["bundles"].values():
                assert (Path(tmp) / info["file"]).exists()

    def test_export_contains_no_unredacted_secrets(self):
        ec = EvidenceCollector(redact=True)
        ec.capture_request("f1", "POST", "https://t/login", {"Authorization": "Bearer SUPERSECRET"}, "password=hunter2")
        with tempfile.TemporaryDirectory() as tmp:
            manifest_path = ec.export_all(tmp)
            for info in json.loads(manifest_path.read_text())["bundles"].values():
                content = (Path(tmp) / info["file"]).read_text()
                assert "SUPERSECRET" not in content
                assert "hunter2" not in content


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------

class TestStats:
    def test_stats_counts_by_type(self):
        ec = EvidenceCollector()
        ec.capture_note("f1", "a")
        ec.capture_note("f1", "b")
        ec.capture_log("f1", "scanning")
        stats = ec.stats()
        assert stats["by_type"]["note"] == 2
        assert stats["by_type"]["log_entry"] == 1
        assert stats["artifact_count"] == 3
