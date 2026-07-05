"""
WebShield Platform Tests — Phase 1, Parts 7-8
=================================================
Tests for:
    - Part 7: Scan Pipeline (PipelineContext, StageContract, ScanPipeline)
    - Part 8: State Management & Replay Framework (StateManager, ReplayFramework)

Run with:
    pytest tests/test_platform.py -v --asyncio-mode=auto
"""
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  WebShield — Advanced Web Application Security Scanner                  ║
# ║  Copyright (c) 2026 Alaa Mahmoud El-Badawi                              ║
# ║  All rights reserved. For authorized security research only.            ║
# ╚══════════════════════════════════════════════════════════════════════════╝

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from webshield.platform.event_bus import EventBus
from webshield.platform.workflow_engine import ScanPhase, PhaseStatus, WorkflowBuilder
from webshield.platform.scan_pipeline import (
    PipelineContext,
    StageContract,
    ScanPipeline,
    PipelineContractError,
    DEFAULT_STAGE_CONTRACTS,
)
from webshield.platform.state_replay import (
    ScanState,
    ScanStatus,
    StateManager,
    ReplayFramework,
    RequestRecord,
)


# ─────────────────────────────────────────────────────────────────────────────
# Part 7: PipelineContext
# ─────────────────────────────────────────────────────────────────────────────

class TestPipelineContext:

    @pytest.mark.asyncio
    async def test_put_and_get_flat(self):
        ctx = PipelineContext("https://target.test")
        await ctx.put(ScanPhase.DISCOVERY, "endpoints", ["/a", "/b"], producer="crawler")
        assert ctx.get("endpoints") == ["/a", "/b"]
        assert ctx.has("endpoints")
        assert not ctx.has("missing_key")

    @pytest.mark.asyncio
    async def test_get_phase_data_isolated_per_phase(self):
        ctx = PipelineContext("https://target.test")
        await ctx.put(ScanPhase.DISCOVERY, "endpoints", ["/a"], producer="crawler")
        await ctx.put(ScanPhase.FINGERPRINTING, "technologies", ["PHP"], producer="fp")

        disc = ctx.get_phase_data(ScanPhase.DISCOVERY)
        fp = ctx.get_phase_data(ScanPhase.FINGERPRINTING)
        assert disc == {"endpoints": ["/a"]}
        assert fp == {"technologies": ["PHP"]}

    @pytest.mark.asyncio
    async def test_put_many(self):
        ctx = PipelineContext("https://target.test")
        await ctx.put_many(
            ScanPhase.BASELINE,
            {"baseline_responses": {"/a": 200}, "baseline_hash": "abc"},
            producer="baseline_engine",
        )
        assert ctx.get("baseline_hash") == "abc"
        assert ctx.has("baseline_responses")

    @pytest.mark.asyncio
    async def test_snapshot_and_restore_roundtrip(self):
        ctx = PipelineContext("https://target.test", scan_id="abc123")
        await ctx.put(ScanPhase.DISCOVERY, "endpoints", ["/a"], producer="crawler")

        snap = ctx.snapshot()
        restored = PipelineContext.from_snapshot(snap)

        assert restored.scan_id == "abc123"
        assert restored.target_url == "https://target.test"
        assert restored.get("endpoints") == ["/a"]
        assert restored.get_phase_data(ScanPhase.DISCOVERY) == {"endpoints": ["/a"]}

    @pytest.mark.asyncio
    async def test_history_tracks_producer(self):
        ctx = PipelineContext("https://target.test")
        await ctx.put(ScanPhase.DISCOVERY, "endpoints", ["/a"], producer="crawler")
        history = ctx.get_history("endpoints")
        assert len(history) == 1
        assert history[0].producer == "crawler"
        assert history[0].phase == ScanPhase.DISCOVERY


# ─────────────────────────────────────────────────────────────────────────────
# Part 7: StageContract
# ─────────────────────────────────────────────────────────────────────────────

class TestStageContract:

    @pytest.mark.asyncio
    async def test_missing_from_detects_gap(self):
        ctx = PipelineContext("https://target.test")
        contract = StageContract(phase=ScanPhase.BASELINE, requires=["endpoints"])
        assert contract.missing_from(ctx) == ["endpoints"]

        await ctx.put(ScanPhase.DISCOVERY, "endpoints", ["/a"], producer="crawler")
        assert contract.missing_from(ctx) == []

    def test_default_contracts_cover_all_phases(self):
        for phase in ScanPhase:
            assert phase in DEFAULT_STAGE_CONTRACTS


# ─────────────────────────────────────────────────────────────────────────────
# Part 7: ScanPipeline (end-to-end against the real WorkflowEngine)
# ─────────────────────────────────────────────────────────────────────────────

class TestScanPipeline:

    @pytest.mark.asyncio
    async def test_full_run_with_satisfied_contracts_succeeds(self):
        bus = EventBus()
        pipeline = ScanPipeline(bus, strict=True)

        async def executor(module_id, step):
            produces = {
                "crawler":             {"endpoints": ["/a"], "forms": [], "js_files": []},
                "fingerprinter":       {"technologies": ["PHP"], "cms": None, "frameworks": []},
                "baseline_engine":     {"baseline_responses": {"/a": 200}},
                "headers_scanner":     {"headers_findings": []},
                "ssl_tls_scanner":     {"ssl_findings": []},
                "secrets_scanner":     {"secrets_findings": []},
                "confirmation_engine": {"confirmed_findings": []},
                "evidence_collector":  {"evidence_bundle": []},
                "correlator":          {"attack_chains": []},
                "reporter":            {"report_paths": ["/tmp/report.html"]},
            }
            for sid in (
                "xss_scanner", "sqli_scanner", "cmdi_scanner", "ssrf_scanner",
                "ssti_scanner", "xxe_scanner", "cors_scanner", "csrf_scanner",
            ):
                produces[sid] = {"raw_findings": []}
            return produces.get(module_id, {})

        result = await pipeline.run("https://target.test", profile="quick", executor=executor)

        assert result.workflow_summary["failed"] == 0
        assert result.workflow_summary["completed"] == result.workflow_summary["total_steps"]
        assert pipeline.context.has("endpoints")
        assert pipeline.context.has("report_paths")

    @pytest.mark.asyncio
    async def test_strict_mode_fails_steps_when_data_missing(self):
        bus = EventBus()
        pipeline = ScanPipeline(bus, strict=True)

        async def empty_executor(module_id, step):
            return {}

        result = await pipeline.run("https://target.test", profile="quick", executor=empty_executor)

        # Discovery لسه ينفذ (مفيش requires)، لكن أي حاجة بعدها تفشل لنقص البيانات
        assert result.workflow_summary["failed"] > 0
        assert result.workflow_summary["completed"] < result.workflow_summary["total_steps"]

    @pytest.mark.asyncio
    async def test_non_strict_mode_logs_warning_but_continues(self):
        bus = EventBus()
        pipeline = ScanPipeline(bus, strict=False)

        async def empty_executor(module_id, step):
            return {}

        result = await pipeline.run("https://target.test", profile="quick", executor=empty_executor)
        # في non-strict، الـ Steps بتتنفذ برغم نقص البيانات (مفيش Exception)
        assert result.workflow_summary["total_steps"] > 0

    @pytest.mark.asyncio
    async def test_discovered_seed_data_is_available_immediately(self):
        bus = EventBus()
        pipeline = ScanPipeline(bus, strict=False)

        async def executor(module_id, step):
            return {}

        await pipeline.run(
            "https://target.test",
            profile="quick",
            discovered={"endpoints": ["/seed"], "technologies": ["WordPress"]},
            executor=executor,
        )
        assert pipeline.context.get("endpoints") == ["/seed"]


# ─────────────────────────────────────────────────────────────────────────────
# Part 8: ScanState & StateManager
# ─────────────────────────────────────────────────────────────────────────────

class TestStateManager:

    @pytest.mark.asyncio
    async def test_save_and_load_roundtrip(self, tmp_path):
        manager = StateManager(storage_dir=tmp_path)
        state = ScanState.new("https://target.test", profile="deep")
        state.completed_steps = ["discovery_crawler"]
        state.status = ScanStatus.PAUSED

        await manager.save(state)
        loaded = manager.load(state.scan_id)

        assert loaded is not None
        assert loaded.scan_id == state.scan_id
        assert loaded.target_url == "https://target.test"
        assert loaded.completed_steps == ["discovery_crawler"]
        assert loaded.status == ScanStatus.PAUSED

    @pytest.mark.asyncio
    async def test_list_resumable_excludes_completed(self, tmp_path):
        manager = StateManager(storage_dir=tmp_path)

        running = ScanState.new("https://a.test")
        running.status = ScanStatus.RUNNING
        done = ScanState.new("https://b.test")
        done.status = ScanStatus.COMPLETED

        await manager.save(running)
        await manager.save(done)

        resumable_ids = {r["scan_id"] for r in manager.list_resumable()}
        assert running.scan_id in resumable_ids
        assert done.scan_id not in resumable_ids

    @pytest.mark.asyncio
    async def test_delete_removes_state_file(self, tmp_path):
        manager = StateManager(storage_dir=tmp_path)
        state = ScanState.new("https://target.test")
        await manager.save(state)
        assert manager.load(state.scan_id) is not None

        assert manager.delete(state.scan_id) is True
        assert manager.load(state.scan_id) is None

    def test_apply_to_workflow_marks_steps_completed(self):
        manager = StateManager(storage_dir="/tmp/.webshield_state_test_apply")
        wf = WorkflowBuilder("quick").build("https://target.test")
        state = ScanState.new("https://target.test", profile="quick")
        state.completed_steps = ["discovery_crawler", "discovery_js"]

        resumed = manager.apply_to_workflow(state, wf)

        assert resumed == 2
        done_ids = {s.step_id for s in wf.steps if s.status == PhaseStatus.COMPLETED}
        assert {"discovery_crawler", "discovery_js"} <= done_ids


# ─────────────────────────────────────────────────────────────────────────────
# Part 8: ReplayFramework
# ─────────────────────────────────────────────────────────────────────────────

class TestReplayFramework:

    def test_record_and_get(self, tmp_path):
        replay = ReplayFramework(storage_dir=tmp_path)
        req = RequestRecord(method="GET", url="https://target.test/?id=1")
        entry = replay.record(req, vuln_type="SQL Injection")

        fetched = replay.get(entry.entry_id)
        assert fetched is not None
        assert fetched.request.url == "https://target.test/?id=1"
        assert fetched.vuln_type == "SQL Injection"

    def test_generate_curl_includes_method_headers_and_body(self, tmp_path):
        replay = ReplayFramework(storage_dir=tmp_path)
        req = RequestRecord(
            method="POST",
            url="https://target.test/login",
            headers={"Content-Type": "application/json"},
            body='{"user":"admin"}',
        )
        curl = replay.generate_curl(req)
        assert "POST" in curl
        assert "https://target.test/login" in curl
        assert "Content-Type: application/json" in curl
        assert "admin" in curl

    def test_body_truncation_respects_max_chars(self, tmp_path):
        replay = ReplayFramework(storage_dir=tmp_path, max_body_chars=10)
        resp = replay.build_response_record(200, body="A" * 100)
        assert resp.truncated is True
        assert len(resp.body_snippet) == 10

    def test_export_poc_writes_json_file(self, tmp_path):
        replay = ReplayFramework(storage_dir=tmp_path)
        req = RequestRecord(method="GET", url="https://target.test/")
        entry = replay.record(req, vuln_type="XSS")

        out_path = tmp_path / "poc.json"
        result_path = replay.export_poc(entry.entry_id, out_path)

        assert result_path.exists()
        content = result_path.read_text(encoding="utf-8")
        assert "curl_command" in content
        assert "XSS" in content

    def test_load_all_recovers_entries_from_disk(self, tmp_path):
        replay = ReplayFramework(storage_dir=tmp_path, scan_id="scanA")
        req = RequestRecord(method="GET", url="https://target.test/")
        original = replay.record(req, vuln_type="XSS")

        # Instance جديدة تماماً (محاكاة Resume بعد إعادة تشغيل الأداة)
        replay2 = ReplayFramework(storage_dir=tmp_path, scan_id="scanA")
        loaded_entries = replay2.load_all()

        ids = {e.entry_id for e in loaded_entries}
        assert original.entry_id in ids
