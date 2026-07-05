"""
WebShield Platform Tests — Phase 1, Parts 9-10
=================================================
Tests for:
    - Part 9: Data Management Layer & Storage Architecture
    - Part 10: Security Layer

Run with:
    pytest tests/test_platform_parts9_10.py -v --asyncio-mode=auto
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

from webshield.platform.data_management import (
    DataManagementLayer,
    DataManagementError,
    StorageManager,
    StorageKind,
    compress_bytes,
    decompress_bytes,
)
from webshield.platform.security_layer import (
    SecurityLayer,
    SecurityError,
    DataSensitivity,
    PermissionManager,
    SecretRegistry,
    SecretsVault,
    SecurityAuditLog,
)


# ─────────────────────────────────────────────────────────────────────────────
# Part 9.A: DataManagementLayer
# ─────────────────────────────────────────────────────────────────────────────

class TestDataManagementLayer:

    def test_add_and_get(self):
        dm = DataManagementLayer()
        rid = dm.add("endpoints", {"url": "/a"}, producer="crawler")
        assert dm.get("endpoints", rid) == {"url": "/a"}
        assert dm.count("endpoints") == 1

    def test_add_with_explicit_id(self):
        dm = DataManagementLayer()
        dm.add("endpoints", {"url": "/a"}, record_id="ep1")
        assert dm.get("endpoints", "ep1") == {"url": "/a"}

    def test_index_and_find_by_index(self):
        dm = DataManagementLayer()
        dm.add("endpoints", {"url": "/a", "method": "GET"})
        dm.add("endpoints", {"url": "/b", "method": "POST"})
        dm.add("endpoints", {"url": "/c", "method": "GET"})
        dm.create_index("endpoints", "method")

        get_results = dm.find_by_index("endpoints", "method", "GET")
        assert len(get_results) == 2
        assert {r["url"] for r in get_results} == {"/a", "/c"}

    def test_index_with_custom_extractor(self):
        dm = DataManagementLayer()

        class Endpoint:
            def __init__(self, url, method):
                self.url = url
                self.method = method

        dm.add("endpoints", Endpoint("/a", "GET"))
        dm.create_index("endpoints", "method", extractor=lambda r: r.method)
        results = dm.find_by_index("endpoints", "method", "GET")
        assert len(results) == 1
        assert results[0].url == "/a"

    def test_versioning_tracks_history(self):
        dm = DataManagementLayer()
        rid = dm.add("findings", {"severity": "low"}, producer="scanner1")
        dm.update("findings", rid, {"severity": "high"}, producer="confirmation_engine")
        dm.update("findings", rid, {"severity": "critical"}, producer="correlator")

        history = dm.get_history("findings", rid)
        assert [h.version for h in history] == [1, 2, 3]
        assert [h.data["severity"] for h in history] == ["low", "high", "critical"]
        assert dm.get("findings", rid) == {"severity": "critical"}

    def test_non_versioned_collection_has_no_history(self):
        dm = DataManagementLayer()
        dm.register_collection("cache_blobs", versioned=False)
        rid = dm.add("cache_blobs", {"x": 1})
        dm.update("cache_blobs", rid, {"x": 2})
        assert dm.get_history("cache_blobs", rid) == []
        assert dm.get("cache_blobs", rid) == {"x": 2}

    def test_delete_removes_record_and_index_entry(self):
        dm = DataManagementLayer()
        rid = dm.add("endpoints", {"method": "GET"})
        dm.create_index("endpoints", "method")
        assert dm.delete("endpoints", rid) is True
        assert dm.get("endpoints", rid) is None
        assert dm.find_by_index("endpoints", "method", "GET") == []

    def test_query_with_predicate(self):
        dm = DataManagementLayer()
        dm.add("findings", {"severity": "low"})
        dm.add("findings", {"severity": "high"})
        results = dm.query("findings", lambda r: r["severity"] == "high")
        assert len(results) == 1

    def test_stats_reports_collections(self):
        dm = DataManagementLayer()
        dm.add("endpoints", {"url": "/a"})
        stats = dm.stats()
        assert stats["endpoints"]["count"] == 1
        assert stats["endpoints"]["versioned"] is True

    def test_ingest_snapshot_imports_pipeline_context_data(self):
        dm = DataManagementLayer()
        snapshot = {"flat": {"endpoints": ["/a", "/b"], "technologies": ["PHP"]}}
        count = dm.ingest_snapshot(snapshot)
        assert count == 2
        assert dm.get("pipeline_context", "endpoints")["value"] == ["/a", "/b"]

    @pytest.mark.asyncio
    async def test_flush_and_load_roundtrip(self, tmp_path):
        dm = DataManagementLayer()
        dm.add("endpoints", {"url": "/a"}, record_id="ep1")
        storage = StorageManager(tmp_path)

        path = await dm.flush("endpoints", storage)
        assert path.exists()

        dm2 = DataManagementLayer()
        loaded_count = await dm2.load("endpoints", storage)
        assert loaded_count == 1
        assert dm2.get("endpoints", "ep1") == {"url": "/a"}

    @pytest.mark.asyncio
    async def test_flush_unknown_collection_raises(self, tmp_path):
        dm = DataManagementLayer()
        storage = StorageManager(tmp_path)
        with pytest.raises(DataManagementError):
            await dm.flush("does_not_exist", storage)

    @pytest.mark.asyncio
    async def test_load_missing_collection_returns_zero(self, tmp_path):
        dm = DataManagementLayer()
        storage = StorageManager(tmp_path)
        result = await dm.load("never_flushed", storage)
        assert result == 0


# ─────────────────────────────────────────────────────────────────────────────
# Part 9.B: StorageManager
# ─────────────────────────────────────────────────────────────────────────────

class TestStorageManager:

    def test_creates_all_kind_directories(self, tmp_path):
        storage = StorageManager(tmp_path)
        for kind in StorageKind:
            assert storage.dir_for(kind).exists()

    def test_write_and_read_json_small_uncompressed(self, tmp_path):
        storage = StorageManager(tmp_path, compress_threshold_bytes=10_000)
        path = storage.write_json(StorageKind.PERSISTENT, "small", {"a": 1})
        assert path.suffix == ".json"
        assert storage.read_json(StorageKind.PERSISTENT, "small") == {"a": 1}

    def test_write_json_large_data_is_compressed(self, tmp_path):
        storage = StorageManager(tmp_path, compress_threshold_bytes=50)
        big_data = {"blob": "X" * 1000}
        path = storage.write_json(StorageKind.PERSISTENT, "big", big_data)
        assert path.suffix == ".gz"
        assert storage.read_json(StorageKind.PERSISTENT, "big") == big_data

    def test_explicit_compress_flag_overrides_threshold(self, tmp_path):
        storage = StorageManager(tmp_path, compress_threshold_bytes=10_000)
        path = storage.write_json(StorageKind.PERSISTENT, "forced", {"a": 1}, compress=True)
        assert path.suffix == ".gz"

    def test_rewriting_switches_compression_and_removes_stale_file(self, tmp_path):
        storage = StorageManager(tmp_path)
        storage.write_json(StorageKind.PERSISTENT, "item", {"a": 1}, compress=True)
        storage.write_json(StorageKind.PERSISTENT, "item", {"a": 2}, compress=False)

        assert not storage.path_for(StorageKind.PERSISTENT, "item", ".json.gz").exists()
        assert storage.read_json(StorageKind.PERSISTENT, "item") == {"a": 2}

    def test_read_missing_raises_file_not_found(self, tmp_path):
        storage = StorageManager(tmp_path)
        with pytest.raises(FileNotFoundError):
            storage.read_json(StorageKind.PERSISTENT, "ghost")

    def test_write_and_read_bytes(self, tmp_path):
        storage = StorageManager(tmp_path)
        storage.write_bytes(StorageKind.EVIDENCE, "shot", b"\x89PNG", suffix=".png")
        assert storage.read_bytes(StorageKind.EVIDENCE, "shot", suffix=".png") == b"\x89PNG"

    def test_cleanup_temp_removes_only_temp_files(self, tmp_path):
        storage = StorageManager(tmp_path)
        storage.write_json(StorageKind.TEMP, "scratch", {"x": 1})
        storage.write_json(StorageKind.PERSISTENT, "keep", {"y": 1})

        removed = storage.cleanup_temp()
        assert removed == 1
        assert storage.exists(StorageKind.PERSISTENT, "keep")
        assert not storage.exists(StorageKind.TEMP, "scratch")

    def test_disk_usage_reports_per_kind(self, tmp_path):
        storage = StorageManager(tmp_path)
        storage.write_json(StorageKind.REPORTS, "report1", {"x": 1})
        usage = storage.disk_usage()
        assert usage["reports"] > 0
        assert usage["total"] >= usage["reports"]

    def test_safe_name_sanitizes_path_traversal(self, tmp_path):
        storage = StorageManager(tmp_path)
        path = storage.path_for(StorageKind.EVIDENCE, "../../etc/passwd", ".json")
        # مفيش / في الاسم النهائي يعني مينفعش يطلع برا مجلد evidence فعلياً،
        # حتى لو فضل ".." موجودة كنص جزء من اسم الملف الآمن نفسه
        assert path.parent == storage.dir_for(StorageKind.EVIDENCE)
        assert "/" not in path.name


def test_compress_decompress_roundtrip():
    data = b"hello world" * 100
    compressed = compress_bytes(data)
    assert len(compressed) < len(data)
    assert decompress_bytes(compressed) == data


# ─────────────────────────────────────────────────────────────────────────────
# Part 10: PermissionManager
# ─────────────────────────────────────────────────────────────────────────────

class TestPermissionManager:

    def test_unknown_actor_defaults_to_public(self):
        perms = PermissionManager()
        assert perms.level_of("stranger") == DataSensitivity.PUBLIC
        assert perms.check("stranger", DataSensitivity.PUBLIC) is True
        assert perms.check("stranger", DataSensitivity.SECRET) is False

    def test_grant_allows_required_level(self):
        perms = PermissionManager()
        perms.grant("auth_engine", DataSensitivity.SECRET)
        assert perms.check("auth_engine", DataSensitivity.SECRET) is True
        assert perms.check("auth_engine", DataSensitivity.SENSITIVE) is True

    def test_require_raises_when_insufficient(self):
        perms = PermissionManager()
        with pytest.raises(SecurityError):
            perms.require("html_reporter", DataSensitivity.SECRET, resource="session_token")

    def test_revoke_resets_to_public(self):
        perms = PermissionManager()
        perms.grant("temp_actor", DataSensitivity.SENSITIVE)
        perms.revoke("temp_actor")
        assert perms.level_of("temp_actor") == DataSensitivity.PUBLIC

    def test_audit_log_records_denied_attempts(self):
        audit = SecurityAuditLog()
        perms = PermissionManager(audit=audit)
        with pytest.raises(SecurityError):
            perms.require("reporter", DataSensitivity.SECRET, resource="token")
        denied = audit.denied()
        assert len(denied) == 1
        assert denied[0].resource == "token"
        assert denied[0].allowed is False


# ─────────────────────────────────────────────────────────────────────────────
# Part 10: SecretRegistry
# ─────────────────────────────────────────────────────────────────────────────

class TestSecretRegistry:

    def test_register_and_redact_literal_value(self):
        registry = SecretRegistry()
        registry.register("sup3r-secret-token", label="session")
        text = "Authorization header value: sup3r-secret-token end"
        redacted = registry.redact(text)
        assert "sup3r-secret-token" not in redacted
        assert "MASKED" in redacted

    def test_short_values_are_ignored(self):
        registry = SecretRegistry()
        registry.register("ab", label="short")
        assert not registry.is_registered("ab")

    def test_register_many(self):
        registry = SecretRegistry()
        count = registry.register_many({"password": "p@ssw0rd1", "empty": None, "token": "tok12345"})
        assert count == 2

    def test_redact_falls_back_to_pattern_masking(self):
        registry = SecretRegistry()
        text = 'password="hunter2hunter2"'
        redacted = registry.redact(text)
        assert "hunter2hunter2" not in redacted


# ─────────────────────────────────────────────────────────────────────────────
# Part 10: SecretsVault
# ─────────────────────────────────────────────────────────────────────────────

class TestSecretsVault:

    def test_set_and_get_roundtrip_no_permissions(self):
        vault = SecretsVault()
        vault.set("api_key", "my-api-key-value")
        assert vault.get("api_key") == "my-api-key-value"

    def test_get_missing_returns_none(self):
        vault = SecretsVault()
        assert vault.get("missing") is None

    def test_permission_enforced_on_get(self):
        perms = PermissionManager()
        vault = SecretsVault(permissions=perms)
        vault.set("token", "abc123xyz", actor="auth_engine")

        with pytest.raises(SecurityError):
            vault.get("token", actor="untrusted_module")

        perms.grant("auth_engine", DataSensitivity.SECRET)
        assert vault.get("token", actor="auth_engine") == "abc123xyz"

    def test_list_names_never_exposes_values(self):
        vault = SecretsVault()
        vault.set("secret1", "value1")
        names = vault.list_names()
        assert names == ["secret1"]
        assert "value1" not in names

    def test_delete_removes_secret(self):
        vault = SecretsVault()
        vault.set("temp", "value")
        assert vault.delete("temp") is True
        assert vault.get("temp") is None

    def test_export_and_load_from_file_roundtrip(self, tmp_path):
        key_path = tmp_path / "vault.key"   # لازم نفس المفتاح بين الـ Vaults المتشاركة
        vault1 = SecretsVault(key_path=key_path)
        vault1.set("k1", "v1")
        export_path = tmp_path / "vault.json"
        vault1.export_to_file(export_path)

        vault2 = SecretsVault(key_path=key_path)
        loaded = vault2.load_from_file(export_path)
        assert loaded == 1
        assert vault2.get("k1") == "v1"

    def test_load_from_file_with_different_key_raises_security_error(self, tmp_path):
        vault1 = SecretsVault(key_path=tmp_path / "key1")
        vault1.set("k1", "v1")
        export_path = tmp_path / "vault.json"
        vault1.export_to_file(export_path)

        vault2 = SecretsVault(key_path=tmp_path / "key2")   # مفتاح مختلف
        vault2.load_from_file(export_path)
        with pytest.raises(SecurityError):
            vault2.get("k1")

    def test_registry_auto_registers_on_set(self):
        registry = SecretRegistry()
        vault = SecretsVault(registry=registry)
        vault.set("token", "very-unique-secret-xyz")
        assert registry.is_registered("very-unique-secret-xyz")


# ─────────────────────────────────────────────────────────────────────────────
# Part 10: SecurityLayer (Facade)
# ─────────────────────────────────────────────────────────────────────────────

class TestSecurityLayer:

    def test_protect_config_registers_known_sensitive_fields(self):
        class FakeConfig:
            session_token = "abc-session-999"
            auth_credentials = {"username": "admin", "password": "p@ssw0rd123"}
            proxy_auth = None
            cookies = {"PHPSESSID": "xyz987"}
            login_form_fields = {}

        security = SecurityLayer()
        count = security.protect_config(FakeConfig())
        assert count == 4   # session_token, username, password, PHPSESSID
        assert security.registry.is_registered("abc-session-999")
        assert security.registry.is_registered("p@ssw0rd123")

    def test_protect_config_handles_missing_attributes_gracefully(self):
        class EmptyConfig:
            pass

        security = SecurityLayer()
        count = security.protect_config(EmptyConfig())
        assert count == 0

    def test_end_to_end_grant_store_redact(self):
        security = SecurityLayer()
        security.permissions.grant("auth_engine", DataSensitivity.SECRET)
        security.vault.set("session", "topsecretvalue123", actor="auth_engine")

        with pytest.raises(SecurityError):
            security.vault.get("session", actor="reporter")

        value = security.vault.get("session", actor="auth_engine")
        text = f"using session={value}"
        assert "topsecretvalue123" not in security.redact(text)

    def test_status_reports_vault_and_denied_attempts(self):
        security = SecurityLayer()
        security.vault.set("k", "v123456789")
        try:
            security.permissions.require("nobody", DataSensitivity.SECRET, resource="k")
        except SecurityError:
            pass
        status = security.status()
        assert status["vault_secrets_count"] == 1
        assert len(status["recent_denied"]) >= 1
