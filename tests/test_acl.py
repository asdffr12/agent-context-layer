from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from agent_context_layer.core import (
    ACLError,
    Store,
    canonical_bytes,
    create_snapshot,
    doctor,
    export_pack,
    import_pack,
    ingest,
    list_memories,
    make_record,
    redact_text,
    restore_snapshot,
    safe_relative,
    sha256_bytes,
    sha256_file,
    verify_pack,
    verify_record,
)

PACKAGE_ROOT = Path(__file__).resolve().parents[1]


class ACLTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.store = Store(self.base / "state")
        self.source = self.base / "source"
        self.source.mkdir()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write(self, relative: str, content: str | bytes) -> Path:
        path = self.source / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        return path

    def tree_hashes(self, root: Path) -> dict[str, str]:
        return {path.relative_to(root).as_posix(): sha256_file(path) for path in sorted(root.rglob("*")) if path.is_file()}

    def test_ingest_is_read_only_and_idempotent(self) -> None:
        path = self.write("README.md", "# Demo\nA portable project memory.\n")
        before = sha256_file(path)
        first = ingest(self.store, self.source, "alpha", "docs", ["local", "portable"])
        second = ingest(self.store, self.source, "alpha", "docs", ["local", "portable"])
        self.assertEqual((first["inserted"], first["duplicates"]), (1, 0))
        self.assertEqual((second["inserted"], second["duplicates"]), (0, 1))
        self.assertEqual(sha256_file(path), before)
        memories = self.store.records("alpha")
        self.assertEqual(memories[0]["source_sha256"], before)
        self.assertEqual(memories[0]["source_path"], "README.md")
        self.assertEqual(memories[0]["tags"], ["local", "portable"])

    def test_changed_file_creates_new_provenance(self) -> None:
        self.write("README.md", "version one")
        ingest(self.store, self.source, "alpha", "docs")
        self.write("README.md", "version two")
        result = ingest(self.store, self.source, "alpha", "docs")
        self.assertEqual(result["inserted"], 1)
        records = self.store.records("alpha")
        self.assertEqual(len(records), 2)
        self.assertEqual(len({record["source_sha256"] for record in records}), 2)

    def test_redaction_and_sensitive_file_exclusion(self) -> None:
        fake_key = "sk-" + "A" * 32
        self.write("note.md", "Contact dev@example.com at 192.0.2.10\npassword = supersecret\n")
        self.write(".env", "API_KEY=" + fake_key + "\n")
        marker = "-----BEGIN " + "PRIVATE KEY-----"
        self.write("private.pem", marker + "\nabc\n" + marker.replace("BEGIN", "END") + "\n")
        result = ingest(self.store, self.source, "alpha", "docs")
        self.assertEqual(result["inserted"], 1)
        self.assertEqual(result["skipped_files"], 2)
        text = self.store.records("alpha")[0]["text"]
        self.assertNotIn("dev@example.com", text)
        self.assertNotIn("192.0.2.10", text)
        self.assertNotIn("supersecret", text)
        self.assertIn("[REDACTED]", text)

    def test_high_confidence_secret_payload_is_skipped(self) -> None:
        self.write("config.txt", "credential: " + "sk-" + "B" * 32)
        result = ingest(self.store, self.source, "alpha", "docs")
        self.assertEqual(result["inserted"], 0)
        self.assertEqual(result["skipped_files"], 1)

    def test_redaction_handles_short_and_quoted_values_idempotently(self) -> None:
        source = 'password = abc\nsecret = "two words"\napi_key: x\n'
        cleaned, count = redact_text(source)
        self.assertGreaterEqual(count, 3)
        self.assertNotIn("abc", cleaned)
        self.assertNotIn("two words", cleaned)
        self.assertEqual(redact_text(cleaned)[0], cleaned)

    def test_redaction_preserves_timestamps_and_hashes_but_masks_formatted_phones(self) -> None:
        timestamp = "2026-11-27T09:37:24Z"
        digest = "1234567890" + "a" * 54
        self.assertEqual(redact_text(timestamp)[0], timestamp)
        self.assertEqual(redact_text(digest)[0], digest)
        cleaned, count = redact_text("Call +44 7700 900123")
        self.assertGreaterEqual(count, 1)
        self.assertNotIn("7700", cleaned)

    def test_make_record_sanitizes_user_controlled_metadata(self) -> None:
        fake_key = "sk-" + "C" * 32
        record = make_record("alpha", "source-" + fake_key, "README.md", "a" * 64, "project-document", "Title " + fake_key, "Safe body", ["tag-" + fake_key], {"note": "Contact dev@example.com"})
        rendered = json.dumps(record)
        self.assertNotIn(fake_key, rendered)
        self.assertNotIn("dev@example.com", rendered)
        verify_record(record)

    def test_provenance_keys_are_sanitized_without_collisions(self) -> None:
        record = make_record("alpha", "docs", "README.md", "a" * 64, "project-document", "Valid", "Body", [], {"dev@example.com": "safe"})
        self.assertNotIn("dev@example.com", json.dumps(record))
        self.assertIn("[REDACTED]", record["provenance"])
        verify_record(record)
        with self.assertRaisesRegex(ACLError, "collide"):
            make_record("alpha", "docs", "README.md", "a" * 64, "project-document", "Valid", "Body", [], {"dev@example.com": "one", "[REDACTED]": "two"})

    def test_sensitive_source_paths_are_rejected_or_skipped(self) -> None:
        with self.assertRaisesRegex(ACLError, "source path contains sensitive"):
            make_record("alpha", "docs", "dev@example.com.md", "a" * 64, "project-document", "Valid", "Body", [], {})
        self.write("README.md", "public")
        self.write("dev@example.com.md", "private path")
        result = ingest(self.store, self.source, "alpha", "docs")
        self.assertEqual(result["inserted"], 1)
        self.assertEqual(result["skipped_files"], 1)
        self.assertEqual(self.store.records("alpha")[0]["source_path"], "README.md")

    def test_verify_record_rejects_non_string_title_even_with_matching_digest(self) -> None:
        record = make_record("alpha", "docs", "README.md", "a" * 64, "project-document", "Valid", "Body", [], {})
        record["title"] = 123
        material = {key: value for key, value in record.items() if key not in {"memory_id", "created_at"}}
        record["memory_id"] = sha256_bytes(canonical_bytes(material))
        with self.assertRaisesRegex(ACLError, "title must be a string"):
            verify_record(record)

    def test_verify_record_rejects_secret_bearing_title(self) -> None:
        fake_key = "sk-" + "D" * 32
        record = make_record("alpha", "docs", "README.md", "a" * 64, "project-document", "Valid", "Body", [], {})
        record["title"] = "Credential " + fake_key
        material = {key: value for key, value in record.items() if key not in {"memory_id", "created_at"}}
        record["memory_id"] = sha256_bytes(canonical_bytes(material))
        with self.assertRaisesRegex(ACLError, "unsanitized sensitive content"):
            verify_record(record)

    def test_case_variant_excluded_directory_is_not_ingested(self) -> None:
        self.write("README.md", "public")
        self.write(".GIT/private.txt", "not public")
        result = ingest(self.store, self.source, "alpha", "docs")
        self.assertEqual(result["inserted"], 1)
        self.assertEqual(self.store.records("alpha")[0]["source_path"], "README.md")

    def test_credential_and_configuration_trees_are_excluded(self) -> None:
        self.write("README.md", "public")
        self.write(".docker/config.json", '{"auths": {}}')
        self.write(".SSH/config", "Host private")
        self.write(".aws/credentials", "default")
        result = ingest(self.store, self.source, "alpha", "docs")
        self.assertEqual(result["inserted"], 1)
        self.assertEqual(self.store.records("alpha")[0]["source_path"], "README.md")
        snapshot = create_snapshot(self.store, self.source, "safe", "alpha")
        self.assertEqual(snapshot["file_count"], 1)
        with self.assertRaisesRegex(ACLError, "excluded credential"):
            ingest(self.store, self.source / ".docker" / "config.json", "alpha", "docs")

    def test_session_import_keeps_only_user_and_assistant_text(self) -> None:
        lines = [
            {"type": "session_meta", "payload": {"id": "x"}},
            {"type": "message", "payload": {"role": "user", "content": [{"type": "input_text", "text": "Build the MVP"}]}},
            {"type": "message", "payload": {"role": "assistant", "content": [{"type": "output_text", "text": "Implemented"}, {"type": "function_call", "name": "shell", "arguments": "do not import"}]}},
            {"type": "message", "payload": {"role": "tool", "content": "do not import"}},
        ]
        self.write("session.jsonl", "\n".join(json.dumps(line) for line in lines))
        result = ingest(self.store, self.source, "alpha", "qoder")
        self.assertEqual(result["inserted"], 2)
        records = self.store.records("alpha")
        self.assertTrue(all(record["kind"] == "ide-session" for record in records))
        self.assertNotIn("do not import", " ".join(record["text"] for record in records))

    def test_empty_directory_is_safe(self) -> None:
        result = ingest(self.store, self.source, "alpha", "empty")
        self.assertEqual(result["candidate_memories"], 0)
        self.assertEqual(self.store.records("alpha"), [])

    def test_pack_export_verify_and_cross_device_import(self) -> None:
        self.write("README.md", "# Cross IDE\nshared context")
        ingest(self.store, self.source, "alpha", "docs")
        pack = self.base / "pack-alpha"
        exported = export_pack(self.store, pack, "alpha")
        verified = verify_pack(pack)
        self.assertEqual(exported["pack_id"], verified["pack_id"])
        second_device = self.base / "device-b"
        shutil.copytree(pack, second_device / "received-pack")
        received = verify_pack(second_device / "received-pack")
        self.assertEqual(received["records_sha256"], verified["records_sha256"])
        other_store = Store(second_device / "state")
        imported = import_pack(other_store, second_device / "received-pack", "beta")
        self.assertEqual(imported["inserted"], 1)
        self.assertEqual(other_store.records("beta")[0]["text"], self.store.records("alpha")[0]["text"])
        self.assertNotEqual(other_store.records("beta")[0]["memory_id"], self.store.records("alpha")[0]["memory_id"])
        repeated = import_pack(other_store, second_device / "received-pack", "beta")
        self.assertEqual(repeated["inserted"], 0)
        self.assertEqual(repeated["duplicates"], 1)

    def test_pack_tampering_is_detected(self) -> None:
        self.write("README.md", "trusted text")
        ingest(self.store, self.source, "alpha", "docs")
        pack = self.base / "pack"
        export_pack(self.store, pack, "alpha")
        records_path = pack / "records.jsonl"
        records_path.write_bytes(records_path.read_bytes().replace(b"trusted text", b"tampered text"))
        with self.assertRaisesRegex(ACLError, "digest mismatch"):
            verify_pack(pack)

    def test_pack_manifest_rejects_extra_fields_booleans_and_invalid_metadata(self) -> None:
        self.write("README.md", "trusted text")
        ingest(self.store, self.source, "alpha", "docs")
        pack = self.base / "pack"
        export_pack(self.store, pack, "alpha")
        manifest_path = pack / "manifest.json"
        original = json.loads(manifest_path.read_text(encoding="utf-8"))
        mutations = [
            ("pack_version", True),
            ("record_count", True),
            ("tenant_id", "../bad"),
            ("producer", "other-producer"),
            ("created_at", "2026-01-01T00:00:00"),
        ]
        for field, value in mutations:
            with self.subTest(field=field):
                manifest = dict(original)
                manifest[field] = value
                manifest_path.write_bytes(canonical_bytes(manifest) + b"\n")
                with self.assertRaises(ACLError):
                    verify_pack(pack)
        manifest = {**original, "unexpected": "value"}
        manifest_path.write_bytes(canonical_bytes(manifest) + b"\n")
        with self.assertRaisesRegex(ACLError, "unexpected"):
            verify_pack(pack)

    def test_pack_manifest_rejects_duplicate_json_keys(self) -> None:
        self.write("README.md", "trusted text")
        ingest(self.store, self.source, "alpha", "docs")
        pack = self.base / "pack"
        export_pack(self.store, pack, "alpha")
        manifest_path = pack / "manifest.json"
        text = manifest_path.read_text(encoding="utf-8")
        manifest_path.write_text(text.replace("{", '{"pack_version":1,', 1), encoding="utf-8")
        with self.assertRaisesRegex(ACLError, "duplicate JSON"):
            verify_pack(pack)

    def test_record_provenance_tampering_is_detected_even_if_pack_hash_matches(self) -> None:
        self.write("README.md", "trusted text")
        ingest(self.store, self.source, "alpha", "docs")
        pack = self.base / "pack"
        export_pack(self.store, pack, "alpha")
        records_path = pack / "records.jsonl"
        record = json.loads(records_path.read_text(encoding="utf-8"))
        record["title"] = "forged title"
        body = canonical_bytes(record) + b"\n"
        records_path.write_bytes(body)
        manifest_path = pack / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["records_sha256"] = sha256_bytes(body)
        manifest["pack_id"] = manifest["records_sha256"]
        manifest_path.write_bytes(canonical_bytes(manifest) + b"\n")
        with self.assertRaisesRegex(ACLError, "provenance mismatch"):
            verify_pack(pack)

    def test_tenant_isolation(self) -> None:
        self.write("README.md", "tenant alpha only")
        ingest(self.store, self.source, "alpha", "docs")
        self.assertEqual(list_memories(self.store, "alpha")["total"], 1)
        self.assertEqual(list_memories(self.store, "beta")["total"], 0)
        with self.assertRaises(ACLError):
            ingest(self.store, self.source, "../escape", "docs")

    def test_snapshot_restore_and_sensitive_exclusion(self) -> None:
        self.write("src/app.py", "print('ok')\n")
        self.write("assets/data.bin", b"\x00\x01\x02")
        self.write(".env", "SECRET=do-not-store")
        before = self.tree_hashes(self.source)
        snap = create_snapshot(self.store, self.source, "release-1", "alpha")
        self.assertEqual(snap["file_count"], 2)
        self.assertEqual(snap["skipped_sensitive"], 1)
        self.assertEqual(before, self.tree_hashes(self.source))
        target = self.base / "restored"
        restored = restore_snapshot(self.store, snap["snapshot_id"], target, "alpha")
        self.assertEqual(restored["file_count"], 2)
        self.assertEqual(before["src/app.py"], sha256_file(target / "src/app.py"))
        self.assertEqual(before["assets/data.bin"], sha256_file(target / "assets/data.bin"))
        self.assertFalse((target / ".env").exists())
        with self.assertRaisesRegex(ACLError, "different tenant"):
            restore_snapshot(self.store, snap["snapshot_id"], self.base / "wrong", "beta")

    def test_snapshot_skips_sensitive_source_path(self) -> None:
        self.write("README.md", "public")
        self.write("dev@example.com.md", "private path")
        snapshot = create_snapshot(self.store, self.source, "safe", "alpha")
        self.assertEqual(snapshot["file_count"], 1)
        self.assertEqual(snapshot["skipped_sensitive"], 1)
        manifest = json.loads((self.store.vault_root / "manifests" / (snapshot["snapshot_id"] + ".json")).read_text(encoding="utf-8"))
        self.assertEqual([item["path"] for item in manifest["files"]], ["README.md"])

    def test_snapshot_is_content_addressed_and_idempotent(self) -> None:
        self.write("README.md", "same content")
        first = create_snapshot(self.store, self.source, "one", "alpha")
        second = create_snapshot(self.store, self.source, "two", "alpha")
        self.assertNotEqual(first["snapshot_id"], second["snapshot_id"])
        third = create_snapshot(self.store, self.source, "two", "alpha")
        self.assertTrue(third["duplicate"])

    def test_snapshot_excludes_state_root_inside_project(self) -> None:
        project = self.base / "project"
        project.mkdir()
        (project / "README.md").write_text("project source", encoding="utf-8")
        state_store = Store(project / "acl-state")
        snapshot = create_snapshot(state_store, project, "release", "alpha")
        self.assertEqual(snapshot["file_count"], 1)
        manifest = json.loads((state_store.vault_root / "manifests" / (snapshot["snapshot_id"] + ".json")).read_text(encoding="utf-8"))
        self.assertEqual([item["path"] for item in manifest["files"]], ["README.md"])
        with self.assertRaisesRegex(ACLError, "inside the state root"):
            create_snapshot(state_store, state_store.root, "invalid", "alpha")

    def test_restore_validates_snapshot_id_before_path_lookup(self) -> None:
        self.write("README.md", "safe")
        create_snapshot(self.store, self.source, "release", "alpha")
        for snapshot_id in ("../escape", "a" * 63, None):
            with self.subTest(snapshot_id=snapshot_id), self.assertRaisesRegex(ACLError, "invalid snapshot ID"):
                restore_snapshot(self.store, snapshot_id, self.base / "restored")

    def test_read_only_store_never_initializes_or_writes(self) -> None:
        missing = self.base / "missing-state"
        with self.assertRaisesRegex(ACLError, "does not exist"):
            Store(missing, read_only=True)
        self.assertFalse(missing.exists())
        self.write("README.md", "read only")
        ingest(self.store, self.source, "alpha", "docs")
        readonly = Store(self.store.root, read_only=True)
        self.assertEqual(len(readonly.records("alpha")), 1)
        with self.assertRaisesRegex(ACLError, "read-only"):
            readonly.insert_records([], "alpha", "test", "a" * 64, "test")
        with self.assertRaisesRegex(ACLError, "read-only"):
            doctor(readonly, repair=True)

    def test_restore_refuses_nonempty_target(self) -> None:
        self.write("README.md", "safe")
        snap = create_snapshot(self.store, self.source, "release", "alpha")
        target = self.base / "occupied"
        target.mkdir()
        (target / "keep.txt").write_text("user data", encoding="utf-8")
        with self.assertRaisesRegex(ACLError, "empty directory"):
            restore_snapshot(self.store, snap["snapshot_id"], target)
        self.assertEqual((target / "keep.txt").read_text(encoding="utf-8"), "user data")

    def test_doctor_detects_and_repairs_one_corrupt_replica(self) -> None:
        self.write("src/app.py", "print('recover me')\n")
        snap = create_snapshot(self.store, self.source, "release", "alpha")
        manifest = json.loads((self.store.vault_root / "manifests" / (snap["snapshot_id"] + ".json")).read_text(encoding="utf-8"))
        digest = manifest["files"][0]["sha256"]
        primary = self.store.vault_root / "objects" / digest[:2] / digest
        primary.write_bytes(b"corrupted")
        before = doctor(self.store)
        self.assertFalse(before["ok"])
        self.assertTrue(any("replica" in error for error in before["errors"]))
        repaired = doctor(self.store, repair=True)
        self.assertTrue(repaired["ok"])
        self.assertEqual(len(repaired["repairs"]), 1)
        self.assertEqual(sha256_file(primary), digest)
        target = self.base / "restored"
        self.assertTrue(restore_snapshot(self.store, snap["snapshot_id"], target)["ok"])

    def test_doctor_repairs_missing_primary_manifest_from_replica(self) -> None:
        self.write("README.md", "manifest redundancy")
        snap = create_snapshot(self.store, self.source, "release", "alpha")
        primary = self.store.vault_root / "manifests" / (snap["snapshot_id"] + ".json")
        primary.unlink()
        self.assertFalse(doctor(self.store)["ok"])
        repaired = doctor(self.store, repair=True)
        self.assertTrue(repaired["ok"])
        self.assertTrue(any(item.startswith("manifest:") for item in repaired["repairs"]))
        target = self.base / "restored"
        self.assertTrue(restore_snapshot(self.store, snap["snapshot_id"], target)["ok"])

    def test_doctor_fails_closed_if_both_replicas_are_corrupt(self) -> None:
        self.write("README.md", "no redundant copy")
        snap = create_snapshot(self.store, self.source, "release", "alpha")
        manifest = json.loads((self.store.vault_root / "manifests" / (snap["snapshot_id"] + ".json")).read_text(encoding="utf-8"))
        digest = manifest["files"][0]["sha256"]
        for root in (self.store.vault_root, self.store.replica_root):
            (root / "objects" / digest[:2] / digest).write_bytes(b"corrupted")
        result = doctor(self.store, repair=True)
        self.assertFalse(result["ok"])
        self.assertTrue(any("both object replicas invalid" in error for error in result["errors"]))

    def test_doctor_detects_corrupt_local_pack(self) -> None:
        self.write("README.md", "pack")
        ingest(self.store, self.source, "alpha", "docs")
        pack = self.store.packs_root / "alpha"
        export_pack(self.store, pack, "alpha")
        (pack / "manifest.json").write_text("{}", encoding="utf-8")
        result = doctor(self.store)
        self.assertFalse(result["ok"])
        self.assertTrue(any(error.startswith("pack alpha:") for error in result["errors"]))

    def test_safe_relative_rejects_traversal_and_absolute_paths(self) -> None:
        for value in ("../escape", "/etc/passwd", "C:/Windows/system.ini", "a/../../b", "."):
            with self.subTest(value=value), self.assertRaises(ACLError):
                safe_relative(value)

    def test_unc_state_is_rejected(self) -> None:
        with self.assertRaisesRegex(ACLError, "local disk"):
            Store("\\\\server\\share\\state")

    def test_cli_emits_utf8_chinese_titles(self) -> None:
        self.write("README.md", "# 中文记忆标题\n内容\n")
        ingest(self.store, self.source, "alpha", "docs")
        environment = dict(__import__("os").environ)
        environment["PYTHONPATH"] = str(PACKAGE_ROOT)
        result = subprocess.run([sys.executable, "-m", "agent_context_layer", "--state", str(self.store.root), "list", "--tenant", "alpha"], cwd=PACKAGE_ROOT, env=environment, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["items"][0]["title"], "中文记忆标题")

    def test_cli_doctor_exit_codes(self) -> None:
        environment = dict(__import__("os").environ)
        environment["PYTHONPATH"] = str(PACKAGE_ROOT)
        good = subprocess.run([sys.executable, "-m", "agent_context_layer", "--state", str(self.base / "cli-state"), "doctor"], cwd=PACKAGE_ROOT, env=environment, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(good.returncode, 0, good.stderr)
        bad = subprocess.run([sys.executable, "-m", "agent_context_layer", "--state", str(self.base / "cli-state"), "list"], cwd=PACKAGE_ROOT, env=environment, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(bad.returncode, 2)


if __name__ == "__main__":
    unittest.main()
