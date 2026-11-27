from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from agent_context_layer.assets import MCP_CONFIG_CANDIDATES, _qoder_inventory, build_catalog, discover_mcp_configs, discover_skills, load_catalog, scan_asset, scan_data_source, search_assets
from agent_context_layer.core import ACLError, Store, atomic_write, canonical_bytes, ingest, search_memories
from agent_context_layer.mcp_server import ContextMCP

PACKAGE_ROOT = Path(__file__).resolve().parents[1]


class AssetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_asset_scan_collects_real_entrypoint_evidence(self) -> None:
        root = self.base / "project"
        root.mkdir()
        (root / ".git").mkdir()
        (root / "tests").mkdir()
        (root / "README.md").write_text("# Fusion\n", encoding="utf-8")
        (root / "server.py").write_text("print('ok')\n", encoding="utf-8")
        seed = {"id": "demo", "name": "Demo", "category": "project", "path": str(root), "origin": "original", "narrative": "core", "capabilities": ["mcp"], "entrypoints": ["README.md", "server.py", "missing.py"]}
        result = scan_asset(seed)
        self.assertTrue(result["present"])
        self.assertTrue(result["git_repository"])
        self.assertTrue(result["has_tests"])
        self.assertEqual(len(result["entrypoint_evidence"]), 2)
        self.assertTrue(all(len(item["sha256"]) == 64 for item in result["entrypoint_evidence"]))

    def test_missing_asset_is_not_reported_as_healthy(self) -> None:
        result = scan_asset({"id": "missing", "name": "Missing", "category": "project", "path": str(self.base / "nope"), "origin": "original", "narrative": "core", "capabilities": [], "entrypoints": []})
        self.assertFalse(result["present"])
        self.assertEqual(result["status"], "missing")

    def test_inventory_metadata_is_allowlisted_and_redacted(self) -> None:
        fake_token = "test-" + "z" * 24
        seed = {
            "id": "demo", "name": "Contact dev@example.com", "path": str(self.base),
            "capabilities": ["safe"], "private_config": {"env": {"API_KEY": fake_token}},
        }
        result = scan_asset(seed)
        rendered = json.dumps(result)
        self.assertNotIn("private_config", rendered)
        self.assertNotIn(fake_token, rendered)
        self.assertNotIn("dev@example.com", rendered)
        self.assertIn("[REDACTED]", result["name"])

    def test_data_source_metadata_is_allowlisted(self) -> None:
        fake_token = "test-" + "w" * 24
        dataset = self.base / "data.db"
        dataset.write_bytes(b"not opened")
        result = scan_data_source({"id": "data", "path": str(dataset), "access": "local", "write": False, "credentials": {"token": fake_token}})
        rendered = json.dumps(result)
        self.assertNotIn("credentials", rendered)
        self.assertNotIn(fake_token, rendered)
        self.assertFalse(result["content_hashed"])

    def test_symlinked_entrypoint_cannot_escape_asset_root(self) -> None:
        root = self.base / "project"
        root.mkdir()
        outside = self.base / "outside.md"
        outside.write_text("private", encoding="utf-8")
        try:
            (root / "linked.md").symlink_to(outside)
        except OSError as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        result = scan_asset({"id": "demo", "path": str(root), "entrypoints": ["linked.md"]})
        self.assertEqual(result["entrypoint_evidence"], [])

    def test_symlinked_skill_directory_is_ignored(self) -> None:
        skills = self.base / "skills"
        skills.mkdir()
        outside = self.base / "outside-skill"
        outside.mkdir()
        (outside / "SKILL.md").write_text("---\nname: outside\ndescription: Outside\n---\n", encoding="utf-8")
        try:
            (skills / "linked-skill").symlink_to(outside, target_is_directory=True)
        except OSError as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        self.assertEqual(discover_skills(skills), [])

    def test_default_catalog_performs_no_implicit_discovery(self) -> None:
        catalog = build_catalog(self.base / "assets.json")
        self.assertEqual(catalog["assets"], [])
        self.assertEqual(catalog["skills"], [])
        self.assertEqual(catalog["mcp_configs"], [])
        self.assertEqual(catalog["data_sources"], [])
        self.assertEqual(MCP_CONFIG_CANDIDATES, [])

    def test_explicit_inventory_spec_drives_catalog(self) -> None:
        project = self.base / "project"
        project.mkdir()
        (project / "README.md").write_text("# Example\n", encoding="utf-8")
        spec = self.base / "inventory.json"
        atomic_write(spec, canonical_bytes({"assets": [{"id": "example", "name": "Example", "category": "project", "path": str(project), "origin": "original", "narrative": "core", "entrypoints": ["README.md"]}]}) + b"\n")
        catalog = build_catalog(self.base / "catalog" / "assets.json", spec_path=spec)
        self.assertEqual(catalog["summary"]["present_assets"], 1)
        self.assertEqual(catalog["assets"][0]["entrypoint_evidence"][0]["relative_path"], "README.md")
        loaded, manifest = load_catalog(self.base / "catalog" / "assets.json")
        self.assertEqual(loaded["assets"][0]["id"], "example")
        self.assertEqual(manifest["summary"]["present_assets"], 1)

    def test_inventory_rejects_duplicate_asset_ids(self) -> None:
        seed = {"id": "same", "path": str(self.base)}
        spec = self.base / "bad.json"
        atomic_write(spec, canonical_bytes({"assets": [seed, seed]}) + b"\n")
        with self.assertRaisesRegex(ACLError, "unique"):
            build_catalog(self.base / "out" / "assets.json", spec_path=spec)

    def test_skill_discovery_uses_only_manifest_metadata(self) -> None:
        root = self.base / "skills"
        skill = root / "demo-skill"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text("---\nname: demo-skill\ndescription: Useful local capability\n---\n# Details\n", encoding="utf-8")
        result = discover_skills(root)
        self.assertEqual(result[0]["name"], "demo-skill")
        self.assertEqual(result[0]["description"], "Useful local capability")
        self.assertEqual(len(result[0]["manifest_sha256"]), 64)

    def test_skill_metadata_is_redacted(self) -> None:
        root = self.base / "skills"
        skill = root / "demo-skill"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text("---\nname: dev@example.com\ndescription: Contact admin@example.com; password = short\n---\n", encoding="utf-8")
        result = discover_skills(root)
        rendered = json.dumps(result)
        self.assertNotIn("dev@example.com", rendered)
        self.assertNotIn("admin@example.com", rendered)
        self.assertNotIn("short", rendered)
        self.assertIn("[REDACTED]", rendered)

    def test_mcp_discovery_never_returns_secret_values(self) -> None:
        fake_token = "test-" + "x" * 24
        fake_key = "sk-" + "x" * 24
        config = self.base / "mcp.json"
        config.write_text(json.dumps({"mcpServers": {"secret-server": {"command": "python", "args": ["--token", fake_token], "env": {"API_KEY": fake_key}, "headers": {"Authorization": "Bearer " + fake_token}}}}), encoding="utf-8")
        result = discover_mcp_configs([("demo", str(config))])[0]
        rendered = json.dumps(result)
        self.assertEqual(result["server_count"], 1)
        self.assertNotIn(fake_token, rendered)
        self.assertNotIn(fake_key, rendered)
        self.assertNotIn("Bearer " + fake_token, rendered)
        self.assertTrue(result["configured_servers"][0]["has_environment"])
        self.assertTrue(result["configured_servers"][0]["has_headers"])

    def test_qoder_state_is_injected_without_file_scanning_or_secrets(self) -> None:
        self.assertFalse(any(client.startswith("qoder") for client, _ in MCP_CONFIG_CANDIDATES))
        fake_token = "test-" + "y" * 24
        fake_key = "sk-" + "y" * 24
        inventory = _qoder_inventory({"servers": [{
            "serverName": "agent-context", "sourceEntryKey": "agent-context",
            "sourceKind": "custom", "scopeKind": "user", "transportKind": "stdio",
            "enabled": True, "status": "ready", "headers": {"Authorization": "Bearer " + fake_token},
            "authentication": {"type": "oauth", "token": fake_token},
            "config": {"env": {"API_KEY": fake_key}}, "revision": 99,
        }]})
        rendered = json.dumps(inventory)
        self.assertEqual(len(inventory), 1)
        self.assertNotIn("secret", rendered.lower())
        self.assertNotIn("revision", rendered)
        self.assertNotIn(fake_token, rendered)
        self.assertNotIn(fake_key, rendered)
        self.assertEqual(inventory[0]["authentication_kind"], "oauth")

    def test_inventory_rejects_duplicate_json_keys(self) -> None:
        spec = self.base / "duplicate.json"
        spec.write_text('{"assets": [], "assets": []}', encoding="utf-8")
        with self.assertRaisesRegex(ACLError, "duplicate JSON"):
            build_catalog(self.base / "out" / "assets.json", spec_path=spec)

    def test_catalog_hash_detects_tampering(self) -> None:
        path = self.base / "assets.json"
        build_catalog(path)
        body = path.read_bytes()
        path.write_bytes(body.replace(b'"assets":[]', b'"assets":[{}]'))
        with self.assertRaisesRegex(ACLError, "hash mismatch"):
            load_catalog(path)

    def test_hash_valid_malformed_catalog_is_rejected(self) -> None:
        path = self.base / "assets.json"
        catalog = build_catalog(path)
        catalog["skills"] = "not-a-list"
        body = canonical_bytes(catalog) + b"\n"
        atomic_write(path, body)
        manifest_path = path.with_suffix(".manifest.json")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["catalog_sha256"] = hashlib.sha256(body).hexdigest()
        atomic_write(manifest_path, canonical_bytes(manifest) + b"\n")
        with self.assertRaisesRegex(ACLError, "skills must be a list"):
            load_catalog(path)

    def test_asset_search_separates_core_from_excluded(self) -> None:
        catalog = {"assets": [{"id": "core", "name": "Core", "category": "project", "path": "a", "origin": "original", "narrative": "core", "capabilities": ["memory"]}, {"id": "excluded", "name": "Gateway", "category": "project", "path": "b", "origin": "mixed", "narrative": "exclude", "capabilities": ["gateway"]}]}
        self.assertEqual(search_assets(catalog, narrative="core")["total"], 1)
        self.assertEqual(search_assets(catalog, "gateway")["items"][0]["id"], "excluded")

    def test_memory_search_is_tenant_scoped(self) -> None:
        store = Store(self.base / "state")
        source = self.base / "source"
        source.mkdir()
        (source / "README.md").write_text("# Fusion memory\nNomad evidence and device context.\n", encoding="utf-8")
        ingest(store, source, "alpha", "docs")
        self.assertEqual(search_memories(store, "alpha", "nomad")["returned"], 1)
        self.assertEqual(search_memories(store, "beta", "nomad")["returned"], 0)

    def test_mcp_rejects_non_object_params_without_crashing(self) -> None:
        state = self.base / "state"
        server = ContextMCP(state, self.base / "missing.json")
        invalid = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": []})
        self.assertEqual(invalid["error"]["code"], -32602)
        invalid_arguments = server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "context_health", "arguments": []}})
        self.assertEqual(invalid_arguments["error"]["code"], -32602)
        self.assertEqual(server.handle({"jsonrpc": "2.0", "id": 3, "method": "ping"})["result"], {})
        self.assertFalse(state.exists())

    def test_mcp_corrupt_database_returns_tool_error(self) -> None:
        state = self.base / "state"
        store = Store(state)
        store.db_path.write_bytes(b"not a sqlite database")
        server = ContextMCP(state, self.base / "missing.json")
        response = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "context_memory_search", "arguments": {"tenant": "alpha", "query": "memory"}}})
        self.assertTrue(response["result"]["isError"])
        self.assertIn("ok", response["result"]["content"][0]["text"])

    def test_mcp_stdio_handshake_tools_and_real_tool_call(self) -> None:
        store = Store(self.base / "state")
        source = self.base / "source"
        source.mkdir()
        (source / "README.md").write_text("# Fusion memory\nMCP integration evidence.\n", encoding="utf-8")
        ingest(store, source, "alpha", "docs")
        skills_root = self.base / "skills"
        skill = skills_root / "demo"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text("---\nname: demo\ndescription: test\n---\n", encoding="utf-8")
        catalog_path = self.base / "assets.json"
        build_catalog(catalog_path, skills_root=skills_root)
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "context_memory_search", "arguments": {"tenant": "alpha", "query": "MCP"}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "context_health", "arguments": {}}},
        ]
        env = dict(os.environ)
        env["PYTHONPATH"] = str(PACKAGE_ROOT)
        completed = subprocess.run([sys.executable, "-m", "agent_context_layer.mcp_server", "--state", str(store.root), "--catalog", str(catalog_path)], input="".join(json.dumps(item) + "\n" for item in requests), capture_output=True, text=True, encoding="utf-8", env=env, timeout=30)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        responses = {item["id"]: item for item in (json.loads(line) for line in completed.stdout.splitlines())}
        self.assertEqual(responses[1]["result"]["serverInfo"]["name"], "agent-context")
        self.assertEqual(len(responses[2]["result"]["tools"]), 6)
        memory = json.loads(responses[3]["result"]["content"][0]["text"])
        self.assertEqual(memory["returned"], 1)
        health = json.loads(responses[4]["result"]["content"][0]["text"])
        self.assertTrue(health["ok"])
        self.assertTrue(health["catalog"]["ok"])


if __name__ == "__main__":
    unittest.main()
