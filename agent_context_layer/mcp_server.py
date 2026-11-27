"""Read-only MCP stdio server for unified assets, memory, and reliability."""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

from .assets import asset_detail, load_catalog, search_assets
from .core import ACLError, Store, doctor, search_memories

SERVER_INFO = {"name": "agent-context", "version": "0.1.0"}
PROTOCOL_VERSION = "2024-11-05"


def _tool(name: str, description: str, properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {
        "name": name, "description": description,
        "inputSchema": {"type": "object", "properties": properties, "required": required or [], "additionalProperties": False},
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    }


TOOLS = [
    _tool("context_asset_search", "Search the unified catalog of real projects, skills, MCPs, automation, datasets, and historical assets.", {
        "query": {"type": "string", "description": "Keyword matched against name, path, origin, and capabilities."},
        "category": {"type": "string", "description": "Optional exact category."},
        "narrative": {"type": "string", "enum": ["core", "support", "upstream", "exclude", "commercial-plan", "historical"]},
        "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 30},
    }),
    _tool("context_asset_detail", "Return one registered asset with existence, entrypoint hashes, source-control, test, and capability evidence.", {
        "asset_id": {"type": "string"},
    }, ["asset_id"]),
    _tool("context_memory_search", "Search redacted, provenance-linked memories inside exactly one tenant. Returns excerpts and source hashes, never credentials.", {
        "tenant": {"type": "string"}, "query": {"type": "string"},
        "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
    }, ["tenant", "query"]),
    _tool("context_skill_search", "Search installed local skill manifests by name, ID, or description.", {
        "query": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 30},
    }, ["query"]),
    _tool("context_mcp_inventory", "List detected IDE MCP configuration files and server names. Environment values, headers, and raw arguments are never returned.", {}),
    _tool("context_health", "Verify SQLite integrity, memory provenance, redundant vault replicas, and the asset catalog hash.", {}),
]


class ContextMCP:
    def __init__(self, state_root: Path, catalog_path: Path):
        self.catalog_path = catalog_path
        self.store: Store | None = None
        self.state_error: str | None = None
        try:
            self.store = Store(state_root, read_only=True)
        except ACLError as exc:
            self.state_error = str(exc)

    def catalog(self) -> tuple[dict[str, Any], dict[str, Any]]:
        return load_catalog(self.catalog_path)

    def require_store(self) -> Store:
        if self.store is None:
            raise ACLError(self.state_error or "read-only state is unavailable")
        return self.store

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(arguments, dict):
            raise ACLError("tool arguments must be an object")
        if name == "context_asset_search":
            catalog, _ = self.catalog()
            return search_assets(catalog, str(arguments.get("query", "")), str(arguments.get("category", "")), str(arguments.get("narrative", "")), int(arguments.get("limit", 30)))
        if name == "context_asset_detail":
            catalog, _ = self.catalog()
            return asset_detail(catalog, str(arguments["asset_id"]))
        if name == "context_memory_search":
            return search_memories(self.require_store(), str(arguments["tenant"]), str(arguments["query"]), int(arguments.get("limit", 20)))
        if name == "context_skill_search":
            catalog, _ = self.catalog()
            query = str(arguments["query"]).strip().lower()
            limit = int(arguments.get("limit", 30))
            if not query or limit < 1 or limit > 100:
                raise ACLError("query is required and limit must be between 1 and 100")
            matches = [skill for skill in catalog["skills"] if query in " ".join(str(skill.get(key, "")) for key in ("id", "name", "description")).lower()]
            return {"ok": True, "query": query, "total": len(matches), "items": matches[:limit]}
        if name == "context_mcp_inventory":
            catalog, _ = self.catalog()
            return {
                "ok": True,
                "configs": catalog["mcp_configs"],
                "configured_server_total": catalog["summary"]["configured_mcp_servers"],
                "app_inventories": catalog.get("app_inventories", []),
            }
        if name == "context_health":
            _, manifest = self.catalog()
            return {**doctor(self.require_store()), "catalog": {"ok": True, "sha256": manifest["catalog_sha256"], "summary": manifest["summary"]}}
        raise ACLError(f"unknown tool: {name}")

    def handle(self, request: Any) -> dict[str, Any] | None:
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0" or "method" not in request:
            return {"jsonrpc": "2.0", "id": request.get("id") if isinstance(request, dict) else None, "error": {"code": -32600, "message": "Invalid Request"}}
        method = request["method"]
        request_id = request.get("id")
        if method == "notifications/initialized":
            return None
        if method == "initialize":
            return {"jsonrpc": "2.0", "id": request_id, "result": {"protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {"listChanged": False}}, "serverInfo": SERVER_INFO, "instructions": "Read-only local assets and provenance memory. No network or external writes."}}
        if method == "ping":
            return {"jsonrpc": "2.0", "id": request_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": request_id, "result": {"tools": TOOLS}}
        if method == "tools/call":
            params = request.get("params", {})
            if not isinstance(params, dict) or not isinstance(params.get("name", ""), str):
                return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32602, "message": "Invalid params"}}
            arguments = params.get("arguments", {})
            if not isinstance(arguments, dict):
                return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32602, "message": "Tool arguments must be an object"}}
            try:
                result = self.call_tool(params["name"], arguments)
                return {"jsonrpc": "2.0", "id": request_id, "result": {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False, sort_keys=True)}], "isError": False}}
            except (ACLError, KeyError, ValueError, TypeError, OSError, sqlite3.DatabaseError, UnicodeError, OverflowError) as exc:
                error = {"ok": False, "error": str(exc)}
                return {"jsonrpc": "2.0", "id": request_id, "result": {"content": [{"type": "text", "text": json.dumps(error, ensure_ascii=False)}], "isError": True}}
        if method == "resources/list":
            return {"jsonrpc": "2.0", "id": request_id, "result": {"resources": []}}
        if method == "prompts/list":
            return {"jsonrpc": "2.0", "id": request_id, "result": {"prompts": []}}
        return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": "Method not found"}}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--state", required=True)
    parser.add_argument("--catalog", required=True)
    args = parser.parse_args()
    for stream in (sys.stdin, sys.stdout):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="strict")
    server = ContextMCP(Path(args.state), Path(args.catalog))
    for line in sys.stdin:
        if len(line) > 1_000_000:
            response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Request too large"}}
        else:
            try:
                response = server.handle(json.loads(line))
            except json.JSONDecodeError:
                response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        if response is not None:
            sys.stdout.write(json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
