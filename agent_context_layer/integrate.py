"""Build an opt-in local asset catalog, memory index, and portable MCP configs."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .assets import build_catalog
from .core import ACLError, Store, atomic_write, canonical_bytes, export_pack, ingest, init_store, sha256_file

PACKAGE_ROOT = Path(__file__).resolve().parents[1]


def mcp_configs(output: Path, state: Path, catalog: Path) -> dict[str, Any]:
    args = ["-m", "agent_context_layer.mcp_server", "--state", str(state), "--catalog", str(catalog)]
    standard = {"mcpServers": {"agent-context": {"command": sys.executable, "args": args}}}
    atomic_write(output / "mcp.json", (json.dumps(standard, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    codex = f'[mcp_servers.agent-context]\ncommand = {json.dumps(sys.executable)}\nargs = {json.dumps(args)}\n'
    atomic_write(output / "codex.config.toml", codex.encode("utf-8"))
    return standard


def run(
    output: Path,
    state: Path,
    skills_root: Path | str | None = None,
    qoder_inventory: Any = None,
    spec_path: Path | str | None = None,
) -> dict[str, Any]:
    if output.exists() and any(output.iterdir()):
        raise ACLError("integration output must be absent or empty")
    output.mkdir(parents=True, exist_ok=True)
    init_store(state)
    catalog_path = output / "assets.json"
    catalog = build_catalog(catalog_path, skills_root, qoder_inventory, spec_path)
    store = Store(state)
    ingested = []
    for asset in catalog["assets"]:
        if not asset["present"] or asset.get("narrative") not in {"core", "support"}:
            continue
        root = Path(asset["path"]).resolve()
        if not root.is_dir():
            continue
        for evidence in asset.get("entrypoint_evidence", []):
            relative = evidence["relative_path"]
            if Path(relative).suffix.lower() not in {".md", ".txt"}:
                continue
            candidate = root / relative
            if candidate.is_symlink() or not candidate.is_file():
                continue
            try:
                path = candidate.resolve(strict=True)
            except OSError:
                continue
            if not path.is_relative_to(root):
                continue
            result = ingest(store, path, "local-assets", asset["id"], ["context", asset.get("category", "asset"), asset.get("narrative", "support")])
            ingested.append({"asset_id": asset["id"], "file": relative, "inserted": result["inserted"], "candidate_memories": result["candidate_memories"], "skipped_files": result["skipped_files"], "redactions": result["redactions"], "source_sha256": sha256_file(path), "text_indexed": result["candidate_memories"] > 0})
    for skill in catalog["skills"]:
        skill_root = Path(skill["path"]).resolve()
        candidate = Path(skill["manifest"])
        if candidate.is_symlink() or not candidate.is_file():
            continue
        try:
            path = candidate.resolve(strict=True)
        except OSError:
            continue
        if not path.is_relative_to(skill_root):
            continue
        result = ingest(store, path, "local-assets", "skill:" + skill["id"], ["context", "skill", "installed"])
        ingested.append({"asset_id": "skill:" + skill["id"], "file": "SKILL.md", "inserted": result["inserted"], "candidate_memories": result["candidate_memories"], "skipped_files": result["skipped_files"], "redactions": result["redactions"], "source_sha256": sha256_file(path), "text_indexed": result["candidate_memories"] > 0})
    pack_result = export_pack(store, output / "memory-pack", "local-assets") if store.records("local-assets") else None
    config = mcp_configs(output, state, catalog_path)
    report = {
        "ok": True,
        "catalog": str(catalog_path),
        "state": str(state),
        "summary": catalog["summary"],
        "memory_documents_ingested": len(ingested),
        "skill_manifests_indexed": sum(item["asset_id"].startswith("skill:") for item in ingested),
        "memory_documents": ingested,
        "memory_pack": pack_result,
        "mcp_server": "agent-context",
        "mcp_command": config["mcpServers"]["agent-context"]["command"],
        "mcp_args": config["mcpServers"]["agent-context"]["args"],
        "live_configs_modified": False,
        "notes": [
            "Catalog proves file presence and entrypoint hashes, not running-process health.",
            "External open-source components must be labeled upstream and are not claimed as original work.",
            "MCP configs are generated for review; no existing IDE configuration is overwritten.",
            "Dataset locations are registered without copying, hashing, or modifying content.",
            "Skill manifests with high-confidence credential payloads retain metadata but their full text is excluded.",
        ],
    }
    atomic_write(output / "integration-report.json", canonical_bytes(report) + b"\n")
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--state", type=Path)
    parser.add_argument("--spec", type=Path, help="JSON inventory of assets, MCP configs, and read-only datasets")
    parser.add_argument("--skills-root", type=Path, help="optional directory containing installed SKILL.md folders")
    parser.add_argument("--app-inventory", type=Path, help="optional JSON status snapshot; only allowlisted fields are stored")
    args = parser.parse_args()
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    output = args.output.expanduser().resolve()
    state = (args.state or output / "state").expanduser().resolve()
    try:
        inventory = json.loads(args.app_inventory.read_text(encoding="utf-8")) if args.app_inventory else None
        result = run(output, state, args.skills_root, inventory, args.spec)
    except (ACLError, OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
