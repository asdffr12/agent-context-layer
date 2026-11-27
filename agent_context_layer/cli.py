"""Command-line interface for the local Agent Context & Reliability Layer."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from .core import (
    ACLError,
    Store,
    create_snapshot,
    doctor,
    export_pack,
    import_pack,
    ingest,
    init_store,
    list_memories,
    list_snapshots,
    restore_snapshot,
    verify_pack,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="acl",
        description="Local-first cross-IDE memory, provenance, portable packs, and redundant project vault.",
    )
    parser.add_argument("--state", default="acl-state", help="local state directory (default: acl-state)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="initialize the local SQLite store and redundant vault")

    ingest_parser = sub.add_parser("ingest", help="read-only ingest project documents or IDE JSONL sessions")
    ingest_parser.add_argument("path")
    ingest_parser.add_argument("--tenant", default="local")
    ingest_parser.add_argument("--source", help="stable logical source name; defaults to input directory name")
    ingest_parser.add_argument("--tags", default="", help="comma-separated tags")

    list_parser = sub.add_parser("list", help="list memory metadata for exactly one tenant")
    list_parser.add_argument("--tenant", required=True)
    list_parser.add_argument("--limit", type=int, default=50)

    export_parser = sub.add_parser("export", help="export a deterministic, hash-verified memory pack")
    export_parser.add_argument("pack")
    export_parser.add_argument("--tenant", required=True)

    verify_parser = sub.add_parser("verify", help="verify a memory pack without importing it")
    verify_parser.add_argument("pack")

    import_parser = sub.add_parser("import", help="verify and import a memory pack into one target tenant")
    import_parser.add_argument("pack")
    import_parser.add_argument("--tenant", required=True)

    vault_parser = sub.add_parser("vault", help="snapshot a project into two independently verified replicas")
    vault_parser.add_argument("root")
    vault_parser.add_argument("--label", required=True)
    vault_parser.add_argument("--tenant", default="local")
    vault_parser.add_argument("--max-file-mb", type=int, default=25)

    snapshots_parser = sub.add_parser("snapshots", help="list snapshots for exactly one tenant")
    snapshots_parser.add_argument("--tenant", required=True)

    restore_parser = sub.add_parser("restore", help="restore a verified snapshot into a new or empty directory")
    restore_parser.add_argument("snapshot")
    restore_parser.add_argument("target")
    restore_parser.add_argument("--tenant", help="optional tenant guard")

    doctor_parser = sub.add_parser("doctor", help="check database, provenance, packs, and both vault replicas")
    doctor_parser.add_argument("--repair", action="store_true", help="rebuild one damaged object replica from its valid peer")
    return parser


def dispatch(args: argparse.Namespace) -> dict[str, Any]:
    command = args.command
    if command == "verify":
        return verify_pack(args.pack)
    store = Store(args.state)
    if command == "init":
        return init_store(store.root)
    if command == "ingest":
        return ingest(store, args.path, args.tenant, args.source, [tag.strip() for tag in args.tags.split(",") if tag.strip()])
    if command == "list":
        return list_memories(store, args.tenant, args.limit)
    if command == "export":
        return export_pack(store, args.pack, args.tenant)
    if command == "import":
        return import_pack(store, args.pack, args.tenant)
    if command == "vault":
        return create_snapshot(store, args.root, args.label, args.tenant, args.max_file_mb)
    if command == "snapshots":
        return list_snapshots(store, args.tenant)
    if command == "restore":
        return restore_snapshot(store, args.snapshot, args.target, args.tenant)
    if command == "doctor":
        return doctor(store, args.repair)
    raise ACLError(f"unsupported command: {command}")


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = dispatch(args)
    except ACLError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError) as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if result.get("ok", True) else 1
