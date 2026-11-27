"""Repeatable, local-only end-to-end proof using bundled synthetic documents."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PACKAGE_ROOT = Path(__file__).resolve().parent
DEMO_SOURCES = [
    (PACKAGE_ROOT / "examples" / "documents" / "project-notes.md", "project-notes"),
    (PACKAGE_ROOT / "examples" / "documents" / "architecture.md", "architecture"),
    (PACKAGE_ROOT / "examples" / "documents" / "release-checklist.md", "release-checklist"),
]


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=PACKAGE_ROOT / "demo-output")
    args = parser.parse_args()
    output = args.output.expanduser().resolve()
    if output.exists() and any(output.iterdir()):
        raise SystemExit("output must be absent or empty; choose a new --output directory")
    output.mkdir(parents=True, exist_ok=True)
    missing = [str(path) for path, _ in DEMO_SOURCES if not path.is_file()]
    if missing:
        raise SystemExit("bundled demo source missing: " + ", ".join(missing))
    source_hashes_before = {str(path): digest(path) for path, _ in DEMO_SOURCES}
    transcript: list[dict[str, Any]] = []
    evidence: dict[str, Any] = {
        "ok": False,
        "generated_at": now(),
        "product": "Agent Context & Reliability Layer",
        "mode": "local-only; no network, cloud, billing, or external account access",
        "source_scope": "bundled synthetic project documentation; redacted before storage",
        "limitations": [
            "Tenant separation is logical, not encryption or an authorization service.",
            "Secret and PII filtering is heuristic and is not a compliance guarantee.",
            "Cross-device verification is simulated with a second local state root.",
            "No production users, revenue, approval, or service-level agreement is claimed.",
        ],
    }
    with tempfile.TemporaryDirectory(prefix="acl-demo-") as temporary:
        run_root = Path(temporary)
        state = run_root / "device-a" / "state"
        state_b = run_root / "device-b" / "state"
        env = dict(os.environ)
        env["PYTHONPATH"] = str(PACKAGE_ROOT)

        def run(label: str, command: list[str], expected: int = 0) -> dict[str, Any]:
            completed = subprocess.run(command, cwd=PACKAGE_ROOT, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", timeout=120)
            transcript.append({"label": label, "command": command, "returncode": completed.returncode, "stdout": completed.stdout, "stderr": completed.stderr})
            if completed.returncode != expected:
                raise RuntimeError(f"{label}: expected rc {expected}, got {completed.returncode}: {completed.stderr}")
            return json.loads(completed.stdout) if completed.stdout.strip() else {}

        def acl(*arguments: str) -> list[str]:
            return [sys.executable, "-m", "agent_context_layer", "--state", str(state), *arguments]

        def acl_b(*arguments: str) -> list[str]:
            return [sys.executable, "-m", "agent_context_layer", "--state", str(state_b), *arguments]

        evidence["init"] = run("init", acl("init"))
        ingests = []
        for path, source in DEMO_SOURCES:
            ingests.append(run("ingest:" + source, acl("ingest", str(path), "--tenant", "demo", "--source", source, "--tags", "portable,provenance,reliability")))
        evidence["ingests"] = ingests
        evidence["memory_totals"] = {
            "scanned_files": sum(item["scanned_files"] for item in ingests),
            "candidate_memories": sum(item["candidate_memories"] for item in ingests),
            "inserted": sum(item["inserted"] for item in ingests),
            "redactions": sum(item["redactions"] for item in ingests),
            "skipped_files": sum(item["skipped_files"] for item in ingests),
        }
        if evidence["memory_totals"]["inserted"] != len(DEMO_SOURCES):
            raise RuntimeError("positive control failed: expected one memory per bundled document")
        evidence["idempotent_reingest"] = run("idempotent-reingest", acl("ingest", str(DEMO_SOURCES[0][0]), "--tenant", "demo", "--source", DEMO_SOURCES[0][1], "--tags", "portable,provenance,reliability"))
        if evidence["idempotent_reingest"]["inserted"] != 0:
            raise RuntimeError("idempotency failed")

        pack_a = run_root / "device-a" / "memory-pack"
        evidence["export"] = run("export", acl("export", str(pack_a), "--tenant", "demo"))
        evidence["verify_device_a"] = run("verify-device-a", acl("verify", str(pack_a)))
        pack_b = run_root / "device-b" / "received-pack"
        shutil.copytree(pack_a, pack_b)
        evidence["verify_device_b"] = run("verify-device-b", acl_b("verify", str(pack_b)))
        if evidence["verify_device_a"]["records_sha256"] != evidence["verify_device_b"]["records_sha256"]:
            raise RuntimeError("cross-device digest mismatch")
        evidence["import_device_b"] = run("import-device-b", acl_b("import", str(pack_b), "--tenant", "demo"))
        evidence["import_device_b_repeat"] = run("import-device-b-repeat", acl_b("import", str(pack_b), "--tenant", "demo"))
        if evidence["import_device_b_repeat"]["inserted"] != 0:
            raise RuntimeError("cross-device import idempotency failed")

        evidence["snapshot"] = run("vault-snapshot", acl("vault", str(PACKAGE_ROOT / "agent_context_layer"), "--label", "package-source", "--tenant", "demo"))
        snapshot_id = evidence["snapshot"]["snapshot_id"]
        evidence["doctor_clean"] = run("doctor-clean", acl("doctor"))
        manifest_path = state / "vault" / "manifests" / (snapshot_id + ".json")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not manifest["files"]:
            raise RuntimeError("snapshot positive control failed: no files")
        blob = manifest["files"][0]["sha256"]
        blob_path = state / "vault" / "objects" / blob[:2] / blob
        blob_path.write_bytes(b"INTENTIONAL-DEMO-CORRUPTION")
        evidence["fault_injection"] = {"target": "primary object replica", "snapshot_id": snapshot_id, "sha256": blob}
        evidence["doctor_detected_fault"] = run("doctor-detected-fault", acl("doctor"), expected=1)
        if evidence["doctor_detected_fault"]["ok"] is not False:
            raise RuntimeError("doctor false-green: corruption was not detected")
        evidence["doctor_repaired"] = run("doctor-repair", acl("doctor", "--repair"))
        if evidence["doctor_repaired"]["ok"] is not True or not evidence["doctor_repaired"]["repairs"]:
            raise RuntimeError("repair failed")
        restored = run_root / "restored" / "agent_context_layer"
        evidence["restore"] = run("restore", acl("restore", snapshot_id, str(restored), "--tenant", "demo"))
        evidence["restore_verified_files"] = sum(1 for path in restored.rglob("*") if path.is_file() and path.suffix == ".py")
        evidence["doctor_final"] = run("doctor-final", acl("doctor"))

        tests = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"], cwd=PACKAGE_ROOT, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", timeout=120)
        transcript.append({"label": "unit-tests", "command": ["python", "-m", "unittest", "discover", "-s", "tests", "-v"], "returncode": tests.returncode, "stdout": tests.stdout, "stderr": tests.stderr})
        if tests.returncode != 0:
            raise RuntimeError("unit tests failed: " + tests.stderr)
        match = re.search(r"Ran (\d+) tests", tests.stderr)
        evidence["tests"] = {"ok": True, "count": int(match.group(1)) if match else None, "summary": "OK"}

        source_hashes_after = {str(path): digest(path) for path, _ in DEMO_SOURCES}
        evidence["source_files_unchanged"] = source_hashes_before == source_hashes_after
        evidence["source_file_count"] = len(source_hashes_after)
        if not evidence["source_files_unchanged"]:
            raise RuntimeError("read-only guarantee failed: a bundled source changed")
        evidence["ok"] = True

        shutil.copytree(pack_a, output / "memory-pack")
        shutil.copytree(pack_b, output / "device-b" / "received-pack")
        shutil.copytree(restored, output / "restored" / "agent_context_layer")
        (output / "evidence.json").write_text(json.dumps(evidence, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (output / "transcript.jsonl").write_text("".join(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n" for entry in transcript), encoding="utf-8")
    print(json.dumps({"ok": True, "output": str(output), "evidence": str(output / "evidence.json"), "tests": evidence["tests"], "memories": evidence["memory_totals"], "snapshot_files": evidence["snapshot"]["file_count"], "repair_count": len(evidence["doctor_repaired"]["repairs"])}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
