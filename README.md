[![Tests](https://github.com/asdffr12/agent-context-layer/actions/workflows/tests.yml/badge.svg)](https://github.com/asdffr12/agent-context-layer/actions/workflows/tests.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

# Agent Context & Reliability Layer

A local-first toolkit for turning project documents and selected IDE session text into searchable, provenance-linked memory. It includes deterministic portable packs, tenant-scoped search, redundant project snapshots, corruption repair, opt-in asset discovery, and a read-only MCP server.

The package uses only the Python standard library. It does not require a cloud service, API key, network access, or an external database.

## Why

AI tools often lose context when switching clients or machines. Copying raw chat logs is also risky: it can expose credentials and personal data.

This project separates four concerns:

1. **Ingest** supported text with sensitive-file exclusion and heuristic redaction.
2. **Prove** each memory with its source path and SHA-256 hash.
3. **Transfer** tenant exports only after digest and provenance verification.
4. **Recover** project snapshots from two independently verified local replicas.

## Features

- Read-only ingestion of text documents and selected user/assistant JSONL messages.
- Strict record and pack schemas, duplicate-key rejection, bounded metadata, and sanitization of imported text, titles, tags, provenance keys, and source paths.
- Deterministic memory IDs and canonical JSON serialization.
- SQLite-backed tenant-scoped memory search.
- Deterministic, hash-verified memory packs with idempotent import.
- Content-addressed project vault with two local replicas.
- Doctor checks for database integrity, memory provenance, packs, manifests, and objects.
- Single-replica repair; fail-closed behavior when both replicas are invalid.
- Explicit JSON inventory for projects, MCP config files, skills, and datasets.
- Read-only stdio MCP server with six tools.
- Bundled synthetic documents and a complete fault-injection demo.
- Cross-platform tests on Linux and Windows.

## Quick start

Requires Python 3.10 or newer.

```bash
python -m pip install .
acl --state ./acl-state init
acl --state ./acl-state ingest ./examples/documents --tenant demo --source docs --tags portable,reliability
acl --state ./acl-state list --tenant demo
acl --state ./acl-state export ./memory-pack --tenant demo
acl --state ./acl-state verify ./memory-pack
```

Run the complete local proof:

```bash
python run_demo.py --output ./demo-output
```

The demo ingests bundled synthetic documents, verifies a pack on a simulated second device, creates a redundant snapshot of the package source, deliberately corrupts one replica, detects and repairs the damage, restores that source, and runs the unit suite. Temporary databases and chaos state are discarded; portable packs, restored package source, and transcripts are written to the chosen directory. Review generated paths before sharing that output.

## Project snapshots

```bash
acl --state ./acl-state vault ./my-project --label release-1 --tenant local
acl --state ./acl-state snapshots --tenant local
acl --state ./acl-state restore <snapshot-id> ./restored-project --tenant local
acl --state ./acl-state doctor
```

If exactly one replica is damaged, repair it from the valid peer:

```bash
acl --state ./acl-state doctor --repair
```

Sensitive filenames such as `.env`, private keys, credential files, and credential/configuration trees such as `.ssh`, `.aws`, `.azure`, `.kube`, and `.docker` are excluded. File-size and path-safety limits are enforced. A restore refuses a nonempty target.

## Opt-in asset catalog

No directory or IDE configuration is scanned by default. Copy and edit the example inventory, then supply it explicitly:

```bash
cp examples/inventory.example.json ./inventory.json
# Set ACL_PROJECT_ROOT, ACL_MCP_CONFIG, and ACL_DATASET to your own paths.
python -m agent_context_layer.integrate --output ./integration-output --spec ./inventory.json
```

The inventory supports `~` and environment-variable expansion. Dataset entries are registered without opening, hashing, copying, or modifying their content. MCP inventory returns server metadata only; environment values, headers, and raw arguments are not returned.

The command writes `mcp.json` and `codex.config.toml` for review. It never overwrites live IDE configuration. Generated configs contain machine-specific paths and must not be committed.

## MCP server

After generating an integration output:

```bash
python -m agent_context_layer.mcp_server --state ./integration-output/state --catalog ./integration-output/assets.json
```

The server exposes six read-only tools:

| Tool | Purpose |
|---|---|
| `context_asset_search` | Search explicitly registered assets |
| `context_asset_detail` | Return entrypoint hashes and asset evidence |
| `context_memory_search` | Search one tenant's redacted memories |
| `context_skill_search` | Search discovered skill manifests |
| `context_mcp_inventory` | Inspect sanitized MCP metadata |
| `context_health` | Check memory, vault, pack, and catalog integrity |

The stdio transport exchanges one JSON-RPC message per line. The server opens an existing SQLite database in read-only mode, never initializes missing state, and performs no network requests or external writes. Run `acl init` first when memory search or health checks are needed.

## Bundled Agent Skills

The `skills/` directory contains reusable, sanitized guides:

- `selfcontained-pack-audit` — verify local references, secrets, table indexes, and ZIP encoding before delivery.
- `watchdog-blind-spot-audit` — audit time/state confusion, unknown readings, stale timers, maintenance locks, and false-green probes.
- `llm-layer-roi-audit` — measure direct, proxy-only, and optimized channels against realistic workloads.

Each skill is a directory with `SKILL.md`; it can be reviewed independently before installation.

## Security boundaries

This is a reliability tool, not a compliance product.

- Tenant separation is logical; the SQLite database is not encrypted.
- Redaction and secret detection are heuristic. Review inputs and generated output.
- Ingestion reads source files but does not modify them.
- Snapshots exclude common sensitive names; they are not a substitute for a full security review.
- Snapshot and ingestion walks reject escaping links, compare excluded directory names case-insensitively, and skip the active state root.
- Asset discovery rejects symlinked entrypoints and skill manifests that escape their registered roots.
- Asset presence and hashes do not prove that a process or service is healthy.
- Local replica redundancy does not protect against loss of the whole device. Keep separate backups.
- Generated state, catalogs, MCP configs, and demo output are intentionally ignored by Git.

## Development

```bash
python -m unittest discover -s tests -v
python -m compileall -q agent_context_layer run_demo.py
```

The tests cover idempotency, changed-file provenance, redaction, secret skipping, JSONL extraction, tenant isolation, pack tampering, snapshot restore, path traversal, one-replica repair, fail-closed corruption, UTF-8 output, opt-in discovery, and a real MCP stdio exchange.

## 中文说明

这是一个本地优先的智能体上下文与可靠性工具包，只依赖 Python 标准库。它可以把项目文档和选定的 IDE 会话文本导入 SQLite，保留来源路径与 SHA-256 溯源信息，并支持租户隔离搜索、可验证记忆包、双副本项目快照、损坏检测与单副本修复。

```bash
python -m pip install .
python run_demo.py --output ./demo-output
```

完整命令、MCP 接入方式、安全边界和三份 Agent Skills 说明见上方英文章节。所有演示文档均为合成内容；程序默认不扫描本机目录，也不会修改现有 IDE 配置。

## License

MIT. See [LICENSE](LICENSE).
