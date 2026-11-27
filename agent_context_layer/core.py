"""Local-first, provenance-first context and reliability layer.

Only Python's standard library is used. Source projects are opened read-only.
No network, credential store, cloud SDK, or external account integration exists in
this package.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Iterator

SCHEMA_VERSION = 1
PACK_VERSION = 1
TEXT_EXTENSIONS = {
    ".md", ".txt", ".json", ".jsonl", ".py", ".js", ".mjs", ".cjs",
    ".ts", ".tsx", ".jsx", ".toml", ".yaml", ".yml", ".ini", ".cfg",
    ".sh", ".ps1", ".bat", ".sql", ".html", ".css", ".csv",
}
EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", ".workbuddy", ".workbuddy-ai", ".qoder",
    ".qoder-cn", ".claude", ".codex", ".gemini", ".vscode", ".idea",
    "node_modules", "__pycache__", ".venv", "venv", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", "dist", "build", ".ssh", ".aws", ".azure",
    ".kube", ".docker", ".gnupg", ".pki", ".terraform", ".vault", ".ansible",
    ".npm", ".config",
}
EXCLUDED_DIR_NAMES = {name.lower() for name in EXCLUDED_DIRS}
SENSITIVE_NAMES = {
    ".env", ".env.local", ".env.production", "id_rsa", "id_dsa", "id_ecdsa",
    "id_ed25519", "credentials", "credentials.json", "auth.json", "secrets.json",
    "token.json", "cookies", "login data", "web data", ".npmrc", ".pypirc",
    ".netrc", ".pgpass", ".my.cnf", ".git-credentials", "service-account.json",
    "service_account.json",
}
TENANT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
REDACTION = "[REDACTED]"
MAX_TEXT_CHARS = 16_000
PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)
ASSIGNMENT_RE = re.compile(
    r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret)"
    r"(\s*[:=]\s*)(?:\[REDACTED\]|\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;}\]]+)"
)
BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}")
KNOWN_KEY_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,})\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PHONE_RE = re.compile(r"(?<!\d)(?:\+\d{1,3}[ -]?)?(?:\(\d{2,4}\)[ -]?)?\d{3,4}(?:[ -]\d{3,6}){1,2}(?!\d)")


class ACLError(Exception):
    """Expected user-facing error."""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def json_loads_strict(text: str) -> Any:
    """Decode JSON while rejecting ambiguous duplicate object keys."""
    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ACLError("duplicate JSON object key")
            result[key] = value
        return result

    try:
        return json.loads(text, object_pairs_hook=unique_object)
    except json.JSONDecodeError as exc:
        raise ACLError(f"invalid JSON: {exc}") from exc


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix="." + path.name + ".", dir=str(path.parent))
    temp_path = Path(temporary)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            temp_path.chmod(mode)
        except OSError:
            pass
        os.replace(temp_path, path)
    finally:
        temp_path.unlink(missing_ok=True)


def validate_tenant(tenant: str) -> str:
    if not isinstance(tenant, str) or not TENANT_RE.fullmatch(tenant):
        raise ACLError("tenant must be 1-64 characters: letters, digits, dot, underscore, hyphen")
    return tenant


def safe_relative(value: str) -> str:
    if not isinstance(value, str):
        raise ACLError("relative path must be a string")
    normalized = value.replace("\\", "/")
    path = PurePosixPath(normalized)
    if not normalized or normalized == "." or path.is_absolute() or ".." in path.parts or ":" in path.parts or re.match(r"^[A-Za-z]:", normalized):
        raise ACLError(f"unsafe relative path: {value!r}")
    return path.as_posix()


def safe_source_path(value: str) -> str:
    normalized = safe_relative(value)
    if has_sensitive_payload(normalized.encode("utf-8")) or redact_text(normalized)[0] != normalized:
        raise ACLError("source path contains sensitive content")
    return normalized


def validate_timestamp(value: Any, field: str = "timestamp") -> str:
    if not isinstance(value, str) or not value or len(value) > 40:
        raise ACLError(f"invalid {field}")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ACLError(f"invalid {field}") from exc
    if parsed.tzinfo is None:
        raise ACLError(f"{field} must include a timezone")
    return value


def is_sensitive_name(name: str) -> bool:
    lowered = name.lower()
    return (
        lowered in SENSITIVE_NAMES
        or lowered.startswith(".env")
        or lowered.endswith((".pem", ".key", ".p12", ".pfx", ".kdbx"))
        or lowered in {"shadow", "sam", "ntds.dit", "login data", "cookies"}
    )


def has_sensitive_payload(data: bytes) -> bool:
    if PRIVATE_KEY_RE.search(data.decode("utf-8", errors="ignore")):
        return True
    decoded = data[:2_000_000].decode("utf-8", errors="ignore")
    return bool(KNOWN_KEY_RE.search(decoded) or BEARER_RE.search(decoded))


def redact_text(text: str) -> tuple[str, int]:
    count = 0

    def replace(pattern: re.Pattern[str], value: str, source: str) -> str:
        nonlocal count
        updated, changed = pattern.subn(value, source)
        count += changed
        return updated

    text = replace(PRIVATE_KEY_RE, REDACTION, text)
    text = replace(ASSIGNMENT_RE, lambda m: m.group(1) + m.group(2) + REDACTION, text)
    text = replace(BEARER_RE, "Bearer " + REDACTION, text)
    text = replace(KNOWN_KEY_RE, REDACTION, text)
    text = replace(EMAIL_RE, REDACTION, text)
    text = replace(IPV4_RE, REDACTION, text)
    text = replace(PHONE_RE, REDACTION, text)
    if len(text) > MAX_TEXT_CHARS:
        text = text[:MAX_TEXT_CHARS] + "\n[TRUNCATED]"
    return text, count


def redact_metadata(value: Any) -> Any:
    """Recursively sanitize JSON metadata, including keys, without silent collisions."""
    if isinstance(value, str):
        return redact_text(value)[0]
    if isinstance(value, list):
        return [redact_metadata(item) for item in value]
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise ACLError("metadata keys must be strings")
            clean_key = redact_text(key)[0]
            if not clean_key or len(clean_key) > 200 or clean_key in result:
                raise ACLError("metadata keys are empty, too long, or collide after sanitization")
            result[clean_key] = redact_metadata(item)
        return result
    return value


def _content_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        parts: list[str] = []
        for item in value:
            if isinstance(item, dict):
                kind = str(item.get("type", ""))
                if kind in {"tool_use", "tool_result", "function_call", "function_call_output", "thinking", "reasoning"}:
                    continue
                if kind in {"text", "input_text", "output_text"} and isinstance(item.get("text"), str):
                    parts.append(item["text"])
                elif kind in {"", "message"}:
                    parts.append(_content_text(item.get("content") or item.get("text") or item.get("message")))
            elif isinstance(item, str):
                parts.append(item)
        return "\n".join(part for part in parts if part)
    if isinstance(value, dict):
        if isinstance(value.get("text"), str):
            return str(value["text"])
        return _content_text(value.get("content") or value.get("message"))
    return ""


def _document_title(text: str, fallback: str) -> str:
    lines = text.splitlines()
    if lines and lines[0].strip() == "---":
        for index in range(1, len(lines)):
            if lines[index].strip() == "---":
                lines = lines[index + 1:]
                break
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("#"):
            title = stripped.lstrip("#").strip()
            if title:
                return title
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith(("|", "```", "---")) and ":" not in stripped:
            return stripped.lstrip("-* ").strip()
    return fallback


def _session_messages(text: str) -> Iterator[tuple[int, str, str]]:
    for line_number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            continue
        if not isinstance(item, dict):
            continue
        message = item.get("message") if isinstance(item.get("message"), dict) else {}
        payload = item.get("payload") if isinstance(item.get("payload"), dict) else {}
        role = item.get("role") or message.get("role") or payload.get("role")
        if role not in {"user", "assistant"}:
            continue
        content = message.get("content") or payload.get("content") or item.get("content")
        body = _content_text(content).strip()
        if body:
            yield line_number, str(role), body


def _record_digest(record: dict[str, Any]) -> str:
    material = {key: value for key, value in record.items() if key not in {"memory_id", "created_at"}}
    return sha256_bytes(canonical_bytes(material))


def make_record(
    tenant: str,
    source: str,
    source_path: str,
    source_sha256: str,
    kind: str,
    title: str,
    text: str,
    tags: list[str],
    provenance: dict[str, Any],
    created_at: str | None = None,
) -> dict[str, Any]:
    if not isinstance(provenance, dict):
        raise ACLError("memory provenance must be an object")
    clean_text = redact_text(text)[0]
    clean_source = redact_text(str(source))[0][:120] or "source"
    clean_path = safe_source_path(source_path)
    clean_title = redact_text(str(title))[0][:240] or clean_path
    clean_tags = sorted({redact_text(str(tag))[0][:64] for tag in tags if redact_text(str(tag))[0]})
    clean_provenance = redact_metadata(provenance)
    record = {
        "tenant_id": validate_tenant(tenant),
        "source": clean_source,
        "source_path": clean_path,
        "source_sha256": source_sha256,
        "kind": kind,
        "title": clean_title,
        "content_sha256": sha256_bytes(clean_text.encode("utf-8")),
        "text": clean_text,
        "tags": clean_tags,
        "provenance": clean_provenance,
    }
    record["memory_id"] = _record_digest(record)
    record["created_at"] = created_at or utc_now()
    return record


def _valid_json_value(value: Any) -> bool:
    if value is None or type(value) in {str, int, bool}:
        return True
    if isinstance(value, list):
        return all(_valid_json_value(item) for item in value)
    if isinstance(value, dict):
        return all(isinstance(key, str) and _valid_json_value(item) for key, item in value.items())
    return False


def verify_record(record: dict[str, Any]) -> None:
    required = {
        "memory_id", "tenant_id", "source", "source_path", "source_sha256", "kind",
        "title", "content_sha256", "text", "tags", "provenance", "created_at",
    }
    if not isinstance(record, dict) or set(record) != required:
        raise ACLError("memory record has missing or unexpected fields")
    for field in ("memory_id", "tenant_id", "source", "source_path", "source_sha256", "kind", "title", "content_sha256", "text", "created_at"):
        if not isinstance(record[field], str):
            raise ACLError(f"memory record {field} must be a string")
    validate_tenant(record["tenant_id"])
    safe_source_path(record["source_path"])
    for field in ("memory_id", "source_sha256", "content_sha256"):
        if not re.fullmatch(r"[0-9a-f]{64}", record[field]):
            raise ACLError(f"invalid {field}")
    if record["kind"] not in {"project-document", "ide-session"}:
        raise ACLError("invalid memory kind")
    if not record["source"] or len(record["source"]) > 120:
        raise ACLError("invalid memory source")
    if not record["title"] or len(record["title"]) > 240:
        raise ACLError("invalid memory title")
    if not record["text"] or len(record["text"]) > MAX_TEXT_CHARS + 32:
        raise ACLError("invalid memory text")
    validate_timestamp(record["created_at"], "memory timestamp")
    tags = record["tags"]
    if not isinstance(tags, list) or len(tags) > 32 or any(not isinstance(tag, str) or not tag or len(tag) > 64 for tag in tags):
        raise ACLError("invalid memory tags")
    if tags != sorted(set(tags)):
        raise ACLError("memory tags must be unique and sorted")
    if not isinstance(record["provenance"], dict) or not _valid_json_value(record["provenance"]):
        raise ACLError("invalid memory provenance")
    if record["content_sha256"] != sha256_bytes(record["text"].encode("utf-8")):
        raise ACLError(f"content hash mismatch: {record['memory_id']}")
    if has_sensitive_payload(record["text"].encode("utf-8")) or redact_text(record["text"])[0] != record["text"]:
        raise ACLError("memory text contains unsanitized sensitive content")
    metadata = {key: record[key] for key in ("source", "title", "tags", "provenance")}
    if has_sensitive_payload(canonical_bytes(metadata)) or redact_metadata(metadata) != metadata:
        raise ACLError("memory metadata contains unsanitized sensitive content")
    if record["memory_id"] != _record_digest(record):
        raise ACLError(f"record provenance mismatch: {record['memory_id']}")


class Store:
    def __init__(self, root: Path | str, read_only: bool = False):
        raw = str(root)
        if raw.startswith(("\\\\", "//")):
            raise ACLError("state must be on a local disk, not an SMB/UNC share")
        self.root = Path(root).expanduser().resolve()
        self.db_path = self.root / "state" / "memory.db"
        self.packs_root = self.root / "packs"
        self.vault_root = self.root / "vault"
        self.replica_root = self.root / "replica-b"
        self.read_only = read_only
        if self.read_only:
            if not self.db_path.is_file():
                raise ACLError("read-only state database does not exist")
        else:
            self._initialize()

    def connect(self) -> sqlite3.Connection:
        if self.read_only:
            con = sqlite3.connect(self.db_path.as_uri() + "?mode=ro", uri=True, timeout=30)
        else:
            con = sqlite3.connect(self.db_path, timeout=30)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys=ON")
        con.execute("PRAGMA busy_timeout=30000")
        if self.read_only:
            con.execute("PRAGMA query_only=ON")
        return con

    def _initialize(self) -> None:
        for directory in (self.db_path.parent, self.packs_root, self.vault_root / "objects", self.vault_root / "manifests", self.replica_root / "objects", self.replica_root / "manifests"):
            directory.mkdir(parents=True, exist_ok=True)
        con = self.connect()
        try:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS memory (
                    memory_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    source TEXT NOT NULL,
                    source_path TEXT NOT NULL,
                    source_sha256 TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    title TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    text TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    provenance_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS memory_tenant ON memory(tenant_id, created_at);
                CREATE INDEX IF NOT EXISTS memory_source ON memory(tenant_id, source, source_path);
                CREATE TABLE IF NOT EXISTS imports (
                    import_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    source_key TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    record_count INTEGER NOT NULL,
                    imported_at TEXT NOT NULL,
                    UNIQUE(tenant_id, source_key, sha256)
                );
                CREATE TABLE IF NOT EXISTS snapshots (
                    snapshot_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    label TEXT NOT NULL,
                    source_root TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    file_count INTEGER NOT NULL,
                    total_bytes INTEGER NOT NULL,
                    status TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS snapshot_files (
                    snapshot_id TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE CASCADE,
                    path TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    PRIMARY KEY(snapshot_id, path)
                );
                CREATE TABLE IF NOT EXISTS audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    at TEXT NOT NULL,
                    action TEXT NOT NULL,
                    tenant_id TEXT,
                    details_json TEXT NOT NULL
                );
                """
            )
            con.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('schema_version',?)", (str(SCHEMA_VERSION),))
            con.commit()
        finally:
            con.close()

    def audit(self, con: sqlite3.Connection, action: str, tenant: str | None, details: dict[str, Any]) -> None:
        if self.read_only:
            raise ACLError("cannot write through a read-only store")
        con.execute(
            "INSERT INTO audit(at,action,tenant_id,details_json) VALUES(?,?,?,?)",
            (utc_now(), action, tenant, canonical_bytes(details).decode("utf-8")),
        )

    def insert_records(self, records: Iterable[dict[str, Any]], tenant: str, source_key: str, source_sha: str, action: str) -> int:
        if self.read_only:
            raise ACLError("cannot insert through a read-only store")
        inserted = 0
        con = self.connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            for original in records:
                record = dict(original)
                verify_record(record)
                if record["tenant_id"] != tenant:
                    record["tenant_id"] = validate_tenant(tenant)
                    record["memory_id"] = _record_digest(record)
                    verify_record(record)
                cursor = con.execute(
                    """INSERT OR IGNORE INTO memory(
                        memory_id,tenant_id,source,source_path,source_sha256,kind,title,
                        content_sha256,text,tags_json,provenance_json,created_at
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        record["memory_id"], record["tenant_id"], record["source"], record["source_path"],
                        record["source_sha256"], record["kind"], record["title"], record["content_sha256"],
                        record["text"], canonical_bytes(record["tags"]).decode("utf-8"),
                        canonical_bytes(record["provenance"]).decode("utf-8"), record["created_at"],
                    ),
                )
                inserted += cursor.rowcount
            import_id = sha256_bytes(canonical_bytes([tenant, source_key, source_sha, utc_now(), uuid.uuid4().hex]))[:32]
            con.execute(
                "INSERT OR IGNORE INTO imports(import_id,tenant_id,source_key,sha256,record_count,imported_at) VALUES(?,?,?,?,?,?)",
                (import_id, tenant, source_key, source_sha, inserted, utc_now()),
            )
            self.audit(con, action, tenant, {"source_key": source_key, "sha256": source_sha, "inserted": inserted, "candidates": len(records)})
            con.commit()
            return inserted
        except Exception:
            con.rollback()
            raise
        finally:
            con.close()

    def records(self, tenant: str) -> list[dict[str, Any]]:
        validate_tenant(tenant)
        con = self.connect()
        try:
            rows = con.execute("SELECT * FROM memory WHERE tenant_id=? ORDER BY memory_id", (tenant,)).fetchall()
            return [_row_record(row) for row in rows]
        finally:
            con.close()


def _row_record(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "memory_id": row["memory_id"],
        "tenant_id": row["tenant_id"],
        "source": row["source"],
        "source_path": row["source_path"],
        "source_sha256": row["source_sha256"],
        "kind": row["kind"],
        "title": row["title"],
        "content_sha256": row["content_sha256"],
        "text": row["text"],
        "tags": json.loads(row["tags_json"]),
        "provenance": json.loads(row["provenance_json"]),
        "created_at": row["created_at"],
    }


def _walk_files(root: Path, extensions_only: bool, exclude_roots: Iterable[Path] = ()) -> Iterator[Path]:
    root = root.resolve()
    excluded = [path.resolve() for path in exclude_roots]
    for current, directories, files in os.walk(root, followlinks=False):
        current_path = Path(current)
        directories[:] = sorted(
            name for name in directories
            if name.lower() not in EXCLUDED_DIR_NAMES
            and not (current_path / name).is_symlink()
            and (current_path / name).resolve().is_relative_to(root)
            and not any((current_path / name).resolve().is_relative_to(path) for path in excluded)
        )
        for name in sorted(files):
            path = current_path / name
            if path.is_symlink():
                continue
            if extensions_only and path.suffix.lower() not in TEXT_EXTENSIONS and not is_sensitive_name(name):
                continue
            try:
                resolved = path.resolve(strict=True)
            except OSError:
                continue
            if not resolved.is_relative_to(root) or any(resolved.is_relative_to(path) for path in excluded):
                continue
            yield path


def init_store(root: Path | str) -> dict[str, Any]:
    store = Store(root)
    con = store.connect()
    try:
        counts = {table: con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] for table in ("memory", "imports", "snapshots", "audit")}
        store.audit(con, "init", None, {"schema_version": SCHEMA_VERSION})
        con.commit()
    finally:
        con.close()
    return {"ok": True, "state_root": str(store.root), "schema_version": SCHEMA_VERSION, "counts": counts}


def ingest(store: Store, input_path: Path | str, tenant: str = "local", source: str | None = None, tags: list[str] | None = None) -> dict[str, Any]:
    validate_tenant(tenant)
    path = Path(input_path).expanduser()
    if not path.exists():
        raise ACLError(f"input does not exist: {path}")
    root = path.resolve() if path.is_dir() else path.resolve().parent
    if root.name.lower() in EXCLUDED_DIR_NAMES:
        raise ACLError("refusing to ingest an excluded credential or configuration directory")
    source_name = source or root.name or "source"
    files = [path.resolve()] if path.is_file() else list(_walk_files(root, extensions_only=True, exclude_roots=(store.root,)))
    records: list[dict[str, Any]] = []
    scanned = imported_files = skipped = redactions = 0
    for file_path in files:
        if is_sensitive_name(file_path.name):
            skipped += 1
            continue
        try:
            if file_path.stat().st_size > 25 * 1024 * 1024:
                skipped += 1
                continue
            data = file_path.read_bytes()
        except OSError:
            skipped += 1
            continue
        scanned += 1
        if b"\x00" in data[:8192]:
            skipped += 1
            continue
        if has_sensitive_payload(data):
            skipped += 1
            continue
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            skipped += 1
            continue
        relative = file_path.relative_to(root).as_posix()
        try:
            safe_source_path(relative)
        except ACLError:
            skipped += 1
            continue
        source_hash = sha256_bytes(data)
        imported_files += 1
        if file_path.suffix.lower() == ".jsonl":
            for line_number, role, body in _session_messages(text):
                clean, changed = redact_text(body)
                redactions += changed
                if not clean.strip():
                    continue
                record = make_record(
                    tenant, source_name, f"{relative}#L{line_number}", source_hash, "ide-session",
                    f"{relative} · {role}", clean, tags or [],
                    {"collector": "acl-local", "collector_version": SCHEMA_VERSION, "line": line_number, "role": role},
                )
                records.append(record)
        else:
            clean, changed = redact_text(text)
            redactions += changed
            if clean.strip():
                title = _document_title(clean, file_path.name)
                records.append(make_record(
                    tenant, source_name, relative, source_hash, "project-document", title, clean,
                    tags or [], {"collector": "acl-local", "collector_version": SCHEMA_VERSION},
                ))
    batch_sha = sha256_bytes(canonical_bytes([source_name, root.as_posix(), [(r["source_path"], r["source_sha256"]) for r in records]]))
    inserted = store.insert_records(records, tenant, source_name, batch_sha, "ingest")
    return {
        "ok": True, "tenant": tenant, "source": source_name, "root": str(root),
        "scanned_files": scanned, "imported_files": imported_files, "skipped_files": skipped,
        "candidate_memories": len(records), "inserted": inserted, "duplicates": len(records) - inserted,
        "redactions": redactions,
    }


def export_pack(store: Store, destination: Path | str, tenant: str) -> dict[str, Any]:
    validate_tenant(tenant)
    target = Path(destination).expanduser().resolve()
    if target.exists():
        raise ACLError(f"pack destination already exists: {target}")
    records = store.records(tenant)
    if not records:
        raise ACLError("no memories for tenant")
    for record in records:
        verify_record(record)
    body = b"".join(canonical_bytes(record) + b"\n" for record in records)
    records_sha = sha256_bytes(body)
    manifest = {
        "pack_version": PACK_VERSION,
        "pack_id": records_sha,
        "tenant_id": tenant,
        "record_count": len(records),
        "records_sha256": records_sha,
        "created_at": utc_now(),
        "producer": "agent-context-layer",
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.parent / ("." + target.name + ".tmp-" + uuid.uuid4().hex)
    try:
        temporary.mkdir(mode=0o700)
        atomic_write(temporary / "records.jsonl", body)
        atomic_write(temporary / "manifest.json", canonical_bytes(manifest) + b"\n")
        os.replace(temporary, target)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary, ignore_errors=True)
    con = store.connect()
    try:
        store.audit(con, "export", tenant, {"pack_id": records_sha, "record_count": len(records)})
        con.commit()
    finally:
        con.close()
    return {"ok": True, "pack": str(target), "pack_id": records_sha, "record_count": len(records), "records_sha256": records_sha}


def verify_pack(pack_path: Path | str) -> dict[str, Any]:
    path = Path(pack_path).expanduser().resolve()
    manifest_path = path / "manifest.json"
    records_path = path / "records.jsonl"
    if not manifest_path.is_file() or not records_path.is_file():
        raise ACLError("pack must contain manifest.json and records.jsonl")
    try:
        manifest_text = manifest_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ACLError(f"invalid manifest: {exc}") from exc
    manifest = json_loads_strict(manifest_text)
    required = {"pack_version", "pack_id", "tenant_id", "record_count", "records_sha256", "created_at", "producer"}
    if not isinstance(manifest, dict) or set(manifest) != required:
        raise ACLError("pack manifest has missing or unexpected fields")
    if type(manifest["pack_version"]) is not int or manifest["pack_version"] != PACK_VERSION:
        raise ACLError("unsupported or malformed pack manifest")
    if type(manifest["record_count"]) is not int or manifest["record_count"] < 0:
        raise ACLError("invalid pack record count")
    if not isinstance(manifest["tenant_id"], str):
        raise ACLError("invalid pack tenant")
    validate_tenant(manifest["tenant_id"])
    validate_timestamp(manifest["created_at"], "pack timestamp")
    if manifest["producer"] != "agent-context-layer":
        raise ACLError("invalid pack producer")
    for field in ("pack_id", "records_sha256"):
        if not isinstance(manifest[field], str) or not re.fullmatch(r"[0-9a-f]{64}", manifest[field]):
            raise ACLError(f"invalid pack {field}")
    try:
        body = records_path.read_bytes()
    except OSError as exc:
        raise ACLError(f"cannot read pack records: {exc}") from exc
    digest = sha256_bytes(body)
    if digest != manifest["records_sha256"] or manifest["pack_id"] != digest:
        raise ACLError("pack digest mismatch")
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    for number, line in enumerate(body.splitlines(), 1):
        try:
            record = json_loads_strict(line.decode("utf-8"))
        except (ACLError, UnicodeError) as exc:
            raise ACLError(f"invalid record JSON at line {number}: {exc}") from exc
        verify_record(record)
        if record["tenant_id"] != manifest.get("tenant_id"):
            raise ACLError("tenant mismatch in pack")
        if record["memory_id"] in seen:
            raise ACLError("duplicate memory ID in pack")
        seen.add(record["memory_id"])
        records.append(record)
    if records != sorted(records, key=lambda item: item["memory_id"]):
        raise ACLError("records are not in canonical order")
    if len(records) != manifest.get("record_count"):
        raise ACLError("record count mismatch")
    return {"ok": True, "pack_id": digest, "record_count": len(records), "tenant_id": manifest["tenant_id"], "records_sha256": digest}


def import_pack(store: Store, pack_path: Path | str, tenant: str) -> dict[str, Any]:
    validate_tenant(tenant)
    verified = verify_pack(pack_path)
    path = Path(pack_path).expanduser().resolve()
    records = [json.loads(line) for line in (path / "records.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    inserted = store.insert_records(records, tenant, "pack:" + verified["pack_id"], verified["pack_id"], "import")
    return {"ok": True, **verified, "target_tenant": tenant, "inserted": inserted, "duplicates": len(records) - inserted}


def search_memories(store: Store, tenant: str, query: str, limit: int = 20) -> dict[str, Any]:
    validate_tenant(tenant)
    query = query.strip()
    if not query:
        raise ACLError("query must not be empty")
    if limit < 1 or limit > 100:
        raise ACLError("limit must be between 1 and 100")
    con = store.connect()
    try:
        rows = con.execute(
            """SELECT * FROM memory
               WHERE tenant_id=? AND instr(lower(title||' '||source_path||' '||text),lower(?))>0
               ORDER BY created_at DESC, memory_id LIMIT ?""",
            (tenant, query, limit),
        ).fetchall()
        items = []
        for row in rows:
            record = _row_record(row)
            text = record["text"]
            position = text.lower().find(query.lower())
            start = max(0, position - 120) if position >= 0 else 0
            excerpt = text[start:start + 480].replace("\r", " ").replace("\n", " ")
            items.append({
                "memory_id": record["memory_id"], "source": record["source"],
                "source_path": record["source_path"], "source_sha256": record["source_sha256"],
                "title": record["title"], "tags": record["tags"], "excerpt": excerpt,
            })
        return {"ok": True, "tenant": tenant, "query": query, "returned": len(items), "items": items}
    finally:
        con.close()


def list_memories(store: Store, tenant: str, limit: int = 50) -> dict[str, Any]:
    validate_tenant(tenant)
    if limit < 1 or limit > 1000:
        raise ACLError("limit must be between 1 and 1000")
    records = store.records(tenant)
    return {
        "ok": True, "tenant": tenant, "total": len(records), "returned": min(limit, len(records)),
        "items": [{key: record[key] for key in ("memory_id", "source", "source_path", "source_sha256", "kind", "title", "tags", "created_at")} for record in records[:limit]],
    }


def _blob_path(root: Path, digest: str) -> Path:
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ACLError("invalid blob digest")
    return root / "objects" / digest[:2] / digest


def _valid_blob(root: Path, digest: str, size: int | None = None) -> bool:
    path = _blob_path(root, digest)
    try:
        return path.is_file() and sha256_file(path) == digest and (size is None or path.stat().st_size == size)
    except OSError:
        return False


def _copy_object(source_root: Path, target_root: Path, digest: str, size: int) -> bool:
    target = _blob_path(target_root, digest)
    if _valid_blob(target_root, digest, size):
        return False
    source = _blob_path(source_root, digest)
    if not _valid_blob(source_root, digest, size):
        raise ACLError(f"both replicas missing or corrupt: {digest}")
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    try:
        target.chmod(0o600)
    except OSError:
        pass
    if not _valid_blob(target_root, digest, size):
        raise ACLError(f"replica copy verification failed: {digest}")
    return True


def create_snapshot(store: Store, source_root: Path | str, label: str, tenant: str = "local", max_file_mb: int = 25) -> dict[str, Any]:
    validate_tenant(tenant)
    root = Path(source_root).expanduser().resolve()
    if not root.is_dir():
        raise ACLError("snapshot source must be a directory")
    if root.name.lower() in EXCLUDED_DIR_NAMES:
        raise ACLError("snapshot source is an excluded credential or configuration directory")
    if root.is_relative_to(store.root):
        raise ACLError("snapshot source must not be inside the state root")
    if max_file_mb < 1 or max_file_mb > 1024:
        raise ACLError("max-file-mb must be between 1 and 1024")
    files: list[dict[str, Any]] = []
    skipped_sensitive = 0
    skipped_large = 0
    total = 0
    for path in _walk_files(root, extensions_only=False, exclude_roots=(store.root,)):
        relative = path.relative_to(root).as_posix()
        if is_sensitive_name(path.name):
            skipped_sensitive += 1
            continue
        try:
            safe_source_path(relative)
        except ACLError:
            skipped_sensitive += 1
            continue
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size > max_file_mb * 1024 * 1024:
            skipped_large += 1
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if has_sensitive_payload(data):
            skipped_sensitive += 1
            continue
        digest = sha256_bytes(data)
        # Copy into A first; then mirror and independently verify B.
        target = _blob_path(store.vault_root, digest)
        if not _valid_blob(store.vault_root, digest, size):
            target.parent.mkdir(parents=True, exist_ok=True)
            atomic_write(target, data)
        _copy_object(store.vault_root, store.replica_root, digest, size)
        files.append({"path": relative, "sha256": digest, "size": size})
        total += size
    files.sort(key=lambda item: item["path"])
    snapshot_material = {
        "tenant_id": tenant,
        "label": redact_text(label)[0][:200],
        "source_root": redact_text(root.name)[0][:120],
        "files": files,
    }
    snapshot_id = sha256_bytes(canonical_bytes(snapshot_material))
    manifest = {**snapshot_material, "snapshot_version": 1, "snapshot_id": snapshot_id, "file_count": len(files), "total_bytes": total, "created_at": utc_now()}
    manifest_bytes = canonical_bytes(manifest) + b"\n"
    manifest_name = snapshot_id + ".json"
    atomic_write(store.vault_root / "manifests" / manifest_name, manifest_bytes)
    atomic_write(store.replica_root / "manifests" / manifest_name, manifest_bytes)
    con = store.connect()
    try:
        con.execute("BEGIN IMMEDIATE")
        existing = con.execute("SELECT status FROM snapshots WHERE snapshot_id=?", (snapshot_id,)).fetchone()
        if existing:
            con.rollback()
            return {"ok": True, "snapshot_id": snapshot_id, "duplicate": True, "file_count": len(files), "total_bytes": total, "skipped_sensitive": skipped_sensitive, "skipped_large": skipped_large}
        con.execute(
            "INSERT INTO snapshots(snapshot_id,tenant_id,label,source_root,created_at,file_count,total_bytes,status) VALUES(?,?,?,?,?,?,?,?)",
            (snapshot_id, manifest["tenant_id"], manifest["label"], manifest["source_root"], manifest["created_at"], len(files), total, "complete"),
        )
        con.executemany(
            "INSERT INTO snapshot_files(snapshot_id,path,sha256,size) VALUES(?,?,?,?)",
            [(snapshot_id, item["path"], item["sha256"], item["size"]) for item in files],
        )
        store.audit(con, "vault_snapshot", tenant, {"snapshot_id": snapshot_id, "file_count": len(files), "total_bytes": total})
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()
    return {"ok": True, "snapshot_id": snapshot_id, "duplicate": False, "file_count": len(files), "total_bytes": total, "skipped_sensitive": skipped_sensitive, "skipped_large": skipped_large}


def _validate_snapshot_id(snapshot_id: Any) -> str:
    if not isinstance(snapshot_id, str) or not re.fullmatch(r"[0-9a-f]{64}", snapshot_id):
        raise ACLError("invalid snapshot ID")
    return snapshot_id


def _validate_manifest(manifest: Any, snapshot_id: str) -> dict[str, Any]:
    _validate_snapshot_id(snapshot_id)
    required = {"tenant_id", "label", "source_root", "files", "snapshot_version", "snapshot_id", "file_count", "total_bytes", "created_at"}
    if not isinstance(manifest, dict) or set(manifest) != required:
        raise ACLError("snapshot manifest has missing or unexpected fields")
    if not isinstance(manifest["tenant_id"], str):
        raise ACLError("invalid snapshot tenant")
    validate_tenant(manifest["tenant_id"])
    if type(manifest["snapshot_version"]) is not int or manifest["snapshot_version"] != 1 or manifest["snapshot_id"] != snapshot_id:
        raise ACLError("invalid snapshot manifest version or ID")
    if not isinstance(manifest["label"], str) or not manifest["label"] or len(manifest["label"]) > 200:
        raise ACLError("invalid snapshot label")
    if not isinstance(manifest["source_root"], str) or not manifest["source_root"] or len(manifest["source_root"]) > 120:
        raise ACLError("invalid snapshot source root")
    validate_timestamp(manifest["created_at"], "snapshot timestamp")
    if redact_metadata({key: manifest[key] for key in ("label", "source_root")}) != {key: manifest[key] for key in ("label", "source_root")}:
        raise ACLError("snapshot metadata contains unsanitized sensitive content")
    if not isinstance(manifest["files"], list):
        raise ACLError("invalid snapshot file list")
    material = {key: manifest[key] for key in ("tenant_id", "label", "source_root", "files")}
    if sha256_bytes(canonical_bytes(material)) != snapshot_id:
        raise ACLError("snapshot ID does not match manifest")
    for item in manifest["files"]:
        if not isinstance(item, dict) or set(item) != {"path", "sha256", "size"}:
            raise ACLError("invalid snapshot file entry")
        safe_source_path(item["path"])
        if not isinstance(item["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"]):
            raise ACLError("invalid snapshot file digest")
        if type(item["size"]) is not int or item["size"] < 0:
            raise ACLError("invalid snapshot file size")
    if type(manifest["file_count"]) is not int or type(manifest["total_bytes"]) is not int:
        raise ACLError("invalid snapshot totals")
    if manifest["file_count"] != len(manifest["files"]) or manifest["total_bytes"] != sum(item["size"] for item in manifest["files"]):
        raise ACLError("snapshot totals mismatch")
    previous = ""
    for item in manifest["files"]:
        relative = safe_source_path(item["path"])
        if relative <= previous:
            raise ACLError("snapshot paths are not uniquely sorted")
        previous = relative
    return manifest


def _parse_manifest(path: Path, snapshot_id: str) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ACLError(f"invalid snapshot manifest: {exc}") from exc
    return _validate_manifest(json_loads_strict(text), snapshot_id)


def _read_manifest(store: Store, snapshot_id: str) -> dict[str, Any]:
    _validate_snapshot_id(snapshot_id)
    path = store.vault_root / "manifests" / (snapshot_id + ".json")
    if not path.is_file():
        raise ACLError(f"snapshot manifest not found: {snapshot_id}")
    return _parse_manifest(path, snapshot_id)


def restore_snapshot(store: Store, snapshot_id: str, target_root: Path | str, tenant: str | None = None) -> dict[str, Any]:
    manifest = _read_manifest(store, snapshot_id)
    if tenant is not None:
        validate_tenant(tenant)
        if tenant != manifest["tenant_id"]:
            raise ACLError("snapshot belongs to a different tenant")
    for item in manifest["files"]:
        for root in (store.vault_root, store.replica_root):
            if not _valid_blob(root, item["sha256"], item["size"]):
                raise ACLError(f"replica verification failed; run doctor --repair: {item['sha256']}")
    target = Path(target_root).expanduser().resolve()
    if target.exists() and (not target.is_dir() or any(target.iterdir())):
        raise ACLError("restore target must not exist or must be an empty directory")
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.parent / ("." + target.name + ".restore-" + uuid.uuid4().hex)
    try:
        temporary.mkdir(mode=0o700)
        for item in manifest["files"]:
            relative = safe_relative(item["path"])
            destination = temporary.joinpath(*PurePosixPath(relative).parts)
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(_blob_path(store.vault_root, item["sha256"]), destination)
            if sha256_file(destination) != item["sha256"]:
                raise ACLError(f"restored file hash mismatch: {relative}")
        if target.exists():
            target.rmdir()
        os.replace(temporary, target)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary, ignore_errors=True)
    con = store.connect()
    try:
        store.audit(con, "vault_restore", manifest["tenant_id"], {"snapshot_id": snapshot_id, "file_count": manifest["file_count"], "target": str(target)})
        con.commit()
    finally:
        con.close()
    return {"ok": True, "snapshot_id": snapshot_id, "tenant_id": manifest["tenant_id"], "target": str(target), "file_count": manifest["file_count"], "total_bytes": manifest["total_bytes"]}


def list_snapshots(store: Store, tenant: str) -> dict[str, Any]:
    validate_tenant(tenant)
    con = store.connect()
    try:
        rows = con.execute("SELECT * FROM snapshots WHERE tenant_id=? ORDER BY created_at DESC", (tenant,)).fetchall()
        return {"ok": True, "tenant": tenant, "items": [dict(row) for row in rows]}
    finally:
        con.close()


def doctor(store: Store, repair: bool = False) -> dict[str, Any]:
    if repair and store.read_only:
        raise ACLError("cannot repair a read-only store")
    errors: list[str] = []
    repairs: list[str] = []
    checks: list[dict[str, Any]] = []
    con = store.connect()
    try:
        integrity = con.execute("PRAGMA quick_check").fetchone()[0]
        checks.append({"name": "sqlite_quick_check", "ok": integrity == "ok", "detail": integrity})
        if integrity != "ok":
            errors.append("sqlite quick_check: " + str(integrity))
        schema = con.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
        if not schema or int(schema[0]) != SCHEMA_VERSION:
            errors.append("schema version missing or unsupported")
        rows = con.execute("SELECT * FROM memory").fetchall()
        bad_memory = 0
        for row in rows:
            try:
                verify_record(_row_record(row))
            except ACLError:
                bad_memory += 1
        checks.append({"name": "memory_provenance", "ok": bad_memory == 0, "records": len(rows), "invalid": bad_memory})
        if bad_memory:
            errors.append(f"{bad_memory} invalid memory records")
        snapshots = con.execute("SELECT * FROM snapshots WHERE status='complete'").fetchall()
        bad_snapshots = 0
        for row in snapshots:
            snapshot_id = row["snapshot_id"]
            try:
                _validate_snapshot_id(snapshot_id)
                replica_manifest = store.replica_root / "manifests" / (snapshot_id + ".json")
                primary_manifest = store.vault_root / "manifests" / (snapshot_id + ".json")
                try:
                    primary_bytes = primary_manifest.read_bytes()
                    manifest = _validate_manifest(json_loads_strict(primary_bytes.decode("utf-8")), snapshot_id)
                except (ACLError, OSError, json.JSONDecodeError) as primary_error:
                    if not repair:
                        raise primary_error
                    replica_bytes = replica_manifest.read_bytes()
                    manifest = _validate_manifest(json_loads_strict(replica_bytes.decode("utf-8")), snapshot_id)
                    atomic_write(primary_manifest, replica_bytes)
                    primary_bytes = replica_bytes
                    repairs.append(f"manifest:{snapshot_id}:primary")
                replica_bytes = replica_manifest.read_bytes() if replica_manifest.is_file() else None
                if replica_bytes is None or replica_bytes != primary_bytes:
                    if not repair:
                        raise ACLError("replica manifest missing or differs")
                    atomic_write(replica_manifest, primary_bytes)
                    repairs.append(f"manifest:{snapshot_id}:replica")
                expected_files = [(item["path"], item["sha256"], item["size"]) for item in manifest["files"]]
                actual_files = [tuple(item) for item in con.execute("SELECT path,sha256,size FROM snapshot_files WHERE snapshot_id=? ORDER BY path", (snapshot_id,)).fetchall()]
                metadata = (row["tenant_id"], row["label"], row["source_root"], row["file_count"], row["total_bytes"])
                expected_metadata = (manifest["tenant_id"], manifest["label"], manifest["source_root"], manifest["file_count"], manifest["total_bytes"])
                if metadata != expected_metadata or actual_files != expected_files:
                    raise ACLError("database snapshot metadata differs from manifest")
                for item in manifest["files"]:
                    a = _valid_blob(store.vault_root, item["sha256"], item["size"])
                    b = _valid_blob(store.replica_root, item["sha256"], item["size"])
                    if not a or not b:
                        if repair:
                            if a:
                                _copy_object(store.vault_root, store.replica_root, item["sha256"], item["size"])
                            elif b:
                                _copy_object(store.replica_root, store.vault_root, item["sha256"], item["size"])
                            else:
                                raise ACLError("both object replicas invalid")
                            repairs.append(f"object:{snapshot_id}:{item['sha256']}")
                        else:
                            raise ACLError("object replica missing or corrupt")
            except (ACLError, OSError, ValueError, TypeError, KeyError) as exc:
                bad_snapshots += 1
                errors.append(f"snapshot {snapshot_id}: {exc}")
        checks.append({"name": "vault_replicas", "ok": bad_snapshots == 0, "snapshots": len(snapshots), "invalid": bad_snapshots})
        for pack in sorted(store.packs_root.iterdir()) if store.packs_root.is_dir() else []:
            if not pack.is_dir() or not (pack / "manifest.json").is_file():
                continue
            try:
                verify_pack(pack)
            except ACLError as exc:
                errors.append(f"pack {pack.name}: {exc}")
        checks.append({"name": "audit_rows", "ok": True, "count": con.execute("SELECT COUNT(*) FROM audit").fetchone()[0]})
    finally:
        con.close()
    result = {"ok": not errors, "checks": checks, "repairs": repairs, "errors": errors}
    if repair:
        con = store.connect()
        try:
            store.audit(con, "doctor_repair", None, {"ok": result["ok"], "repair_count": len(repairs), "error_count": len(errors)})
            con.commit()
        finally:
            con.close()
    return result
