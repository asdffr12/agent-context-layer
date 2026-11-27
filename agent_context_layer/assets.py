"""Opt-in, read-only discovery for projects, skills, MCP configs, and datasets.

Nothing is scanned by default. Callers supply a JSON inventory file and,
optionally, a skills directory. Paths may contain ``~`` or environment variables.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .core import (
    EXCLUDED_DIRS,
    ACLError,
    atomic_write,
    canonical_bytes,
    json_loads_strict,
    redact_metadata,
    redact_text,
    safe_source_path,
    sha256_file,
    validate_timestamp,
)

# Compatibility constant: automatic client discovery is intentionally disabled.
MCP_CONFIG_CANDIDATES: list[tuple[str, str]] = []
EXCLUDED_DIR_NAMES = {name.lower() for name in EXCLUDED_DIRS}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _expand_path(value: Any) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise ACLError("inventory paths must be non-empty strings")
    return Path(os.path.expandvars(value)).expanduser()


def _clean_string(value: Any, field: str, limit: int = 200, required: bool = False) -> str:
    if not isinstance(value, str):
        raise ACLError(f"{field} must be a string")
    cleaned = redact_text(value)[0][:limit]
    if required and not cleaned:
        raise ACLError(f"{field} must not be empty")
    return cleaned


def _clean_string_list(value: Any, field: str, limit: int = 64) -> list[str]:
    if not isinstance(value, list) or len(value) > limit:
        raise ACLError(f"{field} must be a list of at most {limit} strings")
    return [_clean_string(item, field, 200, required=True) for item in value]


def _clean_path(value: Any) -> Path:
    expanded = _expand_path(value)
    path = expanded.resolve()
    rendered = str(path)
    if redact_text(rendered)[0] != rendered:
        raise ACLError("inventory path contains sensitive content")
    return path


def _assert_sanitized(value: Any, label: str) -> None:
    try:
        cleaned = redact_metadata(value)
    except ACLError as exc:
        raise ACLError(f"{label}: {exc}") from exc
    if cleaned != value:
        raise ACLError(f"{label} contains unsanitized sensitive content")


def _project_kind(path: Path) -> str:
    markers = (
        ("pyproject.toml", "python"), ("requirements.txt", "python"), ("package.json", "node"),
        ("Cargo.toml", "rust"), ("go.mod", "go"), ("Dockerfile", "container"),
        ("docker-compose.yml", "compose"), ("SKILL.md", "skill"),
    )
    return next((kind for name, kind in markers if (path / name).is_file()), "directory")


def _bounded_source_count(path: Path, cap: int = 5000) -> tuple[int, bool]:
    count = 0
    truncated = False
    for current, directories, files in os.walk(path, followlinks=False):
        current_path = Path(current)
        safe_directories = []
        for name in directories:
            candidate = current_path / name
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if name.lower() not in EXCLUDED_DIR_NAMES and not candidate.is_symlink() and resolved.is_relative_to(path):
                safe_directories.append(name)
        directories[:] = safe_directories
        for name in files:
            candidate = current_path / name
            try:
                resolved = candidate.resolve(strict=True)
            except OSError:
                continue
            if not candidate.is_symlink() and resolved.is_relative_to(path):
                count += 1
                if count >= cap:
                    return count, True
    return count, truncated


def scan_asset(seed: dict[str, Any]) -> dict[str, Any]:
    """Collect existence and entrypoint evidence using an allowlisted schema."""
    if not isinstance(seed, dict):
        raise ACLError("each asset must be an object")
    asset_id = _clean_string(seed.get("id"), "asset id", 120, required=True)
    path = _clean_path(seed.get("path"))
    raw_entrypoints = seed.get("entrypoints", [])
    if not isinstance(raw_entrypoints, list) or len(raw_entrypoints) > 64:
        raise ACLError(f"asset {asset_id}: entrypoints must be a list of at most 64 strings")
    entrypoints = [safe_source_path(item) for item in raw_entrypoints]
    result: dict[str, Any] = {"id": asset_id, "path": str(path), "entrypoints": entrypoints}
    for field in ("name", "category", "origin", "narrative", "evidence_notes"):
        if field in seed:
            result[field] = _clean_string(seed[field], f"asset {field}", 600 if field == "evidence_notes" else 200)
    for field in ("capabilities", "risk_flags"):
        if field in seed:
            result[field] = _clean_string_list(seed[field], f"asset {field}")
    present = path.exists()
    result.update({"present": present, "status": "missing"})
    if not present:
        result.update({"project_kind": "unknown", "entrypoint_evidence": [], "source_file_count": 0, "source_count_truncated": False, "git_repository": False, "has_tests": False, "last_modified": None})
        return result
    result["status"] = "present" if path.is_dir() else "present-file"
    if path.is_dir():
        result["project_kind"] = _project_kind(path)
        result["git_repository"] = (path / ".git").exists()
        result["has_tests"] = (path / "tests").is_dir() or (path / "test").is_dir() or any(path.glob("test_*.py")) or any(path.glob("*.test.*"))
        count, truncated = _bounded_source_count(path)
        result["source_file_count"] = count
        result["source_count_truncated"] = truncated
        evidence = []
        modified = []
        for name in entrypoints:
            candidate = path / name
            if candidate.is_symlink() or not candidate.is_file():
                continue
            try:
                resolved = candidate.resolve(strict=True)
                if not resolved.is_relative_to(path):
                    continue
                stat = resolved.stat()
                item = {"relative_path": name, "size": stat.st_size, "modified_at": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(timespec="seconds")}
                if stat.st_size <= 2 * 1024 * 1024:
                    item["sha256"] = sha256_file(resolved)
                evidence.append(item)
                modified.append(stat.st_mtime)
            except OSError:
                continue
        result["entrypoint_evidence"] = evidence
        result["last_modified"] = datetime.fromtimestamp(max(modified), timezone.utc).isoformat(timespec="seconds") if modified else None
    else:
        try:
            stat = path.stat()
            evidence = {"relative_path": path.name, "size": stat.st_size, "modified_at": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(timespec="seconds")}
            if stat.st_size <= 2 * 1024 * 1024:
                evidence["sha256"] = sha256_file(path)
        except OSError:
            result.update({"present": False, "status": "missing", "project_kind": "unknown", "entrypoint_evidence": [], "source_file_count": 0, "source_count_truncated": False, "git_repository": False, "has_tests": False, "last_modified": None})
            return result
        result.update({"project_kind": "file", "entrypoint_evidence": [evidence], "source_file_count": 1, "source_count_truncated": False, "git_repository": False, "has_tests": False, "last_modified": evidence["modified_at"]})
    _assert_sanitized(result, "asset catalog entry")
    return result


def discover_skills(root: Path | str | None = None) -> list[dict[str, Any]]:
    if root is None:
        return []
    try:
        base = _clean_path(str(root))
    except ACLError:
        return []
    if not base.is_dir():
        return []
    skills = []
    try:
        children = sorted(base.iterdir())
    except OSError:
        return []
    for path in children:
        manifest = path / "SKILL.md"
        if path.is_symlink() or not path.is_dir() or manifest.is_symlink() or not manifest.is_file():
            continue
        try:
            resolved_dir = _clean_path(str(path))
            resolved_manifest = manifest.resolve(strict=True)
            if not resolved_dir.is_relative_to(base) or not resolved_manifest.is_relative_to(base):
                continue
            if resolved_manifest.stat().st_size > 2 * 1024 * 1024:
                continue
            text = resolved_manifest.read_text(encoding="utf-8", errors="replace")[:12000]
        except (ACLError, OSError):
            continue
        name_match = re.search(r"(?m)^name:\s*['\"]?([^'\"\n]+)", text)
        description_match = re.search(r"(?m)^description:\s*['\"]?([^'\"\n]+)", text)
        item = {
            "id": _clean_string(path.name, "skill id", 120, required=True),
            "name": _clean_string(name_match.group(1).strip() if name_match else path.name, "skill name", 200, required=True),
            "description": _clean_string(description_match.group(1).strip() if description_match else "", "skill description", 600),
            "path": str(resolved_dir),
            "manifest": str(resolved_manifest),
            "manifest_sha256": sha256_file(resolved_manifest),
        }
        _assert_sanitized(item, "skill catalog entry")
        skills.append(item)
    return skills


def _server_summary(name: str, config: Any) -> dict[str, Any]:
    item: dict[str, Any] = {"name": _clean_string(name, "MCP server name", 120, required=True)}
    if isinstance(config, dict):
        command = config.get("command")
        if isinstance(command, str):
            item["command"] = _clean_string(command, "MCP command", 500)
        args = config.get("args")
        item["arg_count"] = len(args) if isinstance(args, list) else 0
        item["has_environment"] = bool(config.get("env"))
        item["has_headers"] = bool(config.get("headers"))
        transport = config.get("type") or config.get("transport")
        item["transport"] = _clean_string(transport, "MCP transport", 80) if isinstance(transport, str) else ("stdio" if command else "unknown")
    return item


def discover_mcp_configs(candidates: list[tuple[str, str]] | list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Inspect explicitly supplied config files; never return env/header/argument values."""
    normalized: list[tuple[str, str]] = []
    for candidate in candidates or []:
        if isinstance(candidate, dict):
            pair = (candidate.get("client"), candidate.get("path"))
        elif isinstance(candidate, (list, tuple)) and len(candidate) == 2:
            pair = (candidate[0], candidate[1])
        else:
            raise ACLError("MCP config candidates must be [client, path] pairs or objects")
        if not all(isinstance(value, str) for value in pair):
            raise ACLError("MCP config candidates require client and path strings")
        normalized.append((pair[0], pair[1]))
    results = []
    for client, raw_path in normalized:
        clean_client = _clean_string(client, "MCP config client", 120, required=True)
        path = _clean_path(raw_path)
        if not path.is_file():
            continue
        item: dict[str, Any] = {"client": clean_client, "path": str(path), "format": "toml" if path.suffix == ".toml" else "json", "configured_servers": []}
        try:
            if path.stat().st_size > 2 * 1024 * 1024:
                raise ACLError("MCP config exceeds 2 MiB")
            text = path.read_text(encoding="utf-8")
            if path.suffix == ".toml":
                try:
                    import tomllib
                    data = tomllib.loads(text)
                except ImportError:
                    item["parse_error"] = "tomllib unavailable"
                    item["server_count"] = 0
                    _assert_sanitized(item, "MCP catalog entry")
                    results.append(item)
                    continue
                servers = data.get("mcp_servers", {})
            else:
                data = json_loads_strict(text)
                if not isinstance(data, dict):
                    raise ACLError("MCP config root must be an object")
                servers = data.get("mcpServers") or data.get("mcp_servers") or {}
                if not servers and isinstance(data.get("mcp"), dict):
                    servers = data["mcp"].get("servers", {})
            if isinstance(servers, dict):
                item["configured_servers"] = [_server_summary(str(name), config) for name, config in sorted(servers.items())]
            item["server_count"] = len(item["configured_servers"])
        except (ACLError, OSError, UnicodeError, ValueError, TypeError) as exc:
            item["parse_error"] = type(exc).__name__
        _assert_sanitized(item, "MCP catalog entry")
        results.append(item)
    return results


def scan_data_source(seed: dict[str, Any]) -> dict[str, Any]:
    """Register a dataset location without opening, copying, or modifying it."""
    if not isinstance(seed, dict):
        raise ACLError("each data source must be an object")
    source_id = _clean_string(seed.get("id"), "data source id", 120, required=True)
    path = _clean_path(seed.get("path"))
    result: dict[str, Any] = {"id": source_id, "path": str(path), "present": path.is_file(), "content_hashed": False}
    for field in ("name", "kind", "access"):
        if field in seed:
            result[field] = _clean_string(seed[field], f"data source {field}", 200)
    if "write" in seed:
        if not isinstance(seed["write"], bool):
            raise ACLError("data source write must be a boolean")
        result["write"] = seed["write"]
    if result["present"] and seed.get("access") == "local":
        try:
            stat = path.stat()
            result.update({"size": stat.st_size, "modified_at": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(timespec="seconds")})
        except OSError:
            result["present"] = False
    _assert_sanitized(result, "data source catalog entry")
    return result


def _qoder_inventory(value: Any) -> list[dict[str, Any]]:
    """Allowlist scalar status fields from an explicitly injected app inventory."""
    if value is None:
        return []
    servers = value.get("servers") if isinstance(value, dict) else value
    if not isinstance(servers, list):
        raise ACLError("app inventory must contain a servers list")
    result = []
    allowed = ("serverName", "displayName", "sourceEntryKey", "sourceKind", "scopeKind", "transportKind", "status")
    auth_kinds = {"none", "oauth", "oauth2", "api-key", "api_key", "token", "basic", "headers", "environment", "unknown"}
    for server in servers[:100]:
        if not isinstance(server, dict) or not isinstance(server.get("serverName"), str) or not server["serverName"]:
            continue
        item: dict[str, Any] = {}
        for key in allowed:
            value = server.get(key)
            if isinstance(value, str):
                item[key] = _clean_string(value, f"app inventory {key}", 200, required=key == "serverName")
        if "enabled" in server and not isinstance(server["enabled"], bool):
            raise ACLError("app inventory enabled must be a boolean")
        authentication = server.get("authentication")
        if isinstance(authentication, dict):
            authentication = authentication.get("type") or authentication.get("kind")
        if isinstance(authentication, str) and authentication.lower() in auth_kinds:
            item["authentication_kind"] = authentication.lower()
        item["enabled"] = bool(server.get("enabled", False))
        result.append(item)
    return result


def _inventory_spec(path: Path | str | None) -> tuple[list[dict[str, Any]], list[tuple[str, str]], list[dict[str, Any]]]:
    if path is None:
        return [], [], []
    try:
        spec_path = Path(path).expanduser()
        if spec_path.stat().st_size > 2 * 1024 * 1024:
            raise ACLError("inventory spec exceeds 2 MiB")
        spec = json_loads_strict(spec_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise ACLError(f"cannot read inventory spec: {exc}") from exc
    if not isinstance(spec, dict):
        raise ACLError("inventory spec must be a JSON object")
    assets = spec.get("assets", [])
    data_sources = spec.get("data_sources", [])
    configs = spec.get("mcp_configs", [])
    if not isinstance(assets, list) or not all(isinstance(item, dict) for item in assets):
        raise ACLError("inventory assets must be a list of objects")
    if not isinstance(data_sources, list) or not all(isinstance(item, dict) for item in data_sources):
        raise ACLError("inventory data_sources must be a list of objects")
    if not isinstance(configs, list):
        raise ACLError("inventory mcp_configs must be a list")
    identifiers = [item.get("id") for item in assets]
    if any(not isinstance(item, str) or not item for item in identifiers) or len(set(identifiers)) != len(identifiers):
        raise ACLError("asset ids must be non-empty and unique")
    data_identifiers = [item.get("id") for item in data_sources]
    if any(not isinstance(item, str) or not item for item in data_identifiers) or len(set(data_identifiers)) != len(data_identifiers):
        raise ACLError("data source ids must be non-empty and unique")
    normalized: list[tuple[str, str]] = []
    for item in configs:
        if isinstance(item, dict) and isinstance(item.get("client"), str) and isinstance(item.get("path"), str):
            normalized.append((item["client"], item["path"]))
        elif isinstance(item, list) and len(item) == 2 and all(isinstance(value, str) for value in item):
            normalized.append((item[0], item[1]))
        else:
            raise ACLError("each MCP config requires client and path strings")
    return assets, normalized, data_sources


def _catalog_summary(assets: list[dict[str, Any]], skills: list[dict[str, Any]], mcp_configs: list[dict[str, Any]], qoder_app: list[dict[str, Any]], data_sources: list[dict[str, Any]]) -> dict[str, int]:
    return {
        "seed_assets": len(assets),
        "present_assets": sum(asset["present"] for asset in assets),
        "missing_assets": sum(not asset["present"] for asset in assets),
        "core_present": sum(asset["present"] and asset.get("narrative") == "core" for asset in assets),
        "skills": len(skills),
        "mcp_config_files": len(mcp_configs),
        "configured_mcp_servers": sum(item["server_count"] for item in mcp_configs),
        "qoder_app_servers": len(qoder_app),
        "data_sources": len(data_sources),
        "data_sources_present": sum(item["present"] for item in data_sources),
        "assets_with_risk_flags": sum(bool(asset.get("risk_flags")) for asset in assets),
    }


def build_catalog(
    output: Path | str,
    skills_root: Path | str | None = None,
    qoder_inventory: Any = None,
    spec_path: Path | str | None = None,
) -> dict[str, Any]:
    asset_specs, config_paths, data_specs = _inventory_spec(spec_path)
    assets = [scan_asset(seed) for seed in asset_specs]
    skills = discover_skills(skills_root)
    mcp_configs = discover_mcp_configs(config_paths)
    qoder_app = _qoder_inventory(qoder_inventory)
    data_sources = [scan_data_source(seed) for seed in data_specs]
    for label, items in (("asset", assets), ("skill", skills), ("data source", data_sources)):
        identifiers = [item["id"] for item in items]
        if len(set(identifiers)) != len(identifiers):
            raise ACLError(f"{label} ids must be unique after sanitization")
    catalog = {
        "catalog_version": 1,
        "generated_at": _now(),
        "scope": "explicitly registered projects, skills, MCP configurations, automation entrypoints, and read-only evidence datasets",
        "assets": assets,
        "skills": skills,
        "mcp_configs": mcp_configs,
        "app_inventories": [{"client": "qoder-app", "observation_source": "injected-inventory", "servers": qoder_app}] if qoder_inventory is not None else [],
        "data_sources": data_sources,
        "summary": _catalog_summary(assets, skills, mcp_configs, qoder_app, data_sources),
    }
    _assert_sanitized(catalog, "asset catalog")
    validate_catalog(catalog)
    target = Path(output)
    body = canonical_bytes(catalog) + b"\n"
    atomic_write(target, body)
    manifest = {"catalog_version": 1, "generated_at": catalog["generated_at"], "catalog_sha256": hashlib.sha256(body).hexdigest(), "summary": catalog["summary"]}
    atomic_write(target.with_suffix(".manifest.json"), canonical_bytes(manifest) + b"\n")
    return catalog


CATALOG_KEYS = {"catalog_version", "generated_at", "scope", "assets", "skills", "mcp_configs", "app_inventories", "data_sources", "summary"}
SUMMARY_KEYS = {"seed_assets", "present_assets", "missing_assets", "core_present", "skills", "mcp_config_files", "configured_mcp_servers", "qoder_app_servers", "data_sources", "data_sources_present", "assets_with_risk_flags"}


def _object_shape(value: Any, label: str, required: set[str], optional: set[str] | None = None) -> dict[str, Any]:
    if not isinstance(value, dict) or not required.issubset(value) or not set(value).issubset(required | (optional or set())):
        raise ACLError(f"{label} has missing or unexpected fields")
    return value


def _nonnegative_int(value: Any, label: str) -> None:
    if type(value) is not int or value < 0:
        raise ACLError(f"{label} must be a non-negative integer")


def validate_catalog(catalog: Any) -> None:
    _object_shape(catalog, "asset catalog", CATALOG_KEYS)
    if type(catalog["catalog_version"]) is not int or catalog["catalog_version"] != 1:
        raise ACLError("unsupported asset catalog version")
    validate_timestamp(catalog["generated_at"], "catalog timestamp")
    if not isinstance(catalog["scope"], str) or not catalog["scope"] or len(catalog["scope"]) > 500:
        raise ACLError("invalid catalog scope")
    for field in ("assets", "skills", "mcp_configs", "app_inventories", "data_sources"):
        if not isinstance(catalog[field], list) or any(not isinstance(item, dict) for item in catalog[field]):
            raise ACLError(f"catalog {field} must be a list of objects")
    for asset in catalog["assets"]:
        required = {"id", "path", "entrypoints", "present", "status", "project_kind", "entrypoint_evidence", "source_file_count", "source_count_truncated", "git_repository", "has_tests", "last_modified"}
        optional = {"name", "category", "origin", "narrative", "capabilities", "risk_flags", "evidence_notes"}
        _object_shape(asset, "catalog asset", required, optional)
        for field in ("id", "path", "status", "project_kind"):
            if not isinstance(asset[field], str) or not asset[field]:
                raise ACLError(f"invalid catalog asset {field}")
        for field in ("name", "category", "origin", "narrative", "evidence_notes"):
            if field in asset and not isinstance(asset[field], str):
                raise ACLError(f"invalid catalog asset {field}")
        for field in ("capabilities", "risk_flags"):
            if field in asset and (not isinstance(asset[field], list) or any(not isinstance(item, str) for item in asset[field])):
                raise ACLError(f"invalid catalog asset {field}")
        if not isinstance(asset["entrypoints"], list) or any(not isinstance(item, str) for item in asset["entrypoints"]):
            raise ACLError("invalid catalog asset entrypoints")
        for entrypoint in asset["entrypoints"]:
            safe_source_path(entrypoint)
        for field in ("present", "source_count_truncated", "git_repository", "has_tests"):
            if not isinstance(asset[field], bool):
                raise ACLError(f"invalid catalog asset {field}")
        if asset["status"] not in {"missing", "present", "present-file"}:
            raise ACLError("invalid catalog asset status")
        _nonnegative_int(asset["source_file_count"], "catalog asset source count")
        if asset["last_modified"] is not None:
            validate_timestamp(asset["last_modified"], "asset modification timestamp")
        if not isinstance(asset["entrypoint_evidence"], list):
            raise ACLError("invalid catalog entrypoint evidence")
        for evidence in asset["entrypoint_evidence"]:
            _object_shape(evidence, "entrypoint evidence", {"relative_path", "size", "modified_at"}, {"sha256"})
            safe_source_path(evidence["relative_path"])
            _nonnegative_int(evidence["size"], "entrypoint size")
            validate_timestamp(evidence["modified_at"], "entrypoint modification timestamp")
            if "sha256" in evidence and (not isinstance(evidence["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", evidence["sha256"])):
                raise ACLError("invalid entrypoint hash")
    for skill in catalog["skills"]:
        _object_shape(skill, "catalog skill", {"id", "name", "description", "path", "manifest", "manifest_sha256"})
        if any(not isinstance(skill[field], str) for field in skill) or not skill["id"] or not skill["name"]:
            raise ACLError("invalid catalog skill metadata")
        if not re.fullmatch(r"[0-9a-f]{64}", skill["manifest_sha256"]):
            raise ACLError("invalid skill manifest hash")
    for config in catalog["mcp_configs"]:
        _object_shape(config, "catalog MCP config", {"client", "path", "format", "configured_servers", "server_count"}, {"parse_error"})
        if not isinstance(config["client"], str) or not config["client"] or not isinstance(config["path"], str) or config["format"] not in {"json", "toml"}:
            raise ACLError("invalid catalog MCP config metadata")
        if "parse_error" in config and not isinstance(config["parse_error"], str):
            raise ACLError("invalid MCP parse error")
        if not isinstance(config["configured_servers"], list):
            raise ACLError("invalid MCP server list")
        _nonnegative_int(config["server_count"], "MCP server count")
        if config["server_count"] != len(config["configured_servers"]):
            raise ACLError("MCP server count mismatch")
        for server in config["configured_servers"]:
            _object_shape(server, "MCP server summary", {"name"}, {"command", "arg_count", "has_environment", "has_headers", "transport"})
            if not isinstance(server["name"], str) or not server["name"]:
                raise ACLError("invalid MCP server name")
            for field in ("command", "transport"):
                if field in server and not isinstance(server[field], str):
                    raise ACLError(f"invalid MCP server {field}")
            if "arg_count" in server:
                _nonnegative_int(server["arg_count"], "MCP argument count")
            for field in ("has_environment", "has_headers"):
                if field in server and not isinstance(server[field], bool):
                    raise ACLError(f"invalid MCP server {field}")
    for inventory in catalog["app_inventories"]:
        _object_shape(inventory, "app inventory", {"client", "observation_source", "servers"})
        if not isinstance(inventory["client"], str) or not isinstance(inventory["observation_source"], str) or not isinstance(inventory["servers"], list):
            raise ACLError("invalid app inventory")
        for server in inventory["servers"]:
            allowed = {"serverName", "displayName", "sourceEntryKey", "sourceKind", "scopeKind", "transportKind", "authentication_kind", "status", "enabled"}
            _object_shape(server, "app inventory server", {"serverName"}, allowed - {"serverName"})
            if not isinstance(server["serverName"], str) or not server["serverName"]:
                raise ACLError("invalid app server name")
            if "enabled" in server and not isinstance(server["enabled"], bool):
                raise ACLError("invalid app server enabled state")
            for key, value in server.items():
                if key != "enabled" and not isinstance(value, str):
                    raise ACLError("invalid app server metadata")
    for source in catalog["data_sources"]:
        _object_shape(source, "catalog data source", {"id", "path", "present", "content_hashed"}, {"name", "kind", "access", "write", "size", "modified_at"})
        if not isinstance(source["id"], str) or not source["id"] or not isinstance(source["path"], str) or not isinstance(source["present"], bool) or source["content_hashed"] is not False:
            raise ACLError("invalid catalog data source")
        for field in ("name", "kind", "access"):
            if field in source and not isinstance(source[field], str):
                raise ACLError(f"invalid data source {field}")
        if "write" in source and not isinstance(source["write"], bool):
            raise ACLError("invalid data source write flag")
        if "size" in source:
            _nonnegative_int(source["size"], "data source size")
        if "modified_at" in source:
            validate_timestamp(source["modified_at"], "data source modification timestamp")
    summary = catalog["summary"]
    _object_shape(summary, "catalog summary", SUMMARY_KEYS)
    for value in summary.values():
        _nonnegative_int(value, "catalog summary count")
    qoder_app = catalog["app_inventories"][0]["servers"] if catalog["app_inventories"] else []
    expected = _catalog_summary(catalog["assets"], catalog["skills"], catalog["mcp_configs"], qoder_app, catalog["data_sources"])
    if summary != expected:
        raise ACLError("catalog summary does not match catalog contents")
    _assert_sanitized(catalog, "asset catalog")


def load_catalog(path: Path | str) -> tuple[dict[str, Any], dict[str, Any]]:
    catalog_path = Path(path)
    manifest_path = catalog_path.with_suffix(".manifest.json")
    try:
        if catalog_path.stat().st_size > 64 * 1024 * 1024 or manifest_path.stat().st_size > 1024 * 1024:
            raise ACLError("asset catalog or manifest is too large")
        body = catalog_path.read_bytes()
        manifest = json_loads_strict(manifest_path.read_text(encoding="utf-8"))
        catalog = json_loads_strict(body.decode("utf-8"))
    except (OSError, UnicodeError) as exc:
        raise ACLError(f"cannot read asset catalog: {exc}") from exc
    _object_shape(manifest, "catalog manifest", {"catalog_version", "generated_at", "catalog_sha256", "summary"})
    if type(manifest["catalog_version"]) is not int or manifest["catalog_version"] != 1:
        raise ACLError("unsupported catalog manifest version")
    validate_timestamp(manifest["generated_at"], "catalog manifest timestamp")
    if not isinstance(manifest["catalog_sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", manifest["catalog_sha256"]):
        raise ACLError("invalid catalog manifest hash")
    if hashlib.sha256(body).hexdigest() != manifest["catalog_sha256"]:
        raise ACLError("asset catalog hash mismatch")
    validate_catalog(catalog)
    if manifest["generated_at"] != catalog["generated_at"] or manifest["summary"] != catalog["summary"]:
        raise ACLError("catalog manifest metadata mismatch")
    _assert_sanitized(manifest, "catalog manifest")
    return catalog, manifest


def search_assets(catalog: dict[str, Any], query: str = "", category: str = "", narrative: str = "", limit: int = 30) -> dict[str, Any]:
    if limit < 1 or limit > 200:
        raise ACLError("limit must be between 1 and 200")
    needle = query.strip().lower()
    matches = []
    for asset in catalog["assets"]:
        if category and asset.get("category") != category:
            continue
        if narrative and asset.get("narrative") != narrative:
            continue
        haystack = " ".join(str(asset.get(key, "")) for key in ("id", "name", "category", "origin", "narrative", "capabilities", "path")).lower()
        if needle and needle not in haystack:
            continue
        matches.append({key: asset.get(key) for key in ("id", "name", "category", "origin", "narrative", "path", "present", "status", "project_kind", "capabilities", "has_tests", "git_repository", "last_modified", "risk_flags", "evidence_notes")})
    return {"ok": True, "query": query, "total": len(matches), "items": matches[:limit]}


def asset_detail(catalog: dict[str, Any], asset_id: str) -> dict[str, Any]:
    asset = next((item for item in catalog["assets"] if item.get("id") == asset_id), None)
    if asset is None:
        raise ACLError(f"unknown asset: {asset_id}")
    return {"ok": True, "asset": asset}
