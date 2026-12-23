#!/usr/bin/env python3
"""Validate PocketSec tool manifests, index.json, presets, and offline guide paths."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator


ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = ROOT / "schemas" / "module.schema.json"
ASSETS_DIR = ROOT / "app" / "src" / "main" / "assets"
CATALOG_DIR = ASSETS_DIR / "catalog"
GUIDES_DIR = ASSETS_DIR / "guides"
INDEX_PATH = CATALOG_DIR / "index.json"


def load_json(path: Path) -> object:
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"ERROR: Failed to parse {path}: {exc}") from exc


def resolve_confined(base_dir: Path, rel_path: str) -> Path | None:
    rel = Path(rel_path)
    if rel.is_absolute() or ".." in rel.parts:
        return None
    resolved = (ASSETS_DIR / rel).resolve()
    try:
        resolved.relative_to(base_dir.resolve())
    except ValueError:
        return None
    return resolved


def main() -> int:
    errors: list[str] = []

    if not SCHEMA_PATH.is_file():
        print(f"ERROR: Missing schema file: {SCHEMA_PATH}", file=sys.stderr)
        return 1

    schema = load_json(SCHEMA_PATH)
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)

    if not CATALOG_DIR.is_dir():
        print(f"ERROR: Missing catalog directory: {CATALOG_DIR}", file=sys.stderr)
        return 1

    manifest_files = sorted(
        path for path in CATALOG_DIR.glob("*.json") if path.name != "index.json"
    )
    if not manifest_files:
        print("ERROR: No tool manifests found in catalog/", file=sys.stderr)
        return 1

    manifests_by_id: dict[str, dict] = {}
    seen_files: dict[str, Path] = {}

    for manifest_path in manifest_files:
        rel_manifest = manifest_path.relative_to(ROOT)
        data = load_json(manifest_path)
        for err in sorted(validator.iter_errors(data), key=lambda e: list(e.path)):
            loc = ".".join(str(p) for p in err.path) or "<root>"
            errors.append(f"{rel_manifest} [{loc}]: {err.message}")

        if not isinstance(data, dict):
            continue

        tool_id = data.get("id")
        if isinstance(tool_id, str):
            if tool_id in seen_files:
                errors.append(
                    f"Duplicate module id '{tool_id}' in {manifest_path.name} and {seen_files[tool_id].name}"
                )
            seen_files[tool_id] = manifest_path
            manifests_by_id[tool_id] = data
            if manifest_path.stem != tool_id:
                errors.append(
                    f"{rel_manifest}: filename stem '{manifest_path.stem}' does not match id '{tool_id}'"
                )

        guide_path = data.get("guide_path")
        if isinstance(guide_path, str):
            resolved_guide = resolve_confined(GUIDES_DIR, guide_path)
            if resolved_guide is None:
                errors.append(
                    f"{rel_manifest}: guide_path '{guide_path}' must stay inside assets/guides/"
                )
            elif not resolved_guide.is_file():
                errors.append(f"{rel_manifest}: missing guide file '{guide_path}'")

        params = data.get("parameters", [])
        param_map: dict[str, dict] = {}
        if isinstance(params, list):
            for param in params:
                if isinstance(param, dict) and isinstance(param.get("id"), str):
                    pid = param["id"]
                    if pid in param_map:
                        errors.append(f"{rel_manifest}: duplicate parameter id '{pid}'")
                    param_map[pid] = param

            any_root = any(bool(p.get("requires_root", False)) for p in param_map.values())
            if any_root and not data.get("requires_root_any", False):
                errors.append(
                    f"{rel_manifest}: parameter requires root but requires_root_any is false"
                )

            for pid, param in param_map.items():
                for conflict_id in param.get("conflicts_with", []) or []:
                    if conflict_id == pid:
                        errors.append(f"{rel_manifest}: parameter '{pid}' conflicts with itself")
                    elif conflict_id not in param_map:
                        errors.append(
                            f"{rel_manifest}: parameter '{pid}' references unknown conflicts_with id '{conflict_id}'"
                        )
                    else:
                        peer_conflicts = param_map[conflict_id].get("conflicts_with", []) or []
                        if pid not in peer_conflicts:
                            errors.append(
                                f"{rel_manifest}: asymmetric conflicts_with between '{pid}' and '{conflict_id}'"
                            )

        presets = data.get("presets", []) or []
        if isinstance(presets, list):
            seen_presets: set[str] = set()
            for preset in presets:
                if not isinstance(preset, dict):
                    continue
                preset_id = preset.get("id", "<unknown>")
                if preset_id in seen_presets:
                    errors.append(f"{rel_manifest}: duplicate preset id '{preset_id}'")
                seen_presets.add(preset_id)

                values = preset.get("values", {})
                if not isinstance(values, dict):
                    continue

                enabled_keys: set[str] = set()
                for key, val in values.items():
                    if key not in param_map:
                        errors.append(
                            f"{rel_manifest}: preset '{preset_id}' references unknown parameter id '{key}'"
                        )
                        continue
                    pdef = param_map[key]
                    ptype = pdef.get("type")
                    if ptype == "toggle":
                        if not isinstance(val, bool):
                            errors.append(
                                f"{rel_manifest}: preset '{preset_id}' toggle '{key}' must be boolean"
                            )
                        elif val:
                            enabled_keys.add(key)
                    elif ptype == "select":
                        opts = pdef.get("options", [])
                        if not isinstance(val, str) or val not in opts:
                            errors.append(
                                f"{rel_manifest}: preset '{preset_id}' select '{key}' value '{val}' not in {opts}"
                            )
                        else:
                            enabled_keys.add(key)
                    elif ptype == "text":
                        if not isinstance(val, str):
                            errors.append(
                                f"{rel_manifest}: preset '{preset_id}' text '{key}' must be string"
                            )
                        elif val:
                            enabled_keys.add(key)
                    elif ptype == "number":
                        if isinstance(val, bool) or not isinstance(val, (int, float)):
                            errors.append(
                                f"{rel_manifest}: preset '{preset_id}' number '{key}' must be numeric"
                            )
                        else:
                            enabled_keys.add(key)

                for key in enabled_keys:
                    for conflict_id in param_map[key].get("conflicts_with", []) or []:
                        if conflict_id in enabled_keys:
                            errors.append(
                                f"{rel_manifest}: preset '{preset_id}' enables conflicting parameters '{key}' and '{conflict_id}'"
                            )

        output_tips = data.get("output_tips", []) or []
        if isinstance(output_tips, list):
            seen_tokens: set[str] = set()
            for tip in output_tips:
                if isinstance(tip, dict) and isinstance(tip.get("token"), str):
                    token = tip["token"]
                    if token in seen_tokens:
                        errors.append(f"{rel_manifest}: duplicate output_tips token '{token}'")
                    seen_tokens.add(token)

    if not INDEX_PATH.is_file():
        errors.append(f"Missing catalog index: {INDEX_PATH.relative_to(ROOT)}")
    else:
        index_data = load_json(INDEX_PATH)
        if not isinstance(index_data, dict) or not isinstance(index_data.get("modules"), list):
            errors.append("catalog/index.json must be an object with a 'modules' list")
        else:
            indexed_ids: set[str] = set()
            for entry in index_data["modules"]:
                if not isinstance(entry, dict):
                    errors.append("catalog/index.json entries must be objects")
                    continue
                entry_id = entry.get("id")
                manifest_rel = entry.get("manifest_path")
                if not isinstance(entry_id, str) or not isinstance(manifest_rel, str):
                    errors.append("catalog/index.json entry missing string 'id' or 'manifest_path'")
                    continue
                if entry_id in indexed_ids:
                    errors.append(f"catalog/index.json: duplicate module id '{entry_id}'")
                indexed_ids.add(entry_id)

                resolved_manifest = resolve_confined(CATALOG_DIR, manifest_rel)
                if resolved_manifest is None:
                    errors.append(
                        f"catalog/index.json: manifest_path '{manifest_rel}' must stay inside assets/catalog/"
                    )
                    continue
                if not resolved_manifest.is_file():
                    errors.append(f"catalog/index.json: missing manifest '{manifest_rel}'")
                    continue

                target_manifest = manifests_by_id.get(entry_id)
                if target_manifest is None:
                    errors.append(
                        f"catalog/index.json: id '{entry_id}' does not match any manifest id"
                    )
                    continue
                for field in ("name", "category", "estimated_size_mb"):
                    if field not in entry:
                        errors.append(
                            f"catalog/index.json: '{entry_id}' missing summary field '{field}'"
                        )
                    elif entry[field] != target_manifest.get(field):
                        errors.append(
                            f"catalog/index.json: '{entry_id}' field '{field}' ({entry[field]!r}) != manifest ({target_manifest.get(field)!r})"
                        )
                expected_root = bool(target_manifest.get("requires_root_any", False))
                actual_root = bool(entry.get("requires_root_any", False))
                if actual_root != expected_root:
                    errors.append(
                        f"catalog/index.json: '{entry_id}' field 'requires_root_any' ({actual_root!r}) != manifest ({expected_root!r})"
                    )

            for tool_id in sorted(manifests_by_id):
                if tool_id not in indexed_ids:
                    errors.append(f"Manifest '{tool_id}' is not listed in catalog/index.json")

    if errors:
        print("Catalog validation FAILED:", file=sys.stderr)
        for item in errors:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print(f"Catalog validation PASSED ({len(manifest_files)} module(s) validated).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
