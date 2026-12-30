#!/usr/bin/env python3
"""Validate PocketSec tool manifests, index.json, presets, artifacts, and offline guides."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

from jsonschema import Draft202012Validator


ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = ROOT / "schemas" / "module.schema.json"
ASSETS_DIR = ROOT / "app" / "src" / "main" / "assets"
CATALOG_DIR = ASSETS_DIR / "catalog"
GUIDES_DIR = ASSETS_DIR / "guides"
INDEX_PATH = CATALOG_DIR / "index.json"

FORBIDDEN_URL_HOSTS = {
    "example.com",
    "example.org",
    "example.net",
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
}
PLACEHOLDER_SUBSTRINGS = ("placeholder", "todo", "tbd", "changeme", "dummy", "fake")
FORBIDDEN_LEGAL_SUBSTRINGS = (
    "todo",
    "tbd",
    "example.com",
    "example.org",
    "example.net",
    "unknown",
    "proprietary",
    "placeholder",
    "changeme",
    "dummy",
    "fake",
)
ALLOWED_SPDX_LICENSES = frozenset({
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "MPL-2.0",
    "GPL-1.0-or-later",
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "LGPL-2.0-or-later",
    "LGPL-2.1-only",
    "LGPL-2.1-or-later",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "Artistic-1.0-Perl",
    "Artistic-2.0",
    "curl",
    "SSH-OpenSSH",
    "Zlib",
    "Unlicense",
    "CC0-1.0",
    "blessing",
    "PostgreSQL",
    "LicenseRef-NPSL-0.95",
})
ALLOWED_SPDX_EXCEPTIONS = frozenset({
    "OpenSSL-Exception",
})
ALLOWED_RESOURCE_TARGET_DIRS = frozenset({
    "usr/share/nuclei-templates",
})
ALLOWED_EXPLORER_MODES = frozenset({
    "none",
    "cards",
    "ports",
    "guided_db",
    "db_explorer",
    "file_explorer",
    "binary_json",
    "nuclei_jsonl",
})
REQUIRED_GUIDE_PATTERNS = (
    ("Overview", re.compile(r"^#{1,3}\s+.*overview", re.IGNORECASE | re.MULTILINE)),
    ("Key Flags", re.compile(r"^#{1,3}\s+.*(key\s+flags|common\s+flags|flags|included\s+lists)", re.IGNORECASE | re.MULTILINE)),
    ("CTF Scenarios", re.compile(r"^#{1,3}\s+.*(ctf\s+scenarios|scenarios|usage\s+examples)", re.IGNORECASE | re.MULTILINE)),
    ("Reading Output", re.compile(r"^#{1,3}\s+.*(reading\s+(the\s+)?output|output|interpreting)", re.IGNORECASE | re.MULTILINE)),
)
REQUIRED_RESOURCE_GUIDE_PATTERNS = (
    ("Overview", re.compile(r"^#{1,3}\s+.*overview", re.IGNORECASE | re.MULTILINE)),
    ("Included Lists", re.compile(r"^#{1,3}\s+.*(included\s+lists|included\s+wordlists|included\s+files|included\s+templates)", re.IGNORECASE | re.MULTILINE)),
    ("Usage Examples", re.compile(r"^#{1,3}\s+.*(usage|how\s+to\s+use|ctf\s+scenarios|scenarios)", re.IGNORECASE | re.MULTILINE)),
)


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


def is_placeholder_sha256(digest: str) -> bool:
    lower = digest.lower()
    if len(set(lower)) <= 2:
        return True
    if lower.startswith("00000000") or lower.startswith("12345678") or lower.startswith("deadbeef"):
        return True
    return False


def validate_artifact_spec(rel_manifest: Path, arch: str, spec: dict, errors: list[str]) -> None:
    url = spec.get("url", "")
    sha = spec.get("sha256", "")
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or not host or host in FORBIDDEN_URL_HOSTS:
        errors.append(f"{rel_manifest}: artifact '{arch}' has invalid or forbidden URL '{url}'")
    lower_url = url.lower()
    if any(token in lower_url for token in PLACEHOLDER_SUBSTRINGS):
        errors.append(f"{rel_manifest}: artifact '{arch}' URL looks like a placeholder: '{url}'")
    if not isinstance(sha, str) or not re.fullmatch(r"[a-f0-9]{64}", sha) or is_placeholder_sha256(sha):
        errors.append(f"{rel_manifest}: artifact '{arch}' has invalid or placeholder sha256 '{sha}'")


def has_forbidden_legal_placeholder(value: str) -> bool:
    lower = value.lower()
    for token in FORBIDDEN_LEGAL_SUBSTRINGS:
        if "." in token:
            if token in lower:
                return True
        elif re.search(rf"\b{re.escape(token)}\b", lower):
            return True
    return False


def validate_legal_block(rel_manifest: Path, legal: object, errors: list[str]) -> None:
    if not isinstance(legal, dict):
        errors.append(f"{rel_manifest}: missing or non-object required 'legal' block")
        return

    distribution = legal.get("distribution")
    if distribution != "runtime_download":
        errors.append(
            f"{rel_manifest}: legal.distribution must be 'runtime_download' (got {distribution!r})"
        )

    spdx = legal.get("license_spdx")
    if not isinstance(spdx, str) or not spdx.strip():
        errors.append(f"{rel_manifest}: legal.license_spdx must be a non-empty SPDX identifier")
    else:
        if has_forbidden_legal_placeholder(spdx):
            errors.append(f"{rel_manifest}: legal.license_spdx contains forbidden placeholder/value '{spdx}'")
        tokens = re.split(r"\s+(?:OR|AND)\s+", spdx.strip())
        invalid_tokens = []
        for tok in tokens:
            if " WITH " in tok:
                parts = tok.split(" WITH ")
                if len(parts) != 2 or parts[0].strip() not in ALLOWED_SPDX_LICENSES or parts[1].strip() not in ALLOWED_SPDX_EXCEPTIONS:
                    invalid_tokens.append(tok)
            elif tok not in ALLOWED_SPDX_LICENSES:
                invalid_tokens.append(tok)
        if not tokens or invalid_tokens:
            errors.append(
                f"{rel_manifest}: legal.license_spdx '{spdx}' contains unapproved or non-OSS license token(s): "
                f"{invalid_tokens}. Allowed licenses: {sorted(ALLOWED_SPDX_LICENSES)}; "
                f"allowed exceptions: {sorted(ALLOWED_SPDX_EXCEPTIONS)}"
            )

    for url_field in ("upstream_url", "license_url"):
        url = legal.get(url_field)
        if not isinstance(url, str) or not url.strip():
            errors.append(f"{rel_manifest}: legal.{url_field} must be a non-empty https:// URL")
            continue
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https" or not host or host in FORBIDDEN_URL_HOSTS:
            errors.append(f"{rel_manifest}: legal.{url_field} has invalid or forbidden URL '{url}'")
        if has_forbidden_legal_placeholder(url):
            errors.append(f"{rel_manifest}: legal.{url_field} contains forbidden placeholder '{url}'")

    for text_field in ("attribution", "license_notes"):
        val = legal.get(text_field)
        if val is not None:
            if not isinstance(val, str) or not val.strip():
                errors.append(
                    f"{rel_manifest}: legal.{text_field} must be a non-empty string when provided"
                )
            elif has_forbidden_legal_placeholder(val):
                errors.append(
                    f"{rel_manifest}: legal.{text_field} contains forbidden placeholder '{val}'"
                )


def contains_ascii_control_char(value: str) -> bool:
    return any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in value)


def validate_interactive_quick_commands(
    rel_manifest: Path,
    quick_commands: object,
    is_resource: bool,
    execution_mode: str,
    errors: list[str],
) -> None:
    if quick_commands is None:
        return
    if not isinstance(quick_commands, list):
        errors.append(f"{rel_manifest}: interactive_quick_commands must be an array")
        return
    if len(quick_commands) == 0:
        return
    if is_resource or execution_mode not in ("interactive", "hybrid"):
        errors.append(
            f"{rel_manifest}: interactive_quick_commands is only permitted when module_type == 'tool' "
            f"and execution_mode is 'interactive' or 'hybrid' (got module_type={'resource' if is_resource else 'tool'}, "
            f"execution_mode='{execution_mode}')"
        )
        return
    if len(quick_commands) > 10:
        errors.append(
            f"{rel_manifest}: interactive_quick_commands exceeds maximum of 10 entries ({len(quick_commands)})"
        )
    seen_labels: set[str] = set()
    for idx, entry in enumerate(quick_commands):
        if not isinstance(entry, dict):
            errors.append(f"{rel_manifest}: interactive_quick_commands[{idx}] must be an object")
            continue
        label = entry.get("label")
        command = entry.get("command")
        auto_send = entry.get("auto_send")
        if (
            not isinstance(label, str)
            or not (1 <= len(label) <= 24)
            or not label.strip()
            or contains_ascii_control_char(label)
        ):
            errors.append(
                f"{rel_manifest}: interactive_quick_commands[{idx}].label must be 1..24 printable non-blank chars without control characters"
            )
        else:
            if label in seen_labels:
                errors.append(
                    f"{rel_manifest}: duplicate interactive_quick_commands label '{label}'"
                )
            seen_labels.add(label)
        if (
            not isinstance(command, str)
            or not (1 <= len(command) <= 80)
            or not command.strip()
            or contains_ascii_control_char(command)
        ):
            errors.append(
                f"{rel_manifest}: interactive_quick_commands[{idx}].command must be 1..80 printable non-blank chars without control characters"
            )
        if not isinstance(auto_send, bool):
            errors.append(
                f"{rel_manifest}: interactive_quick_commands[{idx}].auto_send must be boolean"
            )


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

        validate_legal_block(rel_manifest, data.get("legal"), errors)

        module_type = data.get("module_type", "tool")
        if module_type not in ("tool", "resource"):
            errors.append(
                f"{rel_manifest}: invalid module_type '{module_type}' (allowed: 'tool', 'resource')"
            )
            module_type = "tool"
        is_resource = module_type == "resource"

        execution_mode = data.get("execution_mode", "standard")
        if execution_mode not in ("standard", "interactive", "hybrid"):
            errors.append(
                f"{rel_manifest}: invalid execution_mode '{execution_mode}' (allowed: 'standard', 'interactive', 'hybrid')"
            )
        elif execution_mode != "standard" and is_resource:
            errors.append(
                f"{rel_manifest}: execution_mode '{execution_mode}' is only permitted when module_type == 'tool'"
            )

        explorer_mode = data.get("explorer_mode", "none")
        if explorer_mode not in ALLOWED_EXPLORER_MODES:
            errors.append(
                f"{rel_manifest}: invalid explorer_mode '{explorer_mode}' "
                f"(allowed: {sorted(ALLOWED_EXPLORER_MODES)})"
            )
        elif explorer_mode != "none" and is_resource:
            errors.append(
                f"{rel_manifest}: explorer_mode '{explorer_mode}' is only permitted when module_type == 'tool'"
            )

        resource_target_dir = data.get("resource_target_dir")
        if resource_target_dir is not None:
            if not is_resource:
                errors.append(
                    f"{rel_manifest}: resource_target_dir is only permitted when module_type == 'resource'"
                )
            elif (
                not isinstance(resource_target_dir, str)
                or resource_target_dir.startswith("/")
                or ".." in Path(resource_target_dir).parts
                or resource_target_dir not in ALLOWED_RESOURCE_TARGET_DIRS
            ):
                errors.append(
                    f"{rel_manifest}: invalid resource_target_dir '{resource_target_dir}' "
                    f"(allowed: {sorted(ALLOWED_RESOURCE_TARGET_DIRS)})"
                )

        validate_interactive_quick_commands(
            rel_manifest,
            data.get("interactive_quick_commands"),
            is_resource,
            execution_mode,
            errors,
        )

        binary = data.get("binary")
        if not is_resource and (not isinstance(binary, str) or not binary.strip()):
            errors.append(
                f"{rel_manifest}: executable tool manifest requires a non-empty 'binary'"
            )

        install_source = data.get("install_source")
        packages = data.get("packages") or []
        artifacts = data.get("artifacts") or {}
        if install_source in ("alpine_apk", "python_pip", "python_dataset"):
            if not isinstance(packages, list) or len(packages) == 0:
                errors.append(
                    f"{rel_manifest}: install_source '{install_source}' requires non-empty 'packages'"
                )
        if install_source in ("static_binary", "wordlist_pack", "python_dataset"):
            if not isinstance(artifacts, dict) or len(artifacts) == 0:
                errors.append(
                    f"{rel_manifest}: install_source '{install_source}' requires 'artifacts' with verified HTTPS URL and SHA-256"
                )
            else:
                for arch, spec in artifacts.items():
                    if isinstance(spec, dict):
                        validate_artifact_spec(rel_manifest, arch, spec, errors)

        guide_path = data.get("guide_path")
        if isinstance(guide_path, str):
            resolved_guide = resolve_confined(GUIDES_DIR, guide_path)
            if resolved_guide is None:
                errors.append(
                    f"{rel_manifest}: guide_path '{guide_path}' must stay inside assets/guides/"
                )
            elif not resolved_guide.is_file():
                errors.append(f"{rel_manifest}: missing guide file '{guide_path}'")
            else:
                guide_text = resolved_guide.read_text(encoding="utf-8")
                if len(guide_text.encode("utf-8")) > 16 * 1024:
                    errors.append(f"{rel_manifest}: guide '{guide_path}' exceeds 16 KB size budget")
                guide_patterns = REQUIRED_RESOURCE_GUIDE_PATTERNS if is_resource else REQUIRED_GUIDE_PATTERNS
                for section_name, pattern in guide_patterns:
                    if not pattern.search(guide_text):
                        errors.append(
                            f"{rel_manifest}: guide '{guide_path}' missing '{section_name}' heading section"
                        )

        params = data.get("parameters", [])
        param_map: dict[str, dict] = {}
        if isinstance(params, list):
            if is_resource and len(params) > 0:
                errors.append(
                    f"{rel_manifest}: resource module must declare empty 'parameters' ([])"
                )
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

            seen_positions: dict[int, str] = {}
            for pid, param in param_map.items():
                pos = param.get("position")
                if pos is not None:
                    if isinstance(pos, bool) or not isinstance(pos, int) or pos < 1:
                        errors.append(
                            f"{rel_manifest}: parameter '{pid}' position must be a positive integer >= 1"
                        )
                    else:
                        if param.get("flag") is not None:
                            errors.append(
                                f"{rel_manifest}: parameter '{pid}' cannot set both 'flag' and 'position'"
                            )
                        if param.get("type") == "toggle":
                            errors.append(
                                f"{rel_manifest}: toggle parameter '{pid}' cannot be positional (must declare 'flag')"
                            )
                        if pos in seen_positions:
                            errors.append(
                                f"{rel_manifest}: duplicate positional index {pos} on '{pid}' and '{seen_positions[pos]}'"
                            )
                        else:
                            seen_positions[pos] = pid
                val_sep = param.get("value_separator")
                if val_sep is not None:
                    if val_sep not in (" ", "="):
                        errors.append(
                            f"{rel_manifest}: parameter '{pid}' has unsupported value_separator '{val_sep}' (allowed: ' ', '=')"
                        )
                    elif val_sep == "=":
                        flag_val = param.get("flag")
                        if not isinstance(flag_val, str) or not flag_val.strip():
                            errors.append(
                                f"{rel_manifest}: parameter '{pid}' with value_separator '=' must declare a non-empty 'flag'"
                            )
                        elif flag_val.endswith("="):
                            errors.append(
                                f"{rel_manifest}: parameter '{pid}' flag '{flag_val}' must not already end with '=' when value_separator is '='"
                            )
                        if param.get("type") == "toggle":
                            errors.append(
                                f"{rel_manifest}: toggle parameter '{pid}' cannot use value_separator '='"
                            )
                        if param.get("position") is not None:
                            errors.append(
                                f"{rel_manifest}: positional parameter '{pid}' cannot use value_separator '='"
                            )
                if "default_value" in param and param["default_value"] is not None:
                    dval = param["default_value"]
                    ptype = param.get("type")
                    if ptype == "toggle" and not isinstance(dval, bool):
                        errors.append(
                            f"{rel_manifest}: parameter '{pid}' default_value must be boolean for toggle"
                        )
                    elif ptype == "select":
                        opts = param.get("options", [])
                        if not isinstance(dval, str) or dval not in opts:
                            errors.append(
                                f"{rel_manifest}: parameter '{pid}' default_value '{dval}' not in {opts}"
                            )
                    elif ptype == "text" and not isinstance(dval, str):
                        errors.append(
                            f"{rel_manifest}: parameter '{pid}' default_value must be string for text"
                        )
                    elif ptype == "number" and (isinstance(dval, bool) or not isinstance(dval, (int, float))):
                        errors.append(
                            f"{rel_manifest}: parameter '{pid}' default_value must be numeric for number"
                        )
                if "file_picker" in param and param["file_picker"] is not None:
                    if param.get("type") != "text":
                        errors.append(
                            f"{rel_manifest}: parameter '{pid}' file_picker is only valid for type 'text'"
                        )
                    picker_mode = param["file_picker"].get("mode")
                    fmt = param.get("input_format")
                    if picker_mode == "ephemeral" and fmt not in ("file_path", "wordlist_path"):
                        errors.append(
                            f"{rel_manifest}: parameter '{pid}' ephemeral file_picker requires input_format 'file_path'"
                        )
                    if picker_mode == "persistent_wordlist" and fmt != "wordlist_path":
                        errors.append(
                            f"{rel_manifest}: parameter '{pid}' persistent_wordlist file_picker requires input_format 'wordlist_path'"
                        )
                req_unless = param.get("required_unless") or []
                if req_unless:
                    if param.get("required", False):
                        errors.append(
                            f"{rel_manifest}: parameter '{pid}' cannot set both 'required: true' and 'required_unless'"
                        )
                    for ref_id in req_unless:
                        if ref_id == pid:
                            errors.append(
                                f"{rel_manifest}: parameter '{pid}' required_unless cannot reference itself"
                            )
                        elif ref_id not in param_map:
                            errors.append(
                                f"{rel_manifest}: parameter '{pid}' references unknown required_unless id '{ref_id}'"
                            )
                req_params = param.get("requires_params") or []
                if req_params:
                    own_conflicts = set(param.get("conflicts_with", []) or [])
                    for ref_id in req_params:
                        if ref_id == pid:
                            errors.append(
                                f"{rel_manifest}: parameter '{pid}' requires_params cannot reference itself"
                            )
                        elif ref_id not in param_map:
                            errors.append(
                                f"{rel_manifest}: parameter '{pid}' references unknown requires_params id '{ref_id}'"
                            )
                        elif ref_id in own_conflicts:
                            errors.append(
                                f"{rel_manifest}: parameter '{pid}' cannot both require and conflict with '{ref_id}'"
                            )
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
            if is_resource:
                if len(presets) > 0:
                    errors.append(
                        f"{rel_manifest}: resource module must declare empty 'presets' ([])"
                    )
            elif len(presets) < 2:
                errors.append(f"{rel_manifest}: expected at least 2 CTF presets")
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
                    for req_id in param_map[key].get("requires_params", []) or []:
                        if req_id not in enabled_keys:
                            errors.append(
                                f"{rel_manifest}: preset '{preset_id}' enables '{key}' without required parameter '{req_id}'"
                            )

        output_tips = data.get("output_tips", []) or []
        if isinstance(output_tips, list):
            if not is_resource and len(output_tips) == 0:
                errors.append(f"{rel_manifest}: expected at least 1 output_tips entry")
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
                expected_module_type = target_manifest.get("module_type", "tool")
                actual_module_type = entry.get("module_type", "tool")
                if actual_module_type != expected_module_type:
                    errors.append(
                        f"catalog/index.json: '{entry_id}' field 'module_type' ({actual_module_type!r}) != manifest ({expected_module_type!r})"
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
