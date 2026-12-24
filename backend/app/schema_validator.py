"""Zero-dependency validator for report.schema.json (Draft 2020-12 subset) and CycloneDX 1.5 SBOMs (DR-1, FR-6)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

_DEFAULT_SCHEMA_PATH = Path(__file__).resolve().parent.parent.parent / "report.schema.json"


def _resolve_ref(ref: str, root_schema: dict[str, Any]) -> dict[str, Any]:
    if not ref.startswith("#/"):
        raise ValueError(f"Unsupported $ref: {ref}")
    cur: Any = root_schema
    for part in ref[2:].split("/"):
        cur = cur[part]
    return cur


def _check_type(val: Any, expected: str | list[str]) -> bool:
    types = [expected] if isinstance(expected, str) else expected
    for t in types:
        if t == "null" and val is None:
            return True
        if t == "boolean" and isinstance(val, bool):
            return True
        if t == "integer" and isinstance(val, int) and not isinstance(val, bool):
            return True
        if t == "number" and isinstance(val, (int, float)) and not isinstance(val, bool):
            return True
        if t == "string" and isinstance(val, str):
            return True
        if t == "array" and isinstance(val, list):
            return True
        if t == "object" and isinstance(val, dict):
            return True
    return False


def validate_against_schema(instance: Any, schema: dict[str, Any], root_schema: dict[str, Any] | None = None, path: str = "$") -> list[str]:
    """Validate JSON data against a Draft 2020-12 JSON schema subset. Returns list of errors."""
    root = root_schema or schema
    errors: list[str] = []

    if "$ref" in schema:
        schema = _resolve_ref(schema["$ref"], root)

    if "const" in schema and instance != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}, got {instance!r}")
    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: value {instance!r} not in enum {schema['enum']}")
    if "type" in schema and not _check_type(instance, schema["type"]):
        errors.append(f"{path}: expected type {schema['type']}, got {type(instance).__name__}")
        return errors

    if isinstance(instance, str):
        if "pattern" in schema and not re.match(schema["pattern"], instance):
            errors.append(f"{path}: string {instance!r} failed pattern {schema['pattern']}")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errors.append(f"{path}: string length {len(instance)} exceeds maxLength {schema['maxLength']}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: {instance} < minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}: {instance} > maximum {schema['maximum']}")

    if isinstance(instance, dict):
        for req in schema.get("required", []):
            if req not in instance:
                errors.append(f"{path}: missing required key {req!r}")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extra = set(instance.keys()) - set(props.keys())
            if extra:
                errors.append(f"{path}: unexpected additionalProperties {sorted(extra)}")
        for k, v in instance.items():
            if k in props:
                errors.extend(validate_against_schema(v, props[k], root, f"{path}.{k}"))

    if isinstance(instance, list) and "items" in schema:
        item_schema = schema["items"]
        for i, item in enumerate(instance):
            errors.extend(validate_against_schema(item, item_schema, root, f"{path}[{i}]"))

    return errors


def validate_report_schema(report: dict[str, Any], schema_path: Path = _DEFAULT_SCHEMA_PATH) -> list[str]:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    return validate_against_schema(report, schema, schema, "$")


def validate_cyclonedx_sbom(sbom: dict[str, Any]) -> list[str]:
    """Validate CycloneDX 1.5 structural invariants (FR-6)."""
    errors: list[str] = []
    if sbom.get("bomFormat") != "CycloneDX":
        errors.append("bomFormat must be 'CycloneDX'")
    if sbom.get("specVersion") != "1.5":
        errors.append("specVersion must be '1.5'")
    if not str(sbom.get("serialNumber", "")).startswith("urn:uuid:"):
        errors.append("serialNumber must be a urn:uuid:")
    meta = sbom.get("metadata")
    if not isinstance(meta, dict) or not isinstance(meta.get("component"), dict):
        errors.append("metadata.component missing")
    comps = sbom.get("components")
    if not isinstance(comps, list):
        errors.append("components must be a list")
        return errors
    refs = set()
    for i, c in enumerate(comps):
        for req in ("type", "bom-ref", "name", "version", "purl"):
            if not c.get(req):
                errors.append(f"components[{i}] missing {req}")
        refs.add(c.get("bom-ref"))
        for h in c.get("hashes") or []:
            if h.get("alg") not in ("SHA-256", "SHA-512") or not re.match(r"^[a-f0-9]+$", str(h.get("content", ""))):
                errors.append(f"components[{i}] has non-hex or unsupported hash {h!r}")
    for i, dep in enumerate(sbom.get("dependencies") or []):
        deps_on = dep.get("dependsOn") or []
        if len(deps_on) != len(set(deps_on)):
            errors.append(f"dependencies[{i}] has duplicate dependsOn entries")
        for d in deps_on:
            if d not in refs:
                errors.append(f"dependencies[{i}] references unknown bom-ref {d!r}")
    return errors
