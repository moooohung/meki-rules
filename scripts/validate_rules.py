#!/usr/bin/env python3
"""Validate MekiAgent rule files against schema/rule.schema.json and canonical hash naming."""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
import sys
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCHEMA_PATH = REPO_ROOT / "schema" / "rule.schema.json"
MAX_RULE_FILE_BYTES = 16 * 1024
FILENAME_RE = re.compile(r"^(window|event)-[0-9a-f]{16}\.json$")


def resolve_ref(root_schema: dict[str, Any], ref: str) -> dict[str, Any]:
    if not ref.startswith("#/"):
        raise ValueError(f"unsupported $ref: {ref}")
    node: Any = root_schema
    for part in ref[2:].split("/"):
        node = node[part]
    return node


def is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_schema(root_schema: dict[str, Any], schema: dict[str, Any], value: Any, path: str = "$") -> list[str]:
    if "$ref" in schema:
        return validate_schema(root_schema, resolve_ref(root_schema, schema["$ref"]), value, path)

    errors: list[str] = []

    if "oneOf" in schema:
        matches = 0
        branch_errors: list[list[str]] = []
        for sub in schema["oneOf"]:
            sub_errors = validate_schema(root_schema, sub, value, path)
            if not sub_errors:
                matches += 1
            else:
                branch_errors.append(sub_errors)
        if matches != 1:
            errors.append(f"{path}: expected exactly one matching schema, matched {matches}")
        return errors

    if "const" in schema:
        expected = schema["const"]
        if isinstance(expected, bool) != isinstance(value, bool) or value != expected:
            errors.append(f"{path}: expected {expected!r}, got {value!r}")

    if "enum" in schema:
        if not any(isinstance(opt, bool) == isinstance(value, bool) and value == opt for opt in schema["enum"]):
            errors.append(f"{path}: {value!r} not in {schema['enum']!r}")

    expected_type = schema.get("type")
    if expected_type == "object":
        if not isinstance(value, dict):
            return [f"{path}: expected object"]
        for req in schema.get("required", []):
            if req not in value:
                errors.append(f"{path}: missing required field {req!r}")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for key in value:
                if key not in props:
                    errors.append(f"{path}: unexpected field {key!r}")
        for key, prop_schema in props.items():
            if key in value:
                errors.extend(validate_schema(root_schema, prop_schema, value[key], f"{path}.{key}"))
    elif expected_type == "array":
        if not isinstance(value, list):
            return [f"{path}: expected array"]
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.append(f"{path}: length {len(value)} < minItems {schema['minItems']}")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(f"{path}: length {len(value)} > maxItems {schema['maxItems']}")
        prefix = schema.get("prefixItems")
        if prefix is not None:
            for idx, item_schema in enumerate(prefix):
                if idx < len(value):
                    errors.extend(validate_schema(root_schema, item_schema, value[idx], f"{path}[{idx}]"))
            if schema.get("items") is False and len(value) > len(prefix):
                errors.append(f"{path}: unexpected extra items beyond {len(prefix)}")
        elif isinstance(schema.get("items"), dict):
            for idx, item in enumerate(value):
                errors.extend(validate_schema(root_schema, schema["items"], item, f"{path}[{idx}]"))
    elif expected_type == "string":
        if not isinstance(value, str):
            return [f"{path}: expected string"]
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: length {len(value)} < minLength {schema['minLength']}")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{path}: length {len(value)} > maxLength {schema['maxLength']}")
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            errors.append(f"{path}: does not match pattern {schema['pattern']!r}")
    elif expected_type == "integer":
        if not is_int(value):
            return [f"{path}: expected integer"]
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: {value} < minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: {value} > maximum {schema['maximum']}")

    return errors


def canonical_json(rule: dict[str, Any]) -> str:
    if rule["kind"] == "window":
        ordered = {
            "kind": rule["kind"],
            "schema": rule["schema"],
            "name": rule["name"],
            "when": rule["when"],
            "purpose": rule["purpose"],
            "tap": rule["tap"],
        }
    else:
        ordered = {
            "kind": rule["kind"],
            "schema": rule["schema"],
            "event": rule["event"],
            "button": rule["button"],
        }
    return json.dumps(ordered, ensure_ascii=False, indent=2) + "\n"


def validate_file(root_schema: dict[str, Any], rel_path: str) -> list[str]:
    norm = rel_path.replace("\\", "/")
    parts = norm.split("/")
    if len(parts) != 2 or parts[0] != "rules":
        return [f"{norm}: rule file must be directly under rules/"]
    filename = parts[1]
    if not FILENAME_RE.match(filename):
        return [f"{norm}: filename must match (window|event)-<16hex>.json"]

    full_path = REPO_ROOT / norm
    raw = full_path.read_bytes()
    if len(raw) > MAX_RULE_FILE_BYTES:
        return [f"{norm}: size {len(raw)} exceeds {MAX_RULE_FILE_BYTES} bytes"]

    try:
        text = raw.decode("utf-8")
        data = json.loads(text)
    except Exception as exc:
        return [f"{norm}: invalid UTF-8 JSON ({exc})"]

    schema_errors = validate_schema(root_schema, root_schema, data)
    if schema_errors:
        return [f"{norm}: {err}" for err in schema_errors]

    expected_text = canonical_json(data)
    if text != expected_text:
        return [f"{norm}: JSON is not in canonical pretty-printed form"]

    prefix = "window" if data["kind"] == "window" else "event"
    digest = hashlib.sha256(expected_text.encode("utf-8")).hexdigest()[:16]
    expected_name = f"{prefix}-{digest}.json"
    if filename != expected_name:
        return [f"{norm}: filename mismatch, expected rules/{expected_name}"]

    return []


def check_samples(root_schema: dict[str, Any]) -> list[str]:
    samples_path = REPO_ROOT / "schema" / "samples.json"
    samples = json.loads(samples_path.read_text(encoding="utf-8"))
    errors: list[str] = []
    for sample in samples:
        label = sample["label"]
        expected = bool(sample["valid"])
        actual = len(validate_schema(root_schema, root_schema, sample["rule"])) == 0
        if actual != expected:
            errors.append(f"sample {label!r}: expected valid={expected}, got {actual}")
    return errors


def main(argv: list[str]) -> int:
    root_schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    if argv == ["--check-samples"]:
        sample_errors = check_samples(root_schema)
        if sample_errors:
            for err in sample_errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        print("Schema sample parity check passed.")
        return 0
    if not argv:
        rules_dir = REPO_ROOT / "rules"
        targets = sorted(p.relative_to(REPO_ROOT).as_posix() for p in rules_dir.glob("*") if p.is_file()) if rules_dir.exists() else []
    else:
        targets = argv

    all_errors: list[str] = []
    for target in targets:
        all_errors.extend(validate_file(root_schema, target))

    if all_errors:
        for err in all_errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(f"Validated {len(targets)} rule file(s) successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
