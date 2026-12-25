#!/usr/bin/env python3
"""Validate schema drafts and their example instances."""
from __future__ import annotations

import json
import sys
from pathlib import Path

try:
    from jsonschema import Draft202012Validator
except ImportError:  # pragma: no cover - exercised only without dev deps
    print("jsonschema is required: python -m pip install 'jsonschema>=4.20,<5'", file=sys.stderr)
    raise SystemExit(2)

ROOT = Path(__file__).resolve().parent.parent
SCHEMAS = ROOT / "schemas"
EXAMPLES = SCHEMAS / "examples"

# example file -> (schema file, definition pointer or None)
CASES = [
    ("agentwire-event.json", "agentwire-v1.schema.json", None),
    ("mcp.lock.json", "mcp.lock-v1.schema.json", None),
    ("policy.json", "policy-v1.schema.json", None),
    ("receipt.json", "receipt-v1.schema.json", None),
    ("ledger.json", "ledger-v1.schema.json", None),
    ("checkpoint.json", "checkpoint-v1.schema.json", None),
    ("analyzer-output.json", "analyzer-v1.schema.json", "#/$defs/output"),
    ("skill-report.json", "skill-report-v1.schema.json", None),
    ("skill-policy.json", "skill-policy-v1.schema.json", None),
    ("policy-pack.json", "policy-pack-v1.schema.json", None),
]


LIVE_FIXTURES = ROOT / "internal" / "policypack" / "testdata" / "live"

# Live AuditScan production fixtures -> (schema file, pointer or None)
LIVE_CASES = [
    ("report-skill.json", "skill-report-v1.schema.json", None),
    ("report-hello.json", "skill-report-v1.schema.json", None),
    ("pack-skill.json", "policy-pack-v1.schema.json", None),
]


def load(path: Path):
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def resolve(validator_cls, schema_doc, pointer):
    if not pointer:
        return validator_cls(schema_doc)
    ref = pointer.removeprefix("#")
    target = schema_doc
    for part in ref.strip("/").split("/"):
        target = target[part]
    # Keep the document's $defs reachable from the embedded sub-schema.
    wrapped = dict(target)
    wrapped.setdefault("$defs", schema_doc.get("$defs", {}))
    return validator_cls(wrapped)


def main() -> int:
    failures = 0
    schema_files = sorted(SCHEMAS.glob("*.schema.json"))
    docs = {}
    for path in schema_files:
        try:
            doc = load(path)
        except ValueError as exc:
            print(f"FAIL  {path.name}: invalid JSON: {exc}")
            failures += 1
            continue
        docs[path.name] = doc
        try:
            Draft202012Validator.check_schema(doc)
        except Exception as exc:  # jsonschema raises SchemaError
            print(f"FAIL  {path.name}: schema error: {exc}")
            failures += 1
            continue
        print(f"PASS  {path.name}  {doc.get('$id', '')}")
    for example_name, schema_name, pointer in CASES:
        example_path = EXAMPLES / example_name
        schema_doc = docs.get(schema_name)
        if schema_doc is None:
            print(f"FAIL  {example_name}: missing schema {schema_name}")
            failures += 1
            continue
        validator = resolve(Draft202012Validator, schema_doc, pointer)
        errors = sorted(validator.iter_errors(load(example_path)), key=lambda e: list(e.path))
        if errors:
            failures += 1
            first = errors[0]
            where = "/".join(str(p) for p in first.path) or "<root>"
            print(f"FAIL  {example_name}: {where}: {first.message}")
        else:
            print(f"PASS  {example_name}")
    for fixture_name, schema_name, pointer in LIVE_CASES:
        fixture_path = LIVE_FIXTURES / fixture_name
        schema_doc = docs.get(schema_name)
        if schema_doc is None:
            print(f"FAIL  live/{fixture_name}: missing schema {schema_name}")
            failures += 1
            continue
        validator = resolve(Draft202012Validator, schema_doc, pointer)
        errors = sorted(validator.iter_errors(load(fixture_path)), key=lambda e: list(e.path))
        if errors:
            failures += 1
            first = errors[0]
            where = "/".join(str(p) for p in first.path) or "<root>"
            print(f"FAIL  live/{fixture_name}: {where}: {first.message}")
        else:
            print(f"PASS  live/{fixture_name}")
    print(f"{'ok' if failures == 0 else 'failed'}: {len(schema_files)} schemas, {len(CASES)} examples, {len(LIVE_CASES)} live fixtures")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
