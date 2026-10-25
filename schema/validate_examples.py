#!/usr/bin/env python3
r"""
validate_examples.py -- validate every WRAP wire/audit example embedded in docs/PROTOCOL.md
against schema/wrap-v1.schema.json (JSON Schema draft 2020-12).

An example is a fenced code block (``` ... ```) that is immediately preceded (on the
line just before the opening fence, allowing blank lines) by an HTML comment of the form

    <!-- wrap-schema: NAME -->

where NAME is a key under "$defs" in the schema. Each such block's JSON is validated
against {"$ref": "wrap-v1.schema.json#/$defs/NAME"}.

The script prints one PASS/FAIL line per example and a summary, and exits non-zero on any
failure or if zero examples were found. It also recomputes the audit hash chain over every tagged
audit_record_* and relay_audit_record_* example in document order (hash of each record, prev
linkage between consecutive records, seal.cumulative_hash) to guard the canonicalisation definition.

Run with the project venv's Python:
  <venv>\Scripts\python.exe schema\validate_examples.py
"""
import json
import os
import re
import sys
import hashlib

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SCHEMA_PATH = os.path.join(HERE, "wrap-v1.schema.json")
SPEC_PATH = os.path.join(REPO, "docs", "PROTOCOL.md")

COMMENT_RE = re.compile(r"<!--\s*wrap-schema:\s*([A-Za-z0-9_]+)\s*-->")


def load_schema():
    with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def extract_examples(text):
    """Yield (name, lineno, json_text) for each tagged fenced block."""
    lines = text.splitlines()
    n = len(lines)
    i = 0
    out = []
    while i < n:
        m = COMMENT_RE.search(lines[i])
        if not m:
            i += 1
            continue
        name = m.group(1)
        # find the next opening fence, skipping only blank lines
        j = i + 1
        while j < n and lines[j].strip() == "":
            j += 1
        if j >= n or not lines[j].lstrip().startswith("```"):
            # not followed by a code block -> this is a prose mention, skip it
            i += 1
            continue
        fence_indent = len(lines[j]) - len(lines[j].lstrip())
        k = j + 1
        body = []
        while k < n and not lines[k].lstrip().startswith("```"):
            body.append(lines[k][fence_indent:] if lines[k][:fence_indent].strip() == "" else lines[k])
            k += 1
        out.append((name, j + 1, "\n".join(body)))
        i = k + 1
    return out


def canon(record):
    r = {k: v for k, v in record.items() if k != "hash"}
    return json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def audit_chain_selftest(examples):
    """Recompute the hash chain over EVERY tagged audit example in document order (15.6/15.8 host
    records and 14.11 relay records are separate chains). For each record the stored `hash` must
    equal SHA-256 of the canonical form without `hash`; for consecutive records of one chain
    (seq N followed by seq N+1) `prev` must equal the previous record's `hash`. Returns (ok, detail)."""
    chains = {"audit_record_": [], "relay_audit_record_": []}
    for name, lineno, blob in examples:
        for prefix in chains:
            if name.startswith(prefix):
                try:
                    chains[prefix].append((name, lineno, json.loads(blob)))
                except Exception as e:
                    return False, "%s L%d: JSON parse error %s" % (name, lineno, e)
    problems = []
    checked = 0
    linked = 0
    for prefix, recs in chains.items():
        prev = None
        for name, lineno, rec in recs:
            if "hash" not in rec or "prev" not in rec or "seq" not in rec:
                problems.append("%s L%d: missing hash/prev/seq" % (name, lineno))
                continue
            h = hashlib.sha256(canon(rec)).hexdigest()
            checked += 1
            if h != rec["hash"]:
                problems.append("%s L%d (seq %s): hash MISMATCH computed=%s stated=%s"
                                % (name, lineno, rec["seq"], h, rec["hash"]))
            if prev is not None and rec["seq"] == prev["seq"] + 1:
                linked += 1
                if rec["prev"] != prev["hash"]:
                    problems.append("%s L%d (seq %s): prev MISMATCH expected=%s stated=%s"
                                    % (name, lineno, rec["seq"], prev["hash"], rec["prev"]))
            if rec.get("type") == "seal" and prev is not None and rec["seq"] == prev["seq"] + 1:
                if rec.get("cumulative_hash") != prev["hash"]:
                    problems.append("%s L%d (seq %s): seal.cumulative_hash does not equal the covered tail"
                                    % (name, lineno, rec["seq"]))
            prev = rec
    if checked == 0:
        problems.append("no audit examples found")
    detail = "%d record(s) hashed, %d prev link(s) verified" % (checked, linked)
    if problems:
        detail += "; " + "; ".join(problems)
    return (not problems), detail


def main():
    try:
        from jsonschema import Draft202012Validator
    except Exception as e:  # pragma: no cover
        print("FATAL: jsonschema is not available: %s" % e)
        return 2

    if not os.path.exists(SPEC_PATH):
        print("FATAL: spec not found at %s" % SPEC_PATH)
        return 2
    if not os.path.exists(SCHEMA_PATH):
        print("FATAL: schema not found at %s" % SCHEMA_PATH)
        return 2

    schema = load_schema()
    Draft202012Validator.check_schema(schema)
    defs = schema.get("$defs", {})
    schema_id = schema.get("$id", "wrap-v1.schema.json")

    # Build a validator for one $defs entry, resolving the schema's internal $refs.
    # Prefer the modern `referencing` API (jsonschema >= 4.18); fall back to RefResolver.
    make_validator = None
    try:
        from referencing import Registry, Resource
        registry = Resource.from_contents(schema) @ Registry()

        def make_validator(name):
            return Draft202012Validator({"$ref": "%s#/$defs/%s" % (schema_id, name)}, registry=registry)
    except Exception:
        import warnings
        from jsonschema.validators import RefResolver
        warnings.filterwarnings("ignore", category=DeprecationWarning)
        resolver = RefResolver(base_uri=schema_id, referrer=schema,
                               store={schema_id: schema, "wrap-v1.schema.json": schema})

        def make_validator(name):
            return Draft202012Validator({"$ref": "%s#/$defs/%s" % (schema_id, name)}, resolver=resolver)

    with open(SPEC_PATH, "r", encoding="utf-8") as f:
        text = f.read()

    examples = extract_examples(text)

    failures = 0
    missing_defs = 0
    passed = 0

    print("=" * 72)
    print("WRAP v1 example validation")
    print("spec:   %s" % SPEC_PATH)
    print("schema: %s" % SCHEMA_PATH)
    print("=" * 72)

    for name, lineno, blob in examples:
        tag = "%-32s L%-5d" % (name, lineno)
        if name not in defs:
            print("FAIL  %s  no such $defs key" % tag)
            missing_defs += 1
            failures += 1
            continue
        try:
            doc = json.loads(blob)
        except Exception as e:
            print("FAIL  %s  JSON parse error: %s" % (tag, e))
            failures += 1
            continue
        validator = make_validator(name)
        errs = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
        if errs:
            e = errs[0]
            loc = "/".join(str(p) for p in e.path) or "(root)"
            print("FAIL  %s  at %s: %s" % (tag, loc, e.message))
            failures += 1
        else:
            print("PASS  %s" % tag)
            passed += 1

    print("-" * 72)
    chain_ok, chain_detail = audit_chain_selftest(examples)
    print("%s  audit hash-chain self-test (%s)" % ("PASS " if chain_ok else "FAIL ", chain_detail))
    if not chain_ok:
        failures += 1

    print("-" * 72)
    print("SUMMARY: %d example(s) found, %d passed, %d failed (unknown-def: %d), chain self-test: %s"
          % (len(examples), passed, failures, missing_defs, "PASS" if chain_ok else "FAIL"))

    if len(examples) == 0:
        print("RESULT: FAIL -- zero examples found")
        return 1
    if failures:
        print("RESULT: FAIL")
        return 1
    print("RESULT: PASS -- all %d examples valid" % len(examples))
    return 0


if __name__ == "__main__":
    sys.exit(main())
