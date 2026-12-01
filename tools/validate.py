#!/usr/bin/env python3
"""Validate every Sigma rule in rules/ and convert each to Splunk SPL.

Exit 1 on any failure so CI fails the push. Correctness of a rule's logic is a
separate question, answered by tools/test_rules.py against sample logs.
"""
import sys, pathlib
from sigma.collection import SigmaCollection
from sigma.backends.splunk import SplunkBackend

RULES = pathlib.Path(__file__).resolve().parent.parent / "rules"
backend = SplunkBackend()
failures, converted = [], []

for path in sorted(RULES.rglob("*.yml")):
    try:
        collection = SigmaCollection.load_ruleset([path])
        for query in backend.convert(collection):
            converted.append((path.relative_to(RULES).as_posix(), query))
    except Exception as exc:
        failures.append((path.relative_to(RULES).as_posix(), f"{type(exc).__name__}: {exc}"))

for name, query in converted:
    print(f"[ok]   {name}\n       {query}")
for name, err in failures:
    print(f"[FAIL] {name}\n       {err}")

print(f"\n{len(converted)} rule(s) converted, {len(failures)} failed")
sys.exit(1 if failures else 0)
