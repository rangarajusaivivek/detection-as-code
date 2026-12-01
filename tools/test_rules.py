#!/usr/bin/env python3
"""Run the Sigma rules against sample logs and assert what each one matches.

A rule that converts cleanly can still be wrong. This evaluates the rules'
detection logic directly against JSONL events and checks every event against
the rules it is expected to trigger, including the boundary cases either side
of each threshold.

Supports the Sigma subset these rules use: field equality, value lists, the
|lt, |lte, |gt and |gte modifiers, and event_count correlations with
group-by, a 1d timespan and a single gt/gte/lt/lte/eq/neq count condition. Anything
outside that subset raises rather than silently passing.
"""
import json, pathlib, sys
from collections import defaultdict
from datetime import datetime

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
RULES, LOGS = ROOT / "rules", ROOT / "tests" / "logs"


def match_field(event, key, expected):
    if "|" in key:
        field, mod = key.split("|", 1)
    else:
        field, mod = key, None
    actual = event.get(field)
    if actual is None:
        return False
    if mod == "lt":
        return actual < expected
    if mod == "lte":
        return actual <= expected
    if mod == "gt":
        return actual > expected
    if mod == "gte":
        return actual >= expected
    if mod is not None:
        raise ValueError(f"unsupported Sigma modifier: |{mod}")
    if isinstance(expected, list):
        return actual in expected
    return actual == expected


def match_block(event, block):
    return all(match_field(event, k, v) for k, v in block.items())


def evaluate(event, detection):
    cond = detection["condition"]
    if "|" in cond:
        raise ValueError("pipe aggregation is deprecated; use a correlation")
    names = [t for t in cond.replace("(", " ").replace(")", " ").split()
             if t not in ("and", "or", "not")]
    expr = cond
    for name in names:
        expr = expr.replace(name, str(match_block(event, detection[name])))
    return eval(expr, {"__builtins__": {}}, {"True": True, "False": False})


COUNT_OPS = {
    "gt": lambda n, t: n > t,
    "gte": lambda n, t: n >= t,
    "lt": lambda n, t: n < t,
    "lte": lambda n, t: n <= t,
    "eq": lambda n, t: n == t,
    "neq": lambda n, t: n != t,
}


def count_condition(condition):
    """Return a predicate for a correlation condition such as {gt: 10}.

    Exactly one operator, matching what the pySigma Splunk backend converts.
    Anything else raises rather than silently evaluating to false.
    """
    if not isinstance(condition, dict) or len(condition) != 1:
        raise ValueError(f"unsupported correlation condition (need exactly one operator): {condition!r}")
    (op, threshold), = condition.items()
    if op not in COUNT_OPS:
        raise ValueError(f"unsupported correlation condition operator: {op}")
    return lambda n: COUNT_OPS[op](n, threshold)


def load_rules():
    plain, correlations, by_name = {}, [], {}
    for path in sorted(RULES.rglob("*.yml")):
        for doc in yaml.safe_load_all(path.read_text()):
            if not doc:
                continue
            if "correlation" in doc:
                correlations.append(doc)
            else:
                key = doc.get("name") or path.stem
                plain[key] = doc
                by_name[key] = doc
    return plain, correlations, by_name


def run():
    plain, correlations, by_name = load_rules()
    failures, checked = [], 0

    # Per-event rules
    for fname in ("positives.jsonl", "negatives.jsonl"):
        for line in (LOGS / fname).read_text().splitlines():
            if not line.strip():
                continue
            event = json.loads(line)
            expected = set(event.get("expect", []))
            fired = {name for name, rule in plain.items()
                     if rule.get("level") != "informational"
                     and evaluate(event, rule["detection"])}
            checked += 1
            if fired != expected:
                failures.append(
                    f"{fname}:{event['_case']}  expected {sorted(expected) or '[]'}, "
                    f"got {sorted(fired) or '[]'}"
                )

    # Correlations
    events = [json.loads(l) for l in (LOGS / "burst.jsonl").read_text().splitlines() if l.strip()]
    for corr in correlations:
        c = corr["correlation"]
        if c["type"] != "event_count":
            raise ValueError(f"unsupported correlation type: {c['type']}")
        if c.get("timespan") != "1d":
            raise ValueError(f"this harness only implements a 1d timespan, got {c.get('timespan')}")
        base = [by_name[n] for n in c["rules"]]
        fires = count_condition(c["condition"])
        buckets = defaultdict(int)
        for event in events:
            if not any(evaluate(event, b["detection"]) for b in base):
                continue
            day = datetime.fromisoformat(event["timestamp"]).date()
            key = tuple([event[g] for g in c["group-by"]] + [day])
            buckets[key] += 1
        triggered = {k[0] for k, n in buckets.items() if fires(n)}
        checked += 1
        expect_users = {"mallory@corp.com", "trent@corp.com"}
        if triggered != expect_users:
            failures.append(
                f"burst.jsonl:{corr['title']}  expected {sorted(expect_users)}, got {sorted(triggered)}"
            )
        else:
            counts = ", ".join(f"{k[0]} on {k[-1]}: {n}" for k, n in sorted(buckets.items()))
            print(f"[ok]   correlation '{corr['title']}' fired for {sorted(triggered)}")
            print(f"       counts seen -> {counts}")

    for f in failures:
        print(f"[FAIL] {f}")
    print(f"\n{checked} check(s) run, {len(failures)} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(run())
