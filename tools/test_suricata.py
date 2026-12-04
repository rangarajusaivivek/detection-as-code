#!/usr/bin/env python3
"""Replay pcaps through Suricata and assert alert counts per SID.

suricata/netsupport.rules is the live rule set. suricata/regression/v1_report.rules
is the version first published in the incident report, kept so the tests show what
it got wrong (a lookalike-domain false positive, blindness to a changed User-Agent).

The fixtures are SYNTHETIC (suricata/make_fixtures.py): they reproduce the documented
shape of the C2 traffic, not its real payloads. They are test inputs, not evidence.

Usage:
  python tools/test_suricata.py              # fixtures
  python tools/test_suricata.py --real PATH  # the real 2026-11-10 exercise capture
"""
import argparse, collections, json, os, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SURI = os.path.join(ROOT, "suricata")
FIX = os.path.join(SURI, "fixtures")
RULESETS = {"v1_original.rules": os.path.join(SURI, "regression", "v1_report.rules"),
            "v2_netsupport.rules": os.path.join(SURI, "netsupport.rules")}

# (pcap, ruleset) -> {sid: expected_count}; None = "at least 1"; 0 = must not fire
EXPECT = {
    ("fixture_01_incident_shape.pcap", "v1_original.rules"): {1000001: 125, 1000002: 1},
    ("fixture_01_incident_shape.pcap", "v2_netsupport.rules"): {1000001: 125, 1000002: 1, 1000004: 125, 1000005: 2, 1000006: 1},
    ("fixture_02_negatives.pcap", "v1_original.rules"): {1000001: 0, 1000002: 2},   # documents the v1 false positive
    ("fixture_02_negatives.pcap", "v2_netsupport.rules"): {1000001: 0, 1000002: 1, 1000004: 0, 1000005: 0},
    ("fixture_03_ua_changed.pcap", "v1_original.rules"): {1000001: 0, 1000002: 0},  # v1 blind to a UA change
    ("fixture_03_ua_changed.pcap", "v2_netsupport.rules"): {1000001: 0, 1000004: 4, 1000005: 1},
}
# Against the real capture: values from the report (125 POSTs, 2 gateway replies, 1 PowerShell fetch)
EXPECT_REAL = {"v2_netsupport.rules": {1000001: 125, 1000002: None, 1000003: None, 1000004: 125, 1000005: 2, 1000006: None}}


def run(pcap, rules):
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["suricata", "-r", pcap, "-S", rules, "-l", d, "-k", "none",
                        "--set", "outputs.1.eve-log.types.0.alert.payload=no"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        sids, types = collections.Counter(), collections.Counter()
        with open(os.path.join(d, "eve.json")) as f:
            for line in f:
                e = json.loads(line)
                types[e["event_type"]] += 1
                if e["event_type"] == "alert":
                    sids[e["alert"]["signature_id"]] += 1
        return sids, types


def check(got, want):
    bad = []
    for sid, n in want.items():
        g = got.get(sid, 0)
        ok = g >= 1 if n is None else g == n
        if not ok:
            bad.append(f"sid {sid}: expected {'>=1' if n is None else n}, got {g}")
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--real", help="path to 2026-11-10-traffic-analysis-exercise.pcap")
    a = ap.parse_args()
    cases = ([(a.real, r, w) for r, w in EXPECT_REAL.items()] if a.real else
             [(os.path.join(FIX, p), r, w) for (p, r), w in EXPECT.items()])
    failed = 0
    for pcap, rs, want in cases:
        got, types = run(pcap, RULESETS[rs])
        bad = check(got, want)
        failed += bool(bad)
        print(f"[{'ok' if not bad else 'FAIL'}]   {os.path.basename(pcap):34s} {rs:22s} alerts={dict(sorted(got.items()))}")
        print(f"       eve records: flow={types.get('flow',0)} http={types.get('http',0)} dns={types.get('dns',0)}")
        for b in bad:
            print("       ->", b)
    print(f"\n{len(cases)-failed}/{len(cases)} cases passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
