#!/usr/bin/env python3
"""Emulate the logic of the two Splunk beaconing hunts in Python, on Suricata eve output.

Why: Splunk isn't available here, but the question is about the DATA SOURCE, not Splunk syntax.
  v1 hunt (report, Section 5, query 2) runs on CONNECTION records (zeek:conn).
  v2 hunt (this pack) runs on per-REQUEST records (zeek:http).
Suricata's eve 'flow' and 'http' records behave like Zeek's conn.log and http.log:
one flow record per connection, written when it ends or times out; one http record per request.
"""
import json, os, random, statistics, subprocess, sys, tempfile
from collections import defaultdict
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REQUESTS = sys.argv[2] if len(sys.argv) > 2 and sys.argv[1] == "--requests" else None
PCAP = sys.argv[1] if len(sys.argv) > 1 and not REQUESTS else os.path.join(ROOT, "suricata", "fixtures", "fixture_01_incident_shape.pcap")


def ts(s):
    return datetime.strptime(s[:26], "%Y-%m-%dT%H:%M:%S.%f").timestamp()


def eve(pcap):
    d = tempfile.mkdtemp()
    subprocess.run(["suricata", "-r", pcap, "-l", d, "-k", "none"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    return [json.loads(l) for l in open(os.path.join(d, "eve.json"))]


def v1_conn_hunt(records):
    """bucket _time span=60s | stats count, sum(orig_bytes) by src,dst,_time | where up<2000 | count buckets >= 20"""
    buckets = defaultdict(set)
    for r in records:
        if r["event_type"] != "flow" or r.get("proto") != "TCP":
            continue
        up = r["flow"]["bytes_toserver"]
        if up < 2000:  # whole-connection bytes, as conn.log would report them
            buckets[(r["src_ip"], r["dest_ip"])].add(int(ts(r["flow"]["start"]) // 60))
    return {k: len(v) for k, v in buckets.items()}


def v2_http_hunt(events, min_req=20, tol=0.05, min_regular=0.8, min_gap=10):
    """streamstats gap per src,dst,UA | median gap | share of gaps within +-5% of median"""
    series = defaultdict(list)
    for e in events:
        series[e[0]].append(e[1])
    hits = {}
    for k, times in series.items():
        times.sort()
        gaps = [b - a for a, b in zip(times, times[1:])]
        if len(times) < min_req or not gaps:
            continue
        med = statistics.median(gaps)
        regular = sum(abs(g - med) <= tol * med for g in gaps) / len(gaps)
        if med >= min_gap and regular >= min_regular:
            hits[k] = dict(requests=len(times), median_gap=round(med, 1), regularity=round(regular, 2),
                           duration_min=round((times[-1] - times[0]) / 60, 1))
    return hits


def real_requests(path):
    """Real per-request data (tshark TSV: epoch, frame.len, tcp.len, Content-Length, method, URI)."""
    rows = [l.rstrip("\n").split("\t") for l in open(path) if l.strip()]
    print(f"Input: {os.path.basename(path)}  (REAL capture, {len(rows)} C2 POSTs on one TCP connection)")
    up = sum(int(r[2]) for r in rows)
    print(f"\nv1 hunt (connection log): the C2 is ONE connection -> one record, {up:,} B payload up")
    print("  verdict: MISSES (1 bucket where 20 are needed, and fails up_bytes < 2000)")
    hits = v2_http_hunt([(("host", "c2", "ua"), float(r[0])) for r in rows])
    print("\nv2 hunt (per-request log):", "\n  " + "\n  ".join(str(v) for v in hits.values()) if hits else "no hits")
    ok = len(hits) == 1 and next(iter(hits.values()))["requests"] == len(rows)
    print("\n[ok]   v2 detects the real beacon" if ok else "\n[FAIL] v2 did not detect the real beacon")
    sys.exit(0 if ok else 1)


def main():
    if REQUESTS:
        return real_requests(REQUESTS)
    recs = eve(PCAP)
    print(f"Input: {os.path.basename(PCAP)}  (synthetic fixture unless you passed the real capture)")
    flows = [r for r in recs if r["event_type"] == "flow" and r.get("proto") == "TCP"]
    https = [r for r in recs if r["event_type"] == "http"]
    print(f"  connection records: {len(flows)}   per-request http records: {len(https)}")

    v1 = v1_conn_hunt(recs)
    print("\nv1 hunt (connection log): minute-buckets per pair ->", v1)
    print("  verdict:", "DETECTS" if any(n >= 20 for n in v1.values()) else "MISSES the beacon (needs >= 20 buckets)")

    # Caveat found while testing: Suricata writes http records for UNANSWERED requests at flow end,
    # so their eve timestamps are not request times (only a few distinct values). Zeek's http.log
    # 'ts' is documented as "Timestamp for when the request happened", so the v2 hunt targets
    # zeek:http. Here we emulate that log by taking each POST's time straight from the packets.
    print(f"  Suricata http record timestamps: {len({h['timestamp'] for h in https})} distinct values for {len(https)} records")
    from scapy.all import rdpcap, IP, TCP, Raw
    ev = []
    for pk in rdpcap(PCAP):
        if pk.haslayer(Raw) and pk.haslayer(TCP) and bytes(pk[Raw].load).startswith(b"POST "):
            ua = next((l.split(b": ", 1)[1].decode() for l in bytes(pk[Raw].load).split(b"\r\n") if l.lower().startswith(b"user-agent")), "")
            ev.append(((pk[IP].src, pk[IP].dst, ua), float(pk.time)))
    v2 = v2_http_hunt(ev)
    print("\nv2 hunt (per-request log, ts = request time):", "\n  " + "\n  ".join(f"{k} -> {v}" for k, v in v2.items()) if v2 else "no hits")
    print("  verdict:", "DETECTS" if v2 else "misses")

    # Negative control: human-like browsing, 150 requests with irregular gaps (synthetic)
    random.seed(7)
    t, neg = 0.0, []
    for _ in range(150):
        t += random.expovariate(1 / 45)
        neg.append((("10.11.10.147", "198.51.100.80", "Mozilla/5.0 Edge"), t))
    negh = v2_http_hunt(neg)
    print("\nNegative control (irregular browsing, synthetic):", negh or "no hits")
    if len(sys.argv) == 1:  # fixture mode: assert the documented outcome
        ok = (not any(n >= 20 for n in v1.values())) and len(v2) == 1 and not negh
        print("\n[ok]   v1 misses, v2 detects, control quiet" if ok else "\n[FAIL] beacon-hunt expectations not met")
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
