# Real-capture data

`c2_requests.tsv` is every C2 POST from the real exercise capture
(`2026-11-10-traffic-analysis-exercise.pcap`, SHA-256
`b52bd2a4ec9d747266206e10df01283197cc3e8ace8af20f1c1e5fb8f0b61533`), extracted with
tshark. Columns: epoch, frame.len, tcp.len, Content-Length, method, URI. It comes from
[portproof](https://github.com/rangarajusaivivek/portproof/tree/main/evidence/real_capture),
where the capture was processed. The capture itself is not committed.

This is real data, not a fixture. It contains the attacker's IP in its raw form, because
it is tool output.

`python tools/test_beacon_hunt.py --requests suricata/real_capture/c2_requests.tsv`
runs the beaconing hunt on these real request times.
