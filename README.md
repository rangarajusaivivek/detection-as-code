# detection-as-code

Sigma detection rules, validated with pySigma in CI and converted to Splunk SPL.
This is the detection library for my SOC Home Lab.

**Status: in progress.** Rules are `status: experimental`. None has been measured
against labelled lab traffic yet; precision/recall will be added per rule once measured.

## Rules

| Rule | Pattern | Source |
|---|---|---|
| [vpn_long_session](rules/vpn/vpn_long_session.yml) | VPN session longer than 8 h | FUVCT rule engine |
| [vpn_off_hours_session](rules/vpn/vpn_off_hours_session.yml) | Session starts before 06:00 or after 22:00 | FUVCT rule engine |
| [vpn_rapid_disconnect](rules/vpn/vpn_rapid_disconnect.yml) | Session ends in under 30 s | FUVCT rule engine |
| [vpn_session_burst](rules/vpn/vpn_session_burst.yml) | More than 10 sessions per user in 24 h (correlation) | FUVCT rule engine |

The four VPN rules are Sigma ports of the hard rules in
[VPN-Anomaly-Detector](https://github.com/rangarajusaivivek/VPN-Anomaly-Detector)
(`detector/anomaly_detector.py`). There they are risk boosts alongside an Isolation
Forest and per-user z-score; here each one is a standalone detection.

### Log source

`product: vpn`, `category: session`, one event per session with fields
`timestamp`, `user`, `src_ip`, `dst_ip`, `duration_sec`, `bytes_sent`, `bytes_recv`.
`vpn_off_hours_session` also needs `hour_of_day`, derived from the session start at ingest.

## Validate locally

```bash
pip install sigma-cli pysigma-backend-splunk
sigma check rules/
sigma convert -t splunk --without-pipeline rules/
```

## Planned

- `rules/firewall/` — the same four patterns ported to OPNsense filterlog and Suricata EVE
- endpoint (Sysmon) and identity (AD) rules
