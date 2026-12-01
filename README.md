# detection-as-code

[![detections](https://github.com/rangarajusaivivek/detection-as-code/actions/workflows/detections.yml/badge.svg)](https://github.com/rangarajusaivivek/detection-as-code/actions/workflows/detections.yml)

Sigma rules for VPN session telemetry, validated and tested on every push.
This is the detection library for my SOC Home Lab.

The rules are the source of truth. CI converts them to Splunk SPL and runs them
against sample logs, so a rule that does not parse, or that stops matching what
it is supposed to match, fails the build rather than failing silently in
production.

## Why this exists

I wrote four rules for a [VPN anomaly detector](https://github.com/rangarajusaivivek/VPN-Anomaly-Detector)
and shipped them with the project. Later I measured that detector properly and
found three defects, all of the same kind: a threshold chosen in the abstract and
never compared against the data it had to fire on. No rule could raise an alert
on its own, because the scoring capped the whole rule layer at 0.14 against a
0.65 alert threshold. One rule tested for more than ten sessions a day against
synthetic data that almost never got there.

Writing a rule is easy. Knowing it still fires is the work. That is what this
repository automates.

Write-up: [A rule that converts is not a rule that works](https://rangarajusaivivek.github.io/writing/detection-as-code.html).

## Rules

| Rule | Fires on | Level |
| --- | --- | --- |
| [`vpn_offhours_session`](rules/vpn/vpn_offhours_session.yml) | Session established 00:00–03:59 | medium |
| [`vpn_rapid_disconnect`](rules/vpn/vpn_rapid_disconnect.yml) | Session shorter than 30 seconds | medium |
| [`vpn_long_session_exfil`](rules/vpn/vpn_long_session_exfil.yml) | Session over 8 hours **and** over 500 MB outbound | high |
| [`vpn_session_burst`](rules/vpn/vpn_session_burst.yml) | More than 10 session starts for one account in a day | high |

Rules live under `rules/<log source>/`; the validator and test harness pick up
every `.yml` below `rules/`.

The burst rule is a Sigma **correlation** over a base rule, not a pipe
aggregation. pySigma dropped pipe syntax, and the validator here rejects it,
which is how I found out my first version of that rule was invalid.

## What CI does

**`tools/validate.py`** loads every rule, converts it with the Splunk backend,
and prints the generated SPL. Any rule that fails to parse or convert fails the
build.

```
[ok]   vpn/vpn_long_session_exfil.yml
       event_type="session_end" duration_sec>=28800 bytes_sent>=500000000
[ok]   vpn/vpn_offhours_session.yml
       event_type="session_start" (hour IN (0, 1, 2, 3))
[ok]   vpn/vpn_rapid_disconnect.yml
       event_type="session_end" duration_sec<30
[ok]   vpn/vpn_session_burst.yml
       event_type="session_start"
       | bin _time span=1d
       | stats count as event_count by _time user
       | search event_count > 10

4 rule(s) converted, 0 failed
```

**`tools/test_rules.py`** evaluates the rules' detection logic against
`tests/logs/*.jsonl` and asserts, for every event, exactly which rules should
fire. Each event carries its own `expect` list, so a rule that starts matching
something it should not is caught as well as one that stops matching what it
should.

```
[ok]   correlation 'VPN session burst from one account' fired for ['mallory@corp.com', 'trent@corp.com']
       counts seen -> alice@corp.com on 2026-02-02: 9, mallory@corp.com on 2026-02-01: 12, peggy@corp.com on 2026-02-04: 10, trent@corp.com on 2026-02-03: 11

13 check(s) run, 0 failed
```

## The boundary cases are the point

Every threshold is tested on both sides, because that is where the bugs were:

| Case | Expected |
| --- | --- |
| Off-hours at hour 3 | fires |
| Off-hours at hour 4 | does **not** fire |
| Session of 29 seconds | fires |
| Session of 30 seconds | does **not** fire |
| 8 hours exactly, 500 MB exactly | fires |
| Long session, low outbound | does **not** fire |
| High outbound, short session | does **not** fire |
| 12 sessions in a day | correlation fires |
| 11 sessions in a day | correlation fires |
| 10 sessions in a day | correlation does **not** fire |
| 9 sessions in a day | correlation does **not** fire |

## Run it locally

```bash
pip install -r requirements.txt
python tools/validate.py
python tools/test_rules.py
```

## Scope and limits

`tools/test_rules.py` implements the Sigma subset these rules use: field
equality, value lists, the `|lt` and `|gte` modifiers, and `event_count`
correlations with `group-by` over a one-day timespan. It raises on anything
outside that subset rather than passing it quietly, so the harness cannot give a
rule a free pass it has not actually checked. It is not a general Sigma engine
and is not meant to replace one; it exists so that these rules are tested rather
than assumed.

Known gaps:

- A correlation condition other than `gt` (for example `gte`) fails the build
  with a `KeyError` rather than the harness's clean "unsupported" error.

## Planned

- `rules/firewall/` — the same patterns ported to OPNsense filterlog and Suricata EVE
- Endpoint (Sysmon) and identity (AD) rules

Author: Sai Vivek Rangaraju
