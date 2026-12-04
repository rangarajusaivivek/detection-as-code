# detection-as-code

[![detections](https://github.com/rangarajusaivivek/detection-as-code/actions/workflows/detections.yml/badge.svg)](https://github.com/rangarajusaivivek/detection-as-code/actions/workflows/detections.yml)

Sigma and Suricata rules, validated and tested on every push.
This is the detection library for my SOC Home Lab: VPN session telemetry, and
NetSupport RAT command-and-control from an incident investigation.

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

| [`proxy_netsupport_rat_checkin`](rules/proxy/proxy_netsupport_rat_checkin.yml) | NetSupport Manager User-Agent, or POST to `/fakeurl.htm` | high |
| [`proxy_powershell_useragent`](rules/proxy/proxy_powershell_useragent.yml) | Outbound HTTP with a Windows PowerShell User-Agent | medium |
| [`proc_netsupport_client_userwritable_path`](rules/windows/proc_netsupport_client_userwritable_path.yml) | NetSupport `client32.exe` (or a renamed copy) running from AppData, ProgramData, Temp or Public | high |

Rules live under `rules/<log source>/`; the validator and test harness pick up
every `.yml` below `rules/`.

## NetSupport RAT: Suricata rules and hunts

These come from my incident report on the
[2026-11-10 malware-traffic-analysis.net exercise](https://malware-traffic-analysis.net/2026/11/10/index.html):
a NetSupport RAT that beaconed for two hours over plaintext HTTP on TCP 443. The exercise is a public
training case, not a production incident.

When I tested the detections I had published in that report, three were wrong:

- **The beaconing hunt could not see this beacon.** It ran on Zeek `conn.log`,
  which writes one record per connection when the connection ends. This RAT
  kept one TCP connection open for 2h02m, so the hunt saw one record where it
  needed twenty. The [rewritten hunt](hunts/splunk/netsupport_hunts.spl) works on
  per-request `http.log` and measures how regular the gaps are.
- **The C2-domain rule matched lookalikes.** `content:"dasiiiitt.com"; endswith;`
  also matches `notdasiiiitt[.]com`. Fixed with `dotprefix`.
- **Every C2 rule depended on the User-Agent or an IOC.** Two new rules key on the
  NetSupport protocol itself: the `CMD=POLL|ENCD` request body and the
  `NetSupport Gateway` server banner.

| SID | Detects | Type |
| --- | --- | --- |
| 1000001 | POST `/fakeurl.htm` with NetSupport Manager User-Agent, any port | behaviour + UA |
| 1000002 | DNS for the C2 domain and its subdomains, not lookalikes | IOC |
| 1000003 | DNS for the delivery domain | IOC |
| 1000004 | POST body starting `CMD=POLL` / `CMD=ENCD` (same match that fired 125/125 on the real capture) | protocol |
| 1000005 | `NetSupport Gateway` server banner | protocol |
| 1000006 | PowerShell User-Agent on outbound HTTP | policy / hunt |

[`suricata/regression/v1_report.rules`](suricata/regression/v1_report.rules) is the
version first published in the report, kept so the tests show what it got wrong.

**The fixtures are synthetic.** [`suricata/make_fixtures.py`](suricata/make_fixtures.py)
builds pcaps with the documented shape of the C2 traffic: 125 POSTs on one
connection to TCP 443, two gateway replies then ACKs only, a ~60 second cadence.
External addresses are RFC 5737 documentation ranges and the request bodies are
placeholders. They test rule logic. They are not evidence, and validating the
rules on the real exercise capture is a separate step:

```bash
python tools/test_suricata.py --real /path/to/2026-11-10-traffic-analysis-exercise.pcap
python tools/test_beacon_hunt.py /path/to/2026-11-10-traffic-analysis-exercise.pcap
```

```
[ok]   fixture_01_incident_shape.pcap     v2_netsupport.rules    alerts={1000001: 125, 1000002: 1, 1000004: 125, 1000005: 2, 1000006: 1}
[ok]   fixture_02_negatives.pcap          v1_original.rules      alerts={1000002: 2}
[ok]   fixture_02_negatives.pcap          v2_netsupport.rules    alerts={1000002: 1}
[ok]   fixture_03_ua_changed.pcap         v1_original.rules      alerts={}
[ok]   fixture_03_ua_changed.pcap         v2_netsupport.rules    alerts={1000004: 4, 1000005: 1}
6/6 cases passed

v1 hunt (connection log): MISSES the beacon (needs >= 20 buckets)
v2 hunt (per-request log): requests 125, median gap 60.1 s, regularity 0.99 -> DETECTS
```

### What has touched real traffic, and what hasn't

The fixtures test logic. Two pieces of real evidence from
[portproof](https://github.com/rangarajusaivivek/portproof/tree/main/evidence/real_capture),
where the real capture was processed, test more than that:

| Check | Real data | Result |
| --- | --- | --- |
| Beaconing hunt, v1 (connection log) | the C2 is one TCP connection carrying 29,248 B of payload | **misses**: one record, and it fails `up_bytes < 2000` |
| Beaconing hunt, v2 (per-request log) | the 125 real request times, [`suricata/real_capture/c2_requests.tsv`](suricata/real_capture/c2_requests.tsv) | **detects**: median gap 60.1 s, regularity 0.98, 122 min. Runs in CI |
| NetSupport body rule (sid 1000004) | portproof's sid 1000012 uses the same match, `/^CMD=(POLL\|ENCD)/`, and fired on **125/125** real C2 requests | rev 2 adopts that exact pcre. rev 1 required a newline after the verb, which was never confirmed |
| Check-in, banner, DNS, PowerShell rules | portproof's equivalents fired 125, 2, 1 + 1 and 1 times on the real capture | the counts these rules are built to produce |

**Not yet done:** replaying the real pcap through *these* rule files. The table
above is evidence from equivalent rules and real request data, not that run.
The command is `python tools/test_suricata.py --real <pcap>`.

One thing testing taught me that I did not expect: Suricata writes the `http`
EVE record for a request that never gets a reply when the flow ends, not when
the request is made. In the fixture, 126 HTTP records carried 4 distinct
timestamps. This RAT's gateway stops replying after two responses, so timing
analysis has to come from Zeek `http.log`, whose `ts` is the request time, and
not from Suricata's HTTP records.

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

A second job, **`suricata`**, installs Suricata on Ubuntu 24.04, checks rule
syntax, replays the fixtures through both rule sets
(**`tools/test_suricata.py`**), and checks that the beaconing-hunt logic gives
the documented result (**`tools/test_beacon_hunt.py`**).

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
| POST `/fakeurl.htm` | fires |
| GET `/fakeurl.htm`, `/fakeurl.html`, `/fakeurl.htm/next` | does **not** fire |
| `NetSupport Manager/1.3` and `netsupport manager/1.3` | fire |
| `NetSupport Manager` later in the User-Agent | does **not** fire |
| `client32.exe` under AppData, or renamed under ProgramData | fires |
| `client32.exe` under Program Files | does **not** fire |
| PowerShell 7 User-Agent (`PowerShell/7.x`) | does **not** fire: a known gap, kept as a test |

## Run it locally

```bash
pip install -r requirements.txt
python tools/validate.py
python tools/test_rules.py

# Suricata job (needs suricata 7.x and scapy)
python tools/test_suricata.py
python tools/test_beacon_hunt.py
```

## Scope and limits

`tools/test_rules.py` implements the Sigma subset these rules use: field
equality, value lists, the `|lt`, `|lte`, `|gt` and `|gte` modifiers, the
case-insensitive string modifiers `|startswith`, `|endswith` and `|contains`,
selections written as a list of maps, and
`event_count` correlations with `group-by` over a one-day timespan and a single
`gt`, `gte`, `lt`, `lte`, `eq` or `neq` count condition. It raises on anything
outside that subset rather than passing it quietly, so the harness cannot give a
rule a free pass it has not actually checked. It is not a general Sigma engine
and is not meant to replace one; it exists so that these rules are tested rather
than assumed.

## Planned

- Validate the NetSupport rules on the real exercise capture and record the output here
- `rules/firewall/` — the VPN patterns ported to OPNsense filterlog and Suricata EVE
- Endpoint (Sysmon) and identity (AD) rules

Author: Sai Vivek Rangaraju
