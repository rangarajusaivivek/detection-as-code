# PROGRESS — SOC Home Lab

Status as of 29 Nov 2026: Step 0 done; nothing else built. Every step must end in its artefact before it is marked done.
Order: Step 0 → Phase 0 Steps 1–7 → Phase 1 → 2 → 3 → 4 → 5.
Status values: not started | in progress | done (with commit link + date) | blocked (reason)

| # | Step | Required artefact | Status |
|---|---|---|---|
| 0 | Publish the 4 VPN Sigma rules (blocker) | 4 Sigma `.yml` rules public in one home repo, pySigma CI green | done 2026-11-29: [rules/vpn](https://github.com/rangarajusaivivek/detection-as-code/tree/main/rules/vpn), pySigma CI green, commit 2844c5b. Rules experimental, unmeasured |
| 0.1 | OPNsense up, WAN + LAN working | Scaffolding only; note VM spec + interface map in README | not started |
| 0.2 | Segmentation (7 rule groups) + config export | OPNsense config XML committed + README per rule group + hand-test results (what actually happened) | not started |
| 0.3 | Suricata IDS mode, ET Open, EVE JSON | Suricata config committed + sample `eve.json` alert from Kali port scan | not started |
| 0.4 | Ship logs to Splunk | `inputs.conf`/syslog config committed + screenshot of `sourcetype=opnsense:filterlog` and `sourcetype=suricata` returning rows | not started |
| 0.5 | Generate test traffic from Kali → DMZ | `ground-truth-log.csv` (timestamp per run) + Splunk JSON export of the labelled window | not started |
| 0.6 | Port Sigma rules to firewall/Suricata logs | `rules/firewall/*.yml` + SPL, CI green, fired/FP/FN per rule recorded | not started |
| 0.7 | Measure + honest write-up | Measurement sheet (precision/recall per rule) + write-up with misses, linked from README | not started |
| 1 | Endpoint telemetry (Win 11 + Sysmon + UF, Ubuntu + auditd) | Sysmon config as code, endpoint logs in Splunk, first endpoint detection firing on real data, ground truth logged | not started |
| 2 | Identity (AD DC, 5–10 users, GPOs) | AD lab documented as code, identity detections (4625/4624/4672/4769, Sysmon 1/3/22), measured recall | not started |
| 3 | Detection-as-code v2 | One library: 4 VPN + 4 firewall + 6 endpoint/AD = 14 rules, CI green, precision/recall in measurement sheet | not started |
| 4 | SOC automation + IR | 3 one-page IR playbooks with lab examples + one automation path (n8n or Python) + triage-time and FP-review measurements | not started |
| 5 | Honeypot + threat intel (optional, DMZ only) | 2-week honeypot log summary, IOCs observed, what fired / what did not | not started |

## Measured numbers
None yet. Resume/portfolio lines stay as [N]/[X] placeholders, status "in progress", until filled from the measurement sheet.

## Log
<!-- one line per completed step: YYYY-MM-DD | step | artefact | commit -->
2026-11-29 | Step 0 | 4 VPN Sigma rules (experimental, unmeasured) in rules/vpn/, pySigma CI green | 2844c5b

## Open file conflicts (resolve before the step that needs them)
1. **Rule count (Steps 0.5–0.6, Phase 3).** Guide Step 5 says "four techniques" but lists five; Step 6 says "five patterns"; Phase 3 counts 4 firewall rules. Likely: 4 ported rules, with ET signatures covering service enumeration / web scan.
2. **What Step 0.6 writes.** Hardware note says "write Sigma for gaps"; guide and PDF say port the 4 VPN rules.
3. **Where rules live.** ~~Guide says the existing `detection-as-code` repo, which is not public.~~ Resolved 29 Nov: rules home is a new public detection-as-code repo (chosen on the VPN rules thread). `rules/firewall/` goes there.
4. **Management segment missing (Step 0.1).** VM has 3 NICs (WAN, VMnet1 corporate, VMnet2 DMZ); no NIC/VLAN for VLAN 99 Management where Splunk lives.
5. **Outbound policy (Step 0.2).** Hardware note says "default-deny outbound"; guide says default-deny inbound on WAN with corporate → internet allowed.
6. **Bulk-transfer target (Step 0.5).** WAN is bridged to the real home LAN; the DMZ "external IP" for the bulk transfer should be a lab VM (Kali), not the internet.
7. **Missing referenced files.** SOC_HOME_LAB.md points to WEEKEND_PLAN.md for Phase 0, and the PDF is Document 1 of 2; neither WEEKEND_PLAN.md nor Document 2 is in the project. Treating FIREWALL_LAB_complete_guide.md as the Phase 0 source.
