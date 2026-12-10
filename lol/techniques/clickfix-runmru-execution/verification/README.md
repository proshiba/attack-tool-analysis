# ClickFix RunMRU execution verification

This package verifies the endpoint-visible execution invariants of a benign,
lab-internal ClickFix chain: a suspicious command stored in RunMRU, remote HTA
execution through mshta, an mshta-to-cmd lineage, split-variable PowerShell
assembly, and an encoded staged PowerShell payload.

The evidence contains 128 events from verification-grade Sysmon, PowerShell
Script Block/Module Logging, and Security 4688. It covers the run on win10inv
(`192.168.1.70`) against kali (`192.168.4.50:8080`) from
`2026-12-10T12:38:52Z` to `2026-12-10T12:39:07Z`. All destinations were
lab-internal; no public address was used.

Artifacts:

- `sigma/registry_set_clickfix_runmru_download.yml` — primary RunMRU coverage.
- `sigma/proc_creation_mshta_spawns_shell.yml` — supporting mshta child-lineage coverage.
- `sigma/proc_creation_runmru_split_var_encoded_powershell.yml` — supporting split-variable and encoded-PowerShell coverage.
- `scenarios.md` — verified flow, ATT&CK mapping, constraints, and future tests.
- `verification.json` — structured environment, actions, evidence, rule precision, and upstream disposition.
- `evidence/clickfix-telemetry.json` — the supplied normalized telemetry used for authoring.

The three rules are experimental and their precision is provisional pending
the independent clean-corpus audit. Generic mshta plus HTTP(S) command-line
coverage is left to the SigmaHQ `proc_creation_win_mshta_http_*` family for
adopt-and-measure rather than duplicated locally.

Important limits: the trigger ran via the Proxmox guest agent as SYSTEM, so
mshta's outer parent was the PowerShell trigger and RunMRU was under
`HKU\.DEFAULT`; the faithful inner chain was `mshta -> cmd -> powershell`. No
Zeek or Suricata data exists, so HTTP headers and an MSIE/Trident User-Agent
were not observed or used for detection.
