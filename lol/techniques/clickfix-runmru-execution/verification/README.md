# ClickFix RunMRU execution verification

Iteration 2 verifies four benign ClickFix execution forms on win10inv
(`192.168.1.70`) against kali (`192.168.4.50:8080`) during
`2026-12-10T14:20:49Z`–`14:21:21Z`: remote HTA, a direct PowerShell
WebClient download cradle, a cmd/curl downloader followed by PowerShell, and an
inline mshta vbscript scriptlet with no interpreter child.

The evidence contains 197 events from Sysmon, PowerShell Script Block and
Module Logging, and Security 4688. The primary RunMRU Sigma rule matches all
four forms. Form D deliberately demonstrates the limit of child-lineage
coverage: it writes its marker inside `mshta.exe`, so it does not match the
mshta-spawns-shell rule.

## Safety and topology

`NETWORK.md` is the authoritative topology. The target network is
`192.168.1.0/24`; kali is on `192.168.4.0/24`. The
`10.9.0.0/24` management segment was control-plane context only and was never
an attack destination.

No traffic attributable to the declared attack tools (`mshta.exe`,
`powershell.exe`, `cmd.exe`, and `curl.exe`) left the lab — they contacted only
`192.168.4.50:8080`; the only off-lab traffic was OS telemetry
(`svchost.exe -> a public DNS resolver` DNS), which the post-run `check-lab-scope.py` now
records in its manifest (EID 3 attribution, since the .21 lab has no NSM).
The supplied normalized telemetry contains all seven declared-tool EID 3
connections, each to kali, but does not include that separate manifest's
svchost event; this package therefore reports the post-run attribution without
claiming it is re-derived from `clickfix-telemetry.json`.

No Zeek or Suricata sensor was built. This is a documented
**LAB-CAPABILITY**; see
[lab-capabilities.md](../../../../playbooks/lab-capabilities.md). The network
dimension here is endpoint-only Sysmon EID 3/EID 22, supplemented by the kali
callback log.

## Artifacts

- `sigma/registry_set_clickfix_runmru_download.yml` — primary cross-form
  RunMRU coverage; matches Forms A, B, C, and D.
- `sigma/proc_creation_mshta_spawns_shell.yml` — supporting lineage coverage;
  matches Form A and explicitly does not match Form D.
- `sigma/proc_creation_runmru_split_var_encoded_powershell.yml` — supporting
  split-variable and encoded-PowerShell coverage; matches Form A.
- `sigma/proc_creation_cmd_child_http_download_to_file.yml` — supporting
  behavior-based T1105 coverage; matches Form C without requiring a named
  downloader.
- `scenarios.md` — verified forms, ATT&CK mappings, scope, limitations, and
  clearly separated future scenarios.
- `verification.json` — structured environment, launch actions, record-level
  evidence, rule precision, safety, and upstream disposition.
- `evidence/clickfix-telemetry.json` — 197 normalized Windows events used for
  authoring.
- `evidence/kali-callback.log` — operator-side HTTP callback record.
- `evidence/SHA256SUMS.txt` — SHA-256 values for the declared benign payloads
  `evidence/payloads/verify.hta`, `server.py`, and `stage1-decoded.ps1`.

The three files under `evidence/payloads/` are not present in this supplied
working copy, so the listed hashes could not be recomputed locally. No payload
content was inferred or recreated.

## Important interpretation limits

The Proxmox guest agent launched a PowerShell trigger as SYSTEM. Consequently,
the top process for each form is parented by that PowerShell trigger, not
`explorer.exe`, and the modeled RunMRU values are under `HKU\.DEFAULT` rather
than `HKU\<SID>`. The independent EID 13 values establish the RunMRU provenance
artifact, but they do not prove a human paste.

FileFix is not covered by the primary rule because an Explorer address-bar
paste creates no RunMRU artifact. A genuine interactive Run-dialog test and a
WebDAV/UNC mapping test also remain future work. All four rules are
experimental, and precision remains provisional pending clean-corpus audit.
