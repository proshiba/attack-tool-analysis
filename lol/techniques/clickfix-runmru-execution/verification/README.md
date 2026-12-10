# ClickFix RunMRU execution verification

Iteration 3 verifies five benign ClickFix execution forms on win10inv
(`192.168.1.70`) against kali (`192.168.4.50`) during
`2026-12-10T15:08:03Z`–`15:08:43Z`: remote HTA, a direct PowerShell
WebClient cradle, a cmd/curl downloader, an inline mshta vbscript scriptlet
with no child, and a finger-protocol downloader piped to cmd.

The evidence contains 269 normalized Windows events from Sysmon, PowerShell
Script Block and Module Logging, and Security 4688. The precise RunMRU alert
tier matches all five modeled RunMRU values. This raises verified scenario
coverage from 4/8 to 5/8 (62.5%), above the 0.6 floor.

## Safety and topology

`NETWORK.md` is the authoritative topology. The target network is
`192.168.1.0/24`; kali is on `192.168.4.0/24`. The `10.9.0.0/24` management
segment was control-plane context only and was never an attack destination.

No traffic attributable to the declared attack tools
(mshta/powershell/cmd/curl/finger) left the lab — they contacted only
192.168.4.50 (ports 8080/79); the only off-lab traffic was OS telemetry
(svchost.exe to public DNS resolvers), recorded in the check-lab-scope.py
manifest via EID3 attribution (no NSM in .21).

The supplied normalized telemetry contains the seven HTTP EID 3 events to
`192.168.4.50:8080` and Form E's port-79 EID 3 event. The latter has the same
PID and timestamp as the finger process, although Sysmon rendered its Image as
`<unknown process>`. The separate safety manifest supplies the off-lab
svchost attribution; no packet, Zeek, or Suricata evidence is claimed.

## Artifacts

- `sigma/registry_set_clickfix_runmru_download.yml` — precise alert tier;
  matches Forms A–E through remote-fetch, encoded/eval, inline script-host,
  pipe-to-cmd, UNC, or WebDAV constructs, including bare `finger`.
- `sigma/registry_set_runmru_interpreter_or_lolbin.yml` — broad hunt tier for
  a bare interpreter or LOLBIN name without any alert-tier construct.
- `sigma/proc_creation_mshta_spawns_shell.yml` — portable complementary hunt;
  matches Form A and retains the demonstrated Form-D no-child blind spot.
- `sigma/proc_creation_runmru_split_var_encoded_powershell.yml` — generalized
  runtime-assembly hunt; matches Form A without pinning a variable name.
- `sigma/proc_creation_cmd_child_http_download_to_file.yml` — behavior-based
  HTTP-to-file coverage for Form C; it does not match Form E's finger pipe.
- `scenarios.md` — five verified forms, ATT&CK mappings, scope, upstream
  overlap, and three open Windows scenario gaps.
- `verification.json` — structured actions, record-level evidence, five signal
  dimensions, rule coverage, safety, and upstream disposition.
- `evidence/clickfix-telemetry.json` — 269 normalized Windows events.
- `evidence/kali-callback.log` and `evidence/kali-finger.log` — lab-internal
  HTTP and finger service observations.
- `evidence/payloads/` and `evidence/SHA256SUMS.txt` — declared benign payload
  references and their safety hash manifest. The payload directory is not in
  this supplied working copy, so the hashes were not recomputed here.
- The post-run `check-lab-scope.py` manifest — safety attribution for the
  declared attack tools and the unrelated svchost DNS traffic; the manifest
  itself is not in this supplied working copy.

## Coverage interpretation

SigmaHQ's `registry_set_runmru_command_execution.yml` (`f9d091f6`) already
catches all five forms as a level-low broad hunt. Its level-high
`registry_set_potential_clickfix_execution.yml` (`f5fe36cf`) requires RunMRU,
a URL, and a lure or tool; `registry_set_runmru_susp_command_execution.yml`
(`a7df0e9e`) requires RunMRU, PowerShell or pwsh, and a suspicious argument.
Those two level-high rules structurally miss no-URL Form D (inline mshta
scriptlet) and Form E (finger piped to cmd).

The local RunMRU contribution is therefore a precision-measured ALERT tier for
the no-URL RunMRU forms (inline mshta scriptlet, finger) that upstream's
level-high ClickFix registry rules miss, plus a broad hunt tier for bare
interpreter paste. The other distinct contribution is the split-variable rule
for the cmd.exe layer where the interpreter name is assembled at runtime.
SigmaHQ's encoded-PowerShell rule sees the child PowerShell command, while the
local rule exposes that additional defense-evasion layer.

The Proxmox guest agent launched the iteration-3 trigger as SYSTEM. Every top
process is therefore guest-agent-parented through PowerShell, and the modeled
RunMRU values are under `HKU\.DEFAULT`, not `HKU\<SID>`. These EID 13 values
establish modeled RunMRU provenance but do not prove a human paste.

Three Windows scenarios remain open: a genuine interactive Run-dialog paste
(highest priority), a WebDAV/UNC Run-dialog map, and FileFix through Explorer's
address bar. These are runnable scenario gaps, not LAB-CAPABILITY exclusions.
macOS ClickFix and Linux ClickFix remain LAB-CAPABILITY exclusions because the
lab has no macOS host and no `linux_verify_baseline`; see
[lab-capabilities.md](../../../../playbooks/lab-capabilities.md).
