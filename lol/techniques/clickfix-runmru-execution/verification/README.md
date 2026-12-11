# ClickFix RunMRU execution verification

The merged verification covers seven benign ClickFix execution forms on
win10inv (`192.168.1.70`): remote HTA, a direct PowerShell WebClient cradle, a
cmd/curl downloader, an inline mshta vbscript scriptlet with no child, a
finger-protocol downloader piped to cmd, whitespace/`#` lure padding, and a
bare-interpreter paste. The original A-E window was
`2026-12-10T15:08:03Z`–`15:08:43Z`; the merged F-G follow-on window was
`2026-12-11T07:29:18Z`–`07:29:31Z`.

The evidence contains 300 normalized Windows events from Sysmon, PowerShell
Script Block and Module Logging, and Security 4688. The precise RunMRU alert
tier matches Forms A-F through its existing constructs. Form G matches the
broad hunt tier through its bare `powershell` token and does not match the
alert tier because it has no alert construct. These two forms raise coverage
from 5/10 to 7/10 = 0.70, now above the 0.60 floor.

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

Forms F and G used local `Set-Content` only and produced no EID 3 network
events, so they add nothing off-lab. The committed `check-lab-scope.py`
evidence from the A-E run stands unchanged and remains the authoritative
safety record.

## Artifacts

- `sigma/registry_set_clickfix_runmru_download.yml` — precise alert tier;
  matches Forms A–F through its existing constructs. No rule change was made
  for the padded Form F.
- `sigma/registry_set_runmru_interpreter_or_lolbin.yml` — broad hunt tier for
  a bare interpreter or LOLBIN name without any alert-tier construct; Form G
  is its first lab-exercised intended match after five iterations.
- `sigma/proc_creation_mshta_spawns_shell.yml` — portable complementary hunt;
  matches Form A and retains the demonstrated Form-D no-child blind spot.
- `sigma/proc_creation_runmru_split_var_encoded_powershell.yml` — generalized
  runtime-assembly hunt; matches Form A without pinning a variable name.
- `sigma/proc_creation_cmd_child_http_download_to_file.yml` — behavior-based
  HTTP-to-file coverage for Form C; it does not match Form E's finger pipe.
- `scenarios.md` — seven verified forms, ATT&CK mappings, scope, upstream
  overlap, and three open Windows scenario gaps.
- `verification.json` — structured actions, record-level evidence, five signal
  dimensions, 7/10 coverage, safety, and upstream disposition.
- `evidence/clickfix-telemetry.json` — 300 normalized Windows events, including
  the merged F-G follow-on.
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
catches all seven forms as a level-low broad hunt. Its level-high
`registry_set_potential_clickfix_execution.yml` (`f5fe36cf`) requires RunMRU,
a URL, and a lure or tool; `registry_set_runmru_susp_command_execution.yml`
(`a7df0e9e`) requires RunMRU, PowerShell or pwsh, and a suspicious argument.
Those two level-high rules structurally miss no-URL Form D (inline mshta
scriptlet) and Form E (finger piped to cmd).

Form F (RunMRU record 48010, process 48022, file 48275) is the lab's first
positive with 120 spaces followed by a `#` decoy. It supplies the positive
sample previously missing from both clean and positive corpora for upstream
padding rules `7a1b4c5e`, `3ae9974a`, and `d487ed4a` (the last hard-requires
`#`). Their disposition is **upstream, adopt-and-measure**. This repository
does not ship a dedicated padding rule yet; that remains a future enhancement.

Form G (RunMRU record 53135, process 53137, file 53318) is the intended
bare-interpreter case. Its RunMRU value contains `powershell` but no
`http`/IEX/encoding/mshta-vbscript/finger or other alert construct, so it
plainly matches the HUNT tier and not the alert tier. This is the first lab
evidence exercising that hunt tier on a value it was built for.

The local RunMRU contribution is therefore a precision-measured ALERT tier for
the no-URL RunMRU forms (inline mshta scriptlet, finger) that upstream's
level-high ClickFix registry rules miss, plus a broad hunt tier for bare
interpreter paste. The other distinct contribution is the split-variable rule
for the cmd.exe layer where the interpreter name is assembled at runtime.
SigmaHQ's encoded-PowerShell rule sees the child PowerShell command, while the
local rule exposes that additional defense-evasion layer.

The Proxmox guest agent launched both triggers as SYSTEM. Every top process is
therefore guest-agent-parented through PowerShell, and the modeled RunMRU
values are under `HKU\.DEFAULT`, not `HKU\<SID>`. These EID 13 values establish
modeled RunMRU provenance but do not prove a human paste.

Three of the ten grounded, lab-runnable Windows scenarios remain open: a
genuine interactive Explorer-parented paste (win10inv has no interactive
console user and the runs are guest-agent/SYSTEM-driven), a WebDAV/UNC mount
(no WebDAV service was stood up), and GUI FileFix/address-bar execution (no
RunMRU artifact). These are runnable scenario gaps, not LAB-CAPABILITY
exclusions.

macOS ClickFix and Linux ClickFix remain LAB-CAPABILITY exclusions because the
lab has no macOS host and no `linux_verify_baseline`; see
[lab-capabilities.md](../../../../playbooks/lab-capabilities.md).
