# What this lab can and cannot verify

A scenario audit scores coverage against how a technique is used in the real world. Some of those uses
this lab **physically cannot run**. Those are not scenario gaps the author can close — no amount of
work in this repo produces a macOS host — and counting them as missing coverage would hold merges
hostage to hardware that does not exist.

So they are recorded here instead, and the auditor **excludes them from the coverage denominator** and
reports them as **lab-capability gaps**. Excluded is not hidden: a verification whose technique has a
real-world form this lab cannot reach must still say so in `scenarios.md`, so a reader is never left
believing the verified flow is the whole technique.

## The lab

See [`../NETWORK.md`](../NETWORK.md) for the authoritative topology.

| VM/CT | Role | Verifiable |
|---|---|---|
| 100 `kali` (`192.168.4.50`, vmbr2) | attacker, payload/C2 host | Linux attacker tooling, staged payloads, lab-hosted C2 |
| 120 `win10inv` (`192.168.1.70`, vmbr1) | Windows target (Win10 19045, `win_verify_baseline`) | Windows endpoint techniques, LOLBAS, Sysmon telemetry |
| 112–115 `web-01`/`app-01`/`db-01`/`wp-01` (vmbr1 LXC, `.60`–`.63`) | Linux targets (intentionally vulnerable) | Linux post-exploitation, GTFOBins, web-app chains — *no verification-grade baseline built yet* |
| 116 `bastion` (`192.168.1.64` / `10.10.10.10`) | dual-homed pivot (`ip_forward=0`) | lateral movement / pivot to the secret island |
| 117/118 `web-secret`/`db-secret` (vmbr3, `10.10.10.20/30`) | secret-island targets (no default GW) | deepest-segment / pivot verification |
| 122 `opnsense` | egress FW / router | forces kali↔target traffic to be observable |

## Cannot be verified here

| Not available | Consequence | Status |
|---|---|---|
| **macOS host** | macOS implants and macOS-specific payloads cannot be run | **Skipped by decision (2026-08-10)** — no VM, none planned |
| **Active Directory domain controller** | DCSync, Kerberoasting, silver/golden ticket, NTDS extraction and GPO-push delivery cannot be exercised | not built |
| **A second Windows host** | Windows-to-Windows lateral movement (SMB/WMI/WinRM to a peer) cannot be exercised | not built |
| **Windows Server** | server-role techniques (IIS/Exchange/AD CS) cannot be exercised | not built |
| **Cloud tenant / SaaS account** | cloud identity and SaaS abuse cannot be exercised | out of scope |
| **NSM host (Zeek/Suricata)** | network-dimension analysis — JA3/JARM, HTTP profile, beacon periodicity, and flow-level off-lab attribution in `check-lab-scope.py` — cannot be performed; network observation is endpoint-only (Sysmon EID 3/22) | **not built yet** (planned) |
| **Linux verification baseline** | the vmbr1 Linux LXC targets exist, but no instrumented `linux_verify_baseline` (Sysmon-for-Linux + auditd) snapshot is built, so Linux rule verification is not yet reproducible | **not built yet** (planned) |
| **macOS / REMnux malware RE** | detonation of real samples is a separate track (`malware-analyst`), not this tool-verification lab | out of scope here |
| **Fully detonation-isolated airgap** | kali's vmbr2 segment is built and isolated behind OPNsense, but a fully air-gapped detonation path is not; bounded runs use snapshot + rollback | snapshot/rollback only |

## How to use this file

**Author** — when a grounded use-case falls in the table above, write it in `scenarios.md` under the
future/out-of-scope section with the reason ("macOS implant: the lab has no macOS host"), rather than
silently omitting it. Do not claim coverage the run does not have.

**Auditor** — a use-case that this file marks unavailable leaves the coverage denominator. Report it in
`missing_use_cases` prefixed `LAB-CAPABILITY:` so it stays visible, and do not let it push a
`coverage_ratio` below the floor or turn a verdict into `redo`. A use-case the lab CAN run and the
author skipped is a normal scenario gap and is scored normally.

**Anyone changing the lab** — when a capability arrives, move the row out of the table. The gap becomes
real work again the moment the hardware exists.
