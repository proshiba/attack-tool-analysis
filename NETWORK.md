# Lab network topology — tool-verification track (.21)

> Authoritative topology for this repository's verifications. `playbooks/lab-safety-rules.md`
> RULE 1 (what counts as lab-internal), `playbooks/lab-capabilities.md` (what can be verified),
> and the `safety/` scope gates all derive their lab boundary from this document. If the lab
> changes, change this file **first** — a scenario may only rely on a segment that is documented
> here as lab-owned.

Proxmox host **`analysisenv01`** (`192.168.2.21`, Ryzen 5800H / 62 GB). The only physical NIC is
the uplink to the home LAN; every other bridge is internal (no physical port).

## Segments / bridges

| Bridge | Subnet | Purpose | Gateway |
|---|---|---|---|
| `vmbr0` | `192.168.2.0/24` | WAN / home LAN uplink | home router `.1` |
| `vmbr9` | `10.9.0.0/24` | **management = AI control plane** (host-NAT → vmbr0) | host `10.9.0.1` |
| `vmbr1` | `192.168.1.0/24` | **verification LAN (primary targets)** | OPNsense LAN `192.168.1.1` |
| `vmbr2` | `192.168.4.0/24` | **kali isolated attack segment** | OPNsense OPT2 `192.168.4.1` |
| `vmbr3` | `10.10.10.0/24` | **secret island (deepest, bastion-only)** | none (isolated) |

## Attack-capable (lab-internal) networks

**Attack traffic may target only these lab-owned segments:**

- `192.168.1.0/24` — vmbr1 verification targets
- `192.168.4.0/24` — vmbr2 kali segment (kali's own attack-face address is `192.168.4.50`)
- `10.10.10.0/24` — vmbr3 secret island (reachable only by first compromising the bastion)

Everything else is off-lab. The management plane `10.9.0.0/24` is lab-owned but is **never a
legitimate attack destination** (it is the AI control plane). Any public/global address is
forbidden as a destination for any tool-generated traffic (see RULE 1).

## OPNsense (VM 122) — egress firewall / router

- Interfaces: **WAN = vmbr0 / LAN = vmbr1 (`.1.1`) / OPT2 = vmbr2 (`.4.1`)**.
- Outbound: **WAN → WireGuard → Proton JP** (an anonymised commercial VPN endpoint; the concrete
  egress IP is intentionally omitted from this public repo).
- **kali (vmbr2) and the targets (vmbr1) are not L2-adjacent** → all traffic between them, and all
  outbound, is **forced through OPNsense** (every packet is observable — the raw material for
  detection rules).
- OPT2 (kali side) rules: ① to targets `192.168.1.0/24` → normal route; ② anything else (outbound)
  → Proton GW; ③ default `block` (kill-switch / fail-closed if the VPN drops).
- **vmbr3 is not attached to OPNsense** (no leg, no route). vmbr3 is reachable only by taking the
  bastion (`192.168.1.64` / `10.10.10.10`, `ip_forward=0`).

## Two egress paths

- **Attack / targets (kali, verification VMs) → Proton JP** (anonymised).
- **AI control plane (orchestrator / auditor / analyst + mgmt) → home ISP direct** (host-NAT,
  for API / GitHub). **Never used for attack or target scanning.**

## Management plane (vmbr9 / `10.9.0.0/24`)

| Node | IP | Role |
|---|---|---|
| host (gw) | `10.9.0.1` | NAT GW + Proxmox API `:8006` |
| orchestrator21 (VM 130) | `10.9.0.30` | orchestrator (Claude Code, remote-control) |
| ruleaudit21 (VM 131) | `10.9.0.31` | rule auditor (Claude Code) — `/opt/audit` harness |
| analyst21 (VM 132) | `10.9.0.32` | analyst / author (Codex) |
| kali eth1 | `10.9.0.24` | kali management leg |
| jump01 eth3 | `10.9.0.29` | bastion management leg |

## Roles (who does what)

- **orchestrator (Claude @ orchestrator21)** holds the scoped Proxmox API token and the Git
  credentials, drives the loop, and commits gate-passed artifacts.
- **analyst / author (Codex @ analyst21)** runs attack tooling **from kali** (`ssh kali`) and writes
  the Sigma/YARA drafts. A different vendor from the auditor, which is what makes the audit
  independent.
- **auditor (Claude @ ruleaudit21)** grades the drafts with the `/opt/audit` harness + an
  independent model judgement.

## Notes on the migration from the earlier lab

This `.21` topology replaces an earlier single-segment lab in which kali was `192.168.1.50`, the
Windows target was VM 104, and an NSM VM (106) was present. References to those addresses in older
history predate this document. In the current lab the **NSM (Zeek/Suricata) host is not yet built**,
so the network observation dimension is endpoint-only (Sysmon EID 3/22) until it exists.
