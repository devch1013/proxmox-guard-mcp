---
name: exposure-map
description: Map what in the infrastructure is reachable from where - internet, home LAN, VPN, guest networks - using the proxmox-guard MCP tools, and point out paths that shouldn't exist. Use when asked what is exposed, what an attacker could reach, how traffic gets to a service, or to draw the network layout.
---

# exposure-map

Build the map from what the systems report, not from names or assumptions. Read-only.

## Collect

1. **Networks** — `opn_get` `/interfaces/overview/interfaces_info`
   (`device,identifier,description,status,addr4,gateways`) and `pve_get`
   `/nodes/{n}/network` (`iface,type,cidr,bridge_ports`). Tie each firewall interface to a
   Proxmox bridge through the firewall guest's NICs (`net0..`, `bridge=`).
2. **Who is where** — `pve_get` `/cluster/resources` (`params: {"type":"vm"}`,
   `vmid,name,type,status`), each guest's `net*` lines, and addresses from
   `/nodes/{n}/qemu/{vmid}/agent/network-get-interfaces`, `/nodes/{n}/lxc/{vmid}/interfaces`,
   or the firewall's `/diagnostics/interface/get_arp` and `/dhcpv4/leases/search_lease`.
   Stopped guests have no address there: say "unknown" rather than guessing.
3. **Ways in** — `opn_get` `/diagnostics/firewall/pf_statistics/rules` with
   `contains: "rdr"` (forwards) and `"pass in"` (allowed flows per interface), and
   `/wireguard/service/show` (VPN peers and what addresses they may use).
4. **What listens** — on hosts set up for it, `host_check` `listening_ports`. Elsewhere you
   only know what the firewall forwards, not what the guest answers.

## Draw

One block per zone, outermost first, with the paths between them:

```
internet -> router (not visible to the tools) -> firewall WAN
  forwards: tcp 443 -> web (10.x.x.x:443)   running
            tcp 2217 -> mgmt (10.x.x.x:22)  STOPPED GUEST
vpn (wg): peer laptop -> 10.x.x.0/24 any
lan: -> any (includes hypervisor management 8006)
```

Then list, most serious first:

- Paths from the internet to management (SSH, hypervisor or firewall UI, databases).
- Forwards whose target is stopped, deleted or unknown.
- Zones that can reach the hypervisor or firewall management without needing to.
- Guests attached straight to the outer network, bypassing the firewall.
- VPN peers allowed more than they use.

## Say what you can't see

The router in front of the firewall decides what the internet really reaches, and the tools
can't read it. State that every "from the internet" path assumes the router forwards it,
and suggest confirming from outside (a phone on mobile data, or an online port checker).
Packet counters reset when the firewall boots; quote its uptime next to any "no traffic".
