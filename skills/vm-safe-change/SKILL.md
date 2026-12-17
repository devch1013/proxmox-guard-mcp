---
name: vm-safe-change
description: Change a Proxmox VM or container safely through the proxmox-guard MCP tools - snapshot first, change, verify, and roll back if it went wrong. Use when asked to change guest settings (CPU, memory, disks, network, boot options), start or stop guests, move disks, or take or restore snapshots and backups.
---

# vm-safe-change

Every change goes through `pve_write`, which shows the user the exact request and runs it
only if they approve. Your job is to make each request small, explained and reversible.

## Before

1. Read the current state with `pve_get` (`.../config`, `.../status/current`) and tell the
   user what will change, from what to what, and what could break.
2. Find the endpoint and its parameters with `pve_search` (`path:` the template). Don't guess
   parameter names.
3. Make a way back, unless the change is trivially reversible (a flag, a description):
   - `POST /nodes/{n}/qemu/{vmid}/snapshot` (`snapname`, `description`) for config or
     in-guest risk. Snapshots live on the guest's own storage: check free space first, and
     not on a thin pool above 90%.
   - `POST /nodes/{n}/vzdump` (`vmid`, `storage`, `mode: snapshot`, `compress: zstd`) when
     the disk itself is at risk (move, resize, delete). Check the backup storage has room.
4. A request that would cut the path you and the user are connected through (the firewall
   or VPN guest, the bridge it sits on, the node itself): say so plainly in `reason` and
   make sure the user has another way in before asking.

## During

- One change per `pve_write`. Put the why in `reason`; the user reads it in the prompt.
- If the user declines, stop. Don't rephrase and retry; ask what they want instead.
- A result starting `UPID:` is a running task: `task_wait` it before the next step. On
  failure it returns the end of the task log; report that, don't retry blindly.
- Changes that need a restart to apply show up under `pending` in the config. Say so
  rather than restarting on your own.

## After

Read the state again and compare with what you said would change. Then tell the user what
was changed, how it was verified, and how to undo it (the snapshot name or backup file).
Offer to delete the snapshot once they are happy; old snapshots eat thin-pool space.

## Not available here

Accounts and permissions, commands inside guests, consoles: `pve_write` refuses them. Node
settings and the Proxmox firewall depend on the write token's privileges; a 403 means the
user chose not to allow it, so report it instead of looking for another route.
