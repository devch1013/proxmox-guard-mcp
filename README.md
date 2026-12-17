# proxmox-guard-mcp

A small, security-first MCP server and skill set for running a Proxmox VE homelab or small
production cluster: VM management, security auditing, and the network edge (nginx, firewalls)
in front of it.

> Status: early. `pve_search`, `pve_get` and `host_check` (all read-only) exist. They pass
> their tests but have not yet been run against a live cluster or host. Writes are not built.

## Try it

Create an API token for a user with the `PVEAuditor` role, copy `/etc/pve/pve-root-ca.pem`
from a node, then add the server to your MCP client:

```json
{
  "mcpServers": {
    "proxmox-guard": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/proxmox-guard-mcp", "proxmox-guard-mcp"],
      "env": {
        "PVE_HOST": "pve1.example.lan",
        "PVE_TOKEN_ID": "audit@pve!mcp",
        "PVE_TOKEN_SECRET_CMD": "security find-generic-password -w -s proxmox-guard-mcp",
        "PVE_CA_FILE": "/path/to/pve-root-ca.pem"
      }
    }
  }
}
```

`PVE_TOKEN_SECRET_CMD` reads the secret from a keychain or password manager so it never sits
in a config file; `PVE_TOKEN_SECRET` is accepted too. TLS verification can't be turned off.

If you reach the node by an address its certificate doesn't list (a forwarded port, a VPN
address), set `PVE_FINGERPRINT` instead of `PVE_CA_FILE`: the SHA-256 fingerprint shown under
Node > System > Certificates. Only that exact certificate is then accepted.

## Goals

- **Light.** A handful of tools instead of one tool per API endpoint. The Proxmox API is
  reached through search + call tools driven by the official API schema; procedures live in
  skills, which cost no context until used.
- **Safe by construction.** No free-form shell tool. Host and guest checks are named,
  predefined, read-only commands, enforced on the target host as well as in this server.
- **Changes need a human.** Reads are free. Every write (Proxmox API, nginx, firewall) is
  shown as a proposal and applied only after the user approves that specific change.
- **Beyond Proxmox.** Audits what is actually exposed: port forwards, reverse proxy config,
  TLS, firewall rules, SSH settings, pending updates.

## OPNsense

`opn_get` reads the firewall's API. Create a user with an API key (System > Access > Users),
give it only the pages you want audited, and add:

```
OPN_HOST=10.0.0.1
OPN_KEY_CMD=security find-generic-password -w -s proxmox-guard-opn -a key
OPN_SECRET_CMD=security find-generic-password -w -s proxmox-guard-opn -a secret
OPN_FINGERPRINT=<SHA-256 fingerprint of the web certificate>
```

OPNsense has no read-only role, so here the limit is in this server: the client can only
send GET, and commands named like actions (`set_*`, `apply`, `reboot`, ...) are refused.

## Host checks

`host_check` looks inside the Proxmox host, VMs and containers: listening ports, firewall
rules, `nginx -T`, `sshd -T`, pending updates, failed services, login users, fail2ban.

It is not a shell. On each target (Debian, Ubuntu, Proxmox), as root:

```sh
ssh-keygen -t ed25519 -f ~/.ssh/mcp-audit -C mcp-audit      # once, on your machine
cd host && ./install.sh "$(cat mcp-audit.pub)" 192.0.2.10   # on the target; the IP is optional
```

That creates user `mcp-audit`. Its key can run one program, `/usr/local/sbin/mcp-check`, which
accepts only the exact check names and runs fixed commands; sudoers allows exactly the
root command lines those checks need. sshd and sudo enforce this on the target, so a
compromised MCP server or a stolen key can run those read-only checks and nothing else.

On your machine, list the hosts and record their host keys:

```sh
mkdir -p ~/.config/proxmox-guard-mcp && cd ~/.config/proxmox-guard-mcp
echo '{"edge": {"address": "10.0.0.5"}, "pve1": {"address": "10.0.0.2"}}' > hosts.json
ssh-keyscan 10.0.0.5 10.0.0.2 >> known_hosts    # compare fingerprints before trusting
```

and add `"GUARD_SSH_KEY": "/Users/you/.ssh/mcp-audit"` to the server's `env`. Callers choose
a host by name from `hosts.json`; no other address can be reached.

Note that `nginx_config` output goes to the model. Keep secrets out of nginx config comments
and inline values, or don't run that check on hosts where they are.

## Tools

| Tool | Purpose |
| --- | --- |
| `pve_search` | Find an endpoint in the Proxmox VE API schema |
| `pve_get` | Read call, with field selection to keep results small |
| `task_wait` | Wait for a long-running Proxmox task and report how it ended |
| `opn_get` | Read from the OPNsense API, including the loaded firewall rules |
| `host_check` | Run a named read-only check on a host or guest |
| `pve_write` | Change through the Proxmox API, after the user approves the request |
| `opn_write` | Change on OPNsense, after the user approves the request |
| `host_apply` | Replace one nginx file on a host, after the user approves the diff |

## Changes

Nothing changes unless the person at the keyboard says yes to the exact request:

1. The tool checks the request (a real change endpoint; not on the never-writable list).
2. The client shows it to the user (an MCP elicitation): method, path, parameters, what the
   endpoint does, and the assistant's stated reason. No prompt support means no change.
3. On an explicit yes it runs, with a token of its own for Proxmox:

   ```
   PVE_WRITE_TOKEN_ID=ops@pve!guard-write
   PVE_WRITE_TOKEN_SECRET_CMD=security find-generic-password -w -s proxmox-guard-write
   ```

   Give that token only the privileges changes should have (for example `PVEVMAdmin` on
   `/vms`); without it `pve_write` is unavailable and everything else still works.
4. Every attempt, approved or not, is appended to `~/.local/state/proxmox-guard-mcp/audit.jsonl`.

`host_apply` needs a second account on the host, set up with `host/install-apply.sh` and its
own key in `GUARD_APPLY_KEY`. That key can only run a script that replaces a file in
`/etc/nginx/conf.d` or `/etc/nginx/sites-available`, keeps a backup, runs `nginx -t`, undoes
the change if the test fails, and reloads nginx.

Never writable, whoever approves: Proxmox accounts and permissions, guest-agent commands,
the QEMU monitor, consoles and tunnels; OPNsense accounts, firmware, power, backups and cron.

## Skills

- `infra-audit` — read-only audit of the node, its guests and the OPNsense firewall:
  accounts and TFA, certificate, storage, backups, guest settings, loaded firewall and
  port-forward rules, VPN peers. Reports findings with proposed fixes and
  changes nothing.

- `exposure-map` — what is reachable from where (internet, LAN, VPN, guest networks) and
  which of those paths shouldn't exist.
- `nginx-review` — review nginx on a host; fixes are applied one file at a time, each as a
  diff the user approves.
- `vm-safe-change` — change a guest with a snapshot or backup first, verification after,
  and a stated way back.

For Claude Code, link them into your skills directory:

```sh
for s in skills/*/; do ln -s "$PWD/$s" ~/.claude/skills/; done
```

## Security model

- stdio only; the server opens no network listener.
- Separate Proxmox API tokens for reading (`PVEAuditor`) and writing (narrow ACL).
  Proxmox's own permissions are the real boundary; server-side guards are a second layer.
- TLS verification on by default; fails closed.
- Tool output is untrusted input (logs, VM names and config comments can carry text written
  by an attacker), so no write runs on the model's decision alone: the user approves each one.
- The approval prompt is shown by the MCP client. A client configured to answer such prompts
  automatically removes that protection; the write token's privileges still apply.
- Secrets come from the OS keychain or environment, never from the repository.

## License

MIT
