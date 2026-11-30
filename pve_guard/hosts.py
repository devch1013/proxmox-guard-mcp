"""Named read-only checks on hosts and guests, over SSH.

The server holds a key that the target only lets run /usr/local/sbin/mcp-check (see host/).
So the limit on what can run is enforced by the target's sshd and sudoers, not by this code.

Hosts come from a file the user writes, GUARD_HOSTS_FILE (default
~/.config/proxmox-guard-mcp/hosts.json); callers pick a host by its name there and can't
reach any other address:

    {"edge": {"address": "10.0.0.5"}, "pve1": {"address": "10.0.0.2", "port": 2222}}

GUARD_SSH_KEY is the private key. Host keys are checked against known_hosts next to the hosts
file; add each host once with ssh-keyscan after comparing the fingerprint.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
from pathlib import Path
from typing import Any

USER = "mcp-audit"
MAX_CHARS = 20_000
_CHECK = re.compile(r"[a-z0-9_]{1,40}")


def _config_dir() -> Path:
    return Path(os.getenv("GUARD_HOSTS_FILE", Path.home() / ".config/proxmox-guard-mcp/hosts.json")).parent


def load_hosts() -> dict[str, dict[str, Any]]:
    path = Path(os.getenv("GUARD_HOSTS_FILE", Path.home() / ".config/proxmox-guard-mcp/hosts.json"))
    if not path.exists():
        raise ValueError(f"No hosts file at {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def ssh_argv(host: dict[str, Any], check: str) -> list[str]:
    key = os.getenv("GUARD_SSH_KEY")
    if not key:
        raise ValueError("Set GUARD_SSH_KEY to the mcp-audit private key")
    if not _CHECK.fullmatch(check):
        raise ValueError("check must be a name like nginx_config")
    return [
        "ssh",
        "-i", key,
        "-o", "IdentitiesOnly=yes",
        "-o", "IdentityAgent=none",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={_config_dir() / 'known_hosts'}",
        "-o", "ConnectTimeout=10",
        "-p", str(int(host.get("port", 22))),
        f"{USER}@{host['address']}",
        "--", check,
    ]  # fmt: skip


def trim(text: str, contains: str = "") -> str:
    """Only the lines containing `contains` (case-insensitive), cut to MAX_CHARS."""
    if contains:
        text = "\n".join(line for line in text.splitlines() if contains.lower() in line.lower())
    if len(text) > MAX_CHARS:
        text = text[:MAX_CHARS] + f"\n[cut at {MAX_CHARS} of {len(text)} chars; narrow with `contains`]"
    return text


async def run(host_name: str, check: str, contains: str = "") -> str:
    hosts = load_hosts()
    if host_name not in hosts:
        raise ValueError(f"Unknown host {host_name!r}; known: {', '.join(sorted(hosts))}")
    proc = await asyncio.create_subprocess_exec(  # no shell: arguments go to ssh as given
        *ssh_argv(hosts[host_name], check),
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=60)
    except asyncio.TimeoutError:
        proc.kill()
        raise RuntimeError(f"{check} on {host_name} timed out") from None
    if proc.returncode != 0:
        detail = (err or out).decode(errors="replace").strip()[:300]
        raise RuntimeError(f"{check} on {host_name} failed (exit {proc.returncode}): {detail}")
    return trim(out.decode(errors="replace"), contains)
