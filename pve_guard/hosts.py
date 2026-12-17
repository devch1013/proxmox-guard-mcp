"""Named read-only checks on hosts and guests, over SSH.

The server holds a key that the target only lets run /usr/local/sbin/mcp-check (see host/).
So the limit on what can run is enforced by the target's sshd and sudoers, not by this code.

Hosts come from a file the user writes, GUARD_HOSTS_FILE (default
~/.config/proxmox-guard-mcp/hosts.json); callers pick a host by its name there and can't
reach any other address:

    {"edge": {"address": "10.0.0.5"}, "pve1": {"address": "10.0.0.2", "port": 2222}}

GUARD_SSH_KEY is the private key. Host keys are checked against known_hosts next to the hosts
file; add each host once with ssh-keyscan after comparing the fingerprint.

Changes use a second account and key (GUARD_APPLY_KEY, user mcp-apply; see
host/install-apply.sh), which can only replace an nginx file through a script that backs it
up, runs `nginx -t` and undoes the change if that fails. server.host_apply is the only caller,
after the user approves the diff.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
from pathlib import Path
from typing import Any

USER = "mcp-audit"
APPLY_USER = "mcp-apply"
MAX_CHARS = 20_000
_CHECK = re.compile(r"[a-z0-9_]{1,40}")
_FILE = re.compile(r"(conf\.d|sites-available)/(?!\.)[A-Za-z0-9._-]{1,64}")


def _config_dir() -> Path:
    return Path(os.getenv("GUARD_HOSTS_FILE", Path.home() / ".config/proxmox-guard-mcp/hosts.json")).parent


def load_hosts() -> dict[str, dict[str, Any]]:
    path = Path(os.getenv("GUARD_HOSTS_FILE", Path.home() / ".config/proxmox-guard-mcp/hosts.json"))
    if not path.exists():
        raise ValueError(f"No hosts file at {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _ssh(host: dict[str, Any], key_env: str, user: str, words: list[str]) -> list[str]:
    key = os.getenv(key_env)
    if not key:
        raise ValueError(f"Set {key_env} to the {user} private key")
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
        f"{user}@{host['address']}",
        "--", *words,
    ]  # fmt: skip


def ssh_argv(host: dict[str, Any], check: str) -> list[str]:
    if not _CHECK.fullmatch(check):
        raise ValueError("check must be a name like nginx_config")
    return _ssh(host, "GUARD_SSH_KEY", USER, [check])


def apply_argv(host: dict[str, Any], action: str, file: str) -> list[str]:
    if action not in ("show", "apply", "rollback"):
        raise ValueError("action must be show, apply or rollback")
    if not _FILE.fullmatch(file):
        raise ValueError("file must be conf.d/<name> or sites-available/<name>")
    return _ssh(host, "GUARD_APPLY_KEY", APPLY_USER, [action, *file.split("/")])


def trim(text: str, contains: str = "") -> str:
    """Only the lines containing `contains` (case-insensitive), cut to MAX_CHARS."""
    if contains:
        text = "\n".join(line for line in text.splitlines() if contains.lower() in line.lower())
    if len(text) > MAX_CHARS:
        text = text[:MAX_CHARS] + f"\n[cut at {MAX_CHARS} of {len(text)} chars; narrow with `contains`]"
    return text


def _host(name: str) -> dict[str, Any]:
    hosts = load_hosts()
    if name not in hosts:
        raise ValueError(f"Unknown host {name!r}; known: {', '.join(sorted(hosts))}")
    return hosts[name]


async def _exec(argv: list[str], what: str, stdin: bytes | None = None) -> str:
    proc = await asyncio.create_subprocess_exec(  # no shell: arguments go to ssh as given
        *argv,
        stdin=asyncio.subprocess.PIPE if stdin is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(stdin), timeout=60)
    except asyncio.TimeoutError:
        proc.kill()
        raise RuntimeError(f"{what} timed out") from None
    if proc.returncode != 0:
        detail = (err or out).decode(errors="replace").strip()[:600]
        raise RuntimeError(f"{what} failed (exit {proc.returncode}): {detail}")
    return out.decode(errors="replace")


async def run(host_name: str, check: str, contains: str = "") -> str:
    out = await _exec(ssh_argv(_host(host_name), check), f"{check} on {host_name}")
    return trim(out, contains)


async def apply(host_name: str, action: str, file: str, content: str | None = None) -> str:
    """show / apply / rollback one nginx file on a host. `content` is the new file for apply."""
    argv = apply_argv(_host(host_name), action, file)
    stdin = content.encode() if action == "apply" and content is not None else None
    return await _exec(argv, f"{action} {file} on {host_name}", stdin)
