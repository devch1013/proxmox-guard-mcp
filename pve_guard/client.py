"""Read-only Proxmox VE API client.

This class can only send GET. Writes will go through a separate client with its own,
separately scoped API token, so a bug in the read path can't change anything.

Environment:
    PVE_HOST              node hostname or IP (required)
    PVE_PORT              API port (default 8006)
    PVE_TOKEN_ID          API token ID, e.g. audit@pve!mcp (required; give it PVEAuditor)
    PVE_TOKEN_SECRET      the token's secret, or
    PVE_TOKEN_SECRET_CMD  a command that prints it, e.g.
                          security find-generic-password -w -s proxmox-guard-mcp
    PVE_CA_FILE           CA to verify the node against (/etc/pve/pve-root-ca.pem from any
                          node). Without it the system CAs are used. There is no switch to
                          turn verification off.
"""

from __future__ import annotations

import os
import shlex
import ssl
import subprocess
from typing import Any

import httpx


class ConfigError(Exception):
    pass


def _secret() -> str:
    if value := os.getenv("PVE_TOKEN_SECRET"):
        return value
    if cmd := os.getenv("PVE_TOKEN_SECRET_CMD"):
        # No shell: the command is split into arguments and run directly.
        out = subprocess.run(shlex.split(cmd), capture_output=True, text=True, timeout=15)
        if out.returncode != 0 or not out.stdout.strip():
            raise ConfigError("PVE_TOKEN_SECRET_CMD failed or printed nothing")
        return out.stdout.strip()
    raise ConfigError("Set PVE_TOKEN_SECRET or PVE_TOKEN_SECRET_CMD")


def _tls() -> ssl.SSLContext:
    ca = os.getenv("PVE_CA_FILE")
    try:
        ctx = ssl.create_default_context(cafile=ca or None)
    except (OSError, ssl.SSLError) as e:
        raise ConfigError(f"PVE_CA_FILE={ca}: {e}") from e
    if ca:
        # Python 3.13 enables strict RFC 5280 checks, which reject certificates older Proxmox
        # releases issued without an Authority Key Identifier. Chain and hostname are still
        # verified against the given CA.
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return ctx


class ReadClient:
    def __init__(self, transport: httpx.AsyncBaseTransport | None = None) -> None:
        host, token_id = os.getenv("PVE_HOST"), os.getenv("PVE_TOKEN_ID")
        if not host or not token_id:
            raise ConfigError("Set PVE_HOST and PVE_TOKEN_ID")
        self.host = host
        self.origin = f"https://{host}:{os.getenv('PVE_PORT', '8006')}"
        self._auth = {"Authorization": f"PVEAPIToken={token_id}={_secret()}"}
        self._http = httpx.AsyncClient(
            verify=True if transport else _tls(), transport=transport, timeout=30.0
        )

    async def get(self, encoded_path: str, params: dict[str, Any] | None = None) -> Any:
        """GET an API path (already validated and encoded by schema.match/encode)."""
        r = await self._http.get(f"{self.origin}/api2/json{encoded_path}", params=params, headers=self._auth)
        if r.is_error:
            detail = r.text.strip()[:300]
            raise RuntimeError(f"{r.status_code} {r.reason_phrase}" + (f": {detail}" if detail else ""))
        return r.json().get("data")

    async def fetch_schema(self) -> str:
        """apidoc.js as served by the node. Sent without the API token: it's a public file."""
        r = await self._http.get(f"{self.origin}/pve-docs/api-viewer/apidoc.js")
        r.raise_for_status()
        return r.text
