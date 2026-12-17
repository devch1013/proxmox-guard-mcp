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
    PVE_FINGERPRINT       instead of PVE_CA_FILE: the SHA-256 fingerprint of the node's
                          certificate (Node > System > Certificates in the web UI). Only that
                          exact certificate is accepted, under any address. Use it when you
                          reach the node by a name or IP its certificate doesn't list.
"""

from __future__ import annotations

import hashlib
import os
import shlex
import ssl
import subprocess
from typing import Any

import httpx


class ConfigError(Exception):
    pass


def _secret(prefix: str = "PVE_TOKEN_SECRET") -> str:
    """The secret in env var `prefix`, or printed by the command in `prefix`_CMD."""
    if value := os.getenv(prefix):
        return value
    if cmd := os.getenv(f"{prefix}_CMD"):
        # No shell: the command is split into arguments and run directly.
        out = subprocess.run(shlex.split(cmd), capture_output=True, text=True, timeout=15)
        if out.returncode != 0 or not out.stdout.strip():
            raise ConfigError(f"{prefix}_CMD failed or printed nothing")
        return out.stdout.strip()
    raise ConfigError(f"Set {prefix} or {prefix}_CMD")


def _pinned(host: str, port: int, pin: str) -> ssl.SSLContext:
    """A context that trusts only the certificate with SHA-256 fingerprint `pin`."""
    try:
        pem = ssl.get_server_certificate((host, port), timeout=10)
    except OSError as e:
        raise ConfigError(f"Can't reach {host}:{port} to check its certificate: {e}") from e
    seen = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    if seen != pin.replace(":", "").strip().lower():
        raise ConfigError(f"certificate fingerprint mismatch: {host}:{port} presents {seen}")
    # That certificate is now the only trust anchor, so every later connection must present
    # it too. The name isn't checked: the pin already identifies the node.
    ctx = ssl.create_default_context(cadata=pem)
    ctx.check_hostname = False
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return ctx


def _tls(host: str, port: int, prefix: str = "PVE") -> ssl.SSLContext:
    """TLS settings from `prefix`_FINGERPRINT or `prefix`_CA_FILE (else the system CAs)."""
    if pin := os.getenv(f"{prefix}_FINGERPRINT"):
        return _pinned(host, port, pin)
    ca = os.getenv(f"{prefix}_CA_FILE")
    try:
        ctx = ssl.create_default_context(cafile=ca or None)
    except (OSError, ssl.SSLError) as e:
        raise ConfigError(f"{prefix}_CA_FILE={ca}: {e}") from e
    if ca:
        # Python 3.13 enables strict RFC 5280 checks, which reject certificates older Proxmox
        # releases issued without an Authority Key Identifier. Chain and hostname are still
        # verified against the given CA.
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return ctx


class _Client:
    def __init__(self, id_env: str, secret_env: str, transport: httpx.AsyncBaseTransport | None) -> None:
        host, token_id = os.getenv("PVE_HOST"), os.getenv(id_env)
        if not host or not token_id:
            raise ConfigError(f"Set PVE_HOST and {id_env}")
        self.host = host
        port = int(os.getenv("PVE_PORT", "8006"))
        self.origin = f"https://{host}:{port}"
        self._auth = {"Authorization": f"PVEAPIToken={token_id}={_secret(secret_env)}"}
        self._http = httpx.AsyncClient(
            verify=True if transport else _tls(host, port), transport=transport, timeout=30.0
        )

    @staticmethod
    def _data(r: httpx.Response) -> Any:
        if r.is_error:
            detail = r.text.strip()[:300]
            raise RuntimeError(f"{r.status_code} {r.reason_phrase}" + (f": {detail}" if detail else ""))
        return r.json().get("data")


class WriteClient(_Client):
    """Sends changes, with a token of its own: PVE_WRITE_TOKEN_ID and PVE_WRITE_TOKEN_SECRET
    (or _CMD). Give that token only the privileges you want changes to have; Proxmox enforces
    them. Only server.pve_write uses this class, after the user approves the exact request."""

    def __init__(self, transport: httpx.AsyncBaseTransport | None = None) -> None:
        super().__init__("PVE_WRITE_TOKEN_ID", "PVE_WRITE_TOKEN_SECRET", transport)

    async def request(self, method: str, encoded_path: str, params: dict[str, Any] | None = None) -> Any:
        if method not in ("POST", "PUT", "DELETE"):
            raise ValueError("method must be POST, PUT or DELETE")
        url = f"{self.origin}/api2/json{encoded_path}"
        body = {"params": params} if method == "DELETE" else {"data": params}
        return self._data(await self._http.request(method, url, headers=self._auth, **body))


class ReadClient(_Client):
    def __init__(self, transport: httpx.AsyncBaseTransport | None = None) -> None:
        super().__init__("PVE_TOKEN_ID", "PVE_TOKEN_SECRET", transport)

    async def get(self, encoded_path: str, params: dict[str, Any] | None = None) -> Any:
        """GET an API path (already validated and encoded by schema.match/encode)."""
        return self._data(
            await self._http.get(f"{self.origin}/api2/json{encoded_path}", params=params, headers=self._auth)
        )

    async def fetch_schema(self) -> str:
        """apidoc.js as served by the node. Sent without the API token: it's a public file."""
        r = await self._http.get(f"{self.origin}/pve-docs/api-viewer/apidoc.js")
        r.raise_for_status()
        return r.text
