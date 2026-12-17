"""OPNsense API client.

OPNsense has no read-only role: a privilege on a page covers its read and its write calls.
Its API reads with GET and changes with POST. So reads are kept read-only here (`get` can
only send GET), and `post` is reachable only through server.opn_write, which asks the user
first. Give the API user only the pages you want reachable anyway.

Environment:
    OPN_HOST            firewall hostname or IP (required)
    OPN_PORT            web interface port (default 443)
    OPN_KEY             API key (System > Access > Users > API keys), or OPN_KEY_CMD
    OPN_SECRET          the key's secret, or
    OPN_SECRET_CMD      a command that prints it
    OPN_FINGERPRINT     SHA-256 fingerprint of the web certificate (it is self-signed by
                        default), or OPN_CA_FILE
"""

from __future__ import annotations

import os
import re
from typing import Any

import httpx

from .client import ConfigError, _secret, _tls

# /module/controller/command[/argument...], e.g. /firewall/filter/search_rule
_PATH = re.compile(r"/[a-z0-9_]+/[a-z0-9_]+/[A-Za-z0-9_]+(/[A-Za-z0-9._:@-]+)*")
# ponytail: second layer only. A few legacy controllers act on GET, so refuse commands named
# like an action; the list is by name and can miss one. GET-only is the main control.
_ACTION = re.compile(
    r"(set|add|del|delete|toggle|apply|reconfigure|start|stop|restart|reboot|poweroff|halt|"
    r"upgrade|update|install|remove|reinstall|flush|kill|drop|generate|revoke|import|upload|"
    r"restore|revert|reset|save|sync|exec|run|disconnect|connect|wake|lock|unlock)([_A-Z].*)?",
)


# Off limits both ways. Reading /core/backup returns the whole configuration with every key
# and password hash in it. Writing: accounts and API keys (could widen this server's own
# access), firmware and power (the firewall drops off mid-change; do those in its web UI),
# cron (it runs commands).
_NEVER = re.compile(r"/core/backup/|/auth/|/core/firmware/|/core/system/(reboot|halt|poweroff)|/cron/")


def check_path(path: str, write: bool = False) -> str:
    if not _PATH.fullmatch(path) or ".." in path:
        raise ValueError("path must look like /firewall/filter/search_rule")
    if write:
        if _NEVER.search(path + "/"):
            raise ValueError(f"{path} can't be changed through this server; use the OPNsense web UI")
    elif path.startswith("/core/backup/"):
        raise ValueError("configuration backups contain every secret and are not readable here")
    elif _ACTION.fullmatch(path.split("/")[3]):
        raise ValueError(f"{path} looks like an action, not a read")
    return path


def pf_rules(data: Any, contains: str = "") -> Any:
    """/diagnostics/firewall/pf_statistics/rules as {section: ["rule text [N packets]"]}.

    The raw form is keyed by rule text with seven counters each; the text is what matters.
    """
    if not (isinstance(data, dict) and isinstance(data.get("rules"), dict)):
        return data
    out = {}
    for section, rules in data["rules"].items():
        lines = [
            re.sub(r' label "[0-9a-f]{32}"', "", text) + f" [{stats.get('packets', '?')} packets]"
            for text, stats in rules.items()
            if isinstance(stats, dict) and contains.lower() in text.lower()
        ]
        if lines:
            out[section] = lines
    return out


class OpnClient:
    def __init__(self, transport: httpx.AsyncBaseTransport | None = None) -> None:
        host = os.getenv("OPN_HOST")
        if not host:
            raise ConfigError("Set OPN_HOST")
        key = _secret("OPN_KEY")
        port = int(os.getenv("OPN_PORT", "443"))
        self.origin = f"https://{host}:{port}"
        self._http = httpx.AsyncClient(
            auth=(key, _secret("OPN_SECRET")),
            verify=True if transport else _tls(host, port, "OPN"),
            transport=transport,
            timeout=30.0,
        )  # follow_redirects stays off: a redirect means "not logged in", never data

    async def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        r = await self._http.get(f"{self.origin}/api{check_path(path)}", params=params)
        if r.is_redirect:
            raise RuntimeError("OPNsense redirected to the login page: check OPN_KEY and its secret")
        if r.is_error:
            raise RuntimeError(f"{r.status_code} {r.reason_phrase}: {r.text.strip()[:300]}")
        return r.json()

    async def post(self, path: str, body: dict[str, Any] | None = None) -> Any:
        """Only server.opn_write calls this, after the user approves the exact request."""
        r = await self._http.post(f"{self.origin}/api{check_path(path, write=True)}", json=body or {})
        if r.is_redirect:
            raise RuntimeError("OPNsense redirected to the login page: check OPN_KEY and its secret")
        if r.is_error:
            raise RuntimeError(f"{r.status_code} {r.reason_phrase}: {r.text.strip()[:300]}")
        return r.json()
