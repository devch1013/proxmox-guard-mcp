"""The Proxmox VE API schema: parse it, search it, and match request paths against it.

The schema is the `apiSchema` tree in pve-docs' apidoc.js, which every node serves at
/pve-docs/api-viewer/apidoc.js. Reading it from the node keeps it in step with the installed
version, and means one search tool can stand in for hundreds of per-endpoint tools.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

# One path segment as sent by a caller: node names, VMIDs, user IDs (a@pve, a@pve!tok),
# volume IDs (local:vm-100-disk-0). No "/", "?", "#", "%" or whitespace, so a segment can't
# change which endpoint the request reaches.
_SEGMENT = re.compile(r"[A-Za-z0-9._:@!=+-]+")


@dataclass(frozen=True)
class Endpoint:
    method: str
    path: str  # template, e.g. /nodes/{node}/qemu/{vmid}/config
    description: str
    params: dict[str, Any] = field(default_factory=dict, compare=False)
    permissions: Any = field(default=None, compare=False)

    @property
    def summary(self) -> str:
        first = self.description.strip().split("\n", 1)[0]
        return first if len(first) <= 110 else first[:107] + "..."


def parse(apidoc_js: str) -> list[Endpoint]:
    """Endpoints from the text of apidoc.js."""
    start = apidoc_js.index("[", apidoc_js.index("apiSchema"))
    tree, _ = json.JSONDecoder().raw_decode(apidoc_js, start)
    found: list[Endpoint] = []

    def walk(nodes: list[dict[str, Any]]) -> None:
        for node in nodes:
            for method, info in (node.get("info") or {}).items():
                found.append(
                    Endpoint(
                        method=method,
                        path=node["path"],
                        description=info.get("description", ""),
                        params=(info.get("parameters") or {}).get("properties") or {},
                        permissions=info.get("permissions"),
                    )
                )
            walk(node.get("children") or [])

    walk(tree)
    return found


def search(endpoints: list[Endpoint], query: str, method: str | None = None, limit: int = 10) -> list[Endpoint]:
    """Endpoints ranked by how many query words they contain; a word in the path counts most."""
    words = [w for w in re.split(r"[^a-z0-9]+", query.lower()) if w]
    scored = []
    for ep in endpoints:
        if method and ep.method != method.upper():
            continue
        path, text = ep.path.lower(), ep.description.lower()
        score = sum(3 * (w in path) + (w in text) for w in words)
        if score:
            scored.append((-score, len(ep.path), ep.path, ep.method, ep))
    return [item[-1] for item in sorted(scored, key=lambda s: s[:4])[:limit]]


def match(endpoints: list[Endpoint], method: str, path: str) -> Endpoint | None:
    """The endpoint a concrete path such as /nodes/pve1/qemu/100/config belongs to, or None.

    Every segment must be either the template's literal or fill one of its {placeholders}.
    """
    # ponytail: values containing "/" (volume IDs like local:iso/x.iso) can't be path segments
    # here; pass them as query params where the API allows, or add encoding when needed.
    parts = path.strip("/").split("/")
    if any(p in (".", "..") or not _SEGMENT.fullmatch(p) for p in parts):
        return None
    best: tuple[int, Endpoint] | None = None
    for ep in endpoints:
        if ep.method != method:
            continue
        template = ep.path.strip("/").split("/")
        if len(template) != len(parts):
            continue
        literals = 0
        for want, got in zip(template, parts):
            if want.startswith("{"):
                continue
            if want != got:
                break
            literals += 1
        else:
            if best is None or literals > best[0]:
                best = (literals, ep)
    return best[1] if best else None


def encode(path: str) -> str:
    """The path with each segment percent-encoded. Call after match() has accepted it."""
    return "/" + "/".join(quote(p, safe="") for p in path.strip("/").split("/"))


def describe(endpoints: list[Endpoint], path: str) -> str:
    """Parameters and required privileges of every method on one path template."""
    lines: list[str] = []
    for ep in endpoints:
        if ep.path != path:
            continue
        lines.append(f"{ep.method} {ep.path} — {ep.summary}")
        if ep.permissions:
            lines.append(f"  needs: {json.dumps(ep.permissions.get('check', ep.permissions), separators=(',', ':'))}")
        for name, spec in sorted(ep.params.items(), key=lambda kv: (bool(kv[1].get("optional")), kv[0])):
            kind = spec.get("typetext") or spec.get("type", "")
            note = (spec.get("description") or "").strip().split("\n", 1)[0][:90]
            lines.append(f"  {name}{'?' if spec.get('optional') else ''}: {kind} {note}".rstrip())
    return "\n".join(lines)


# Never writable, whatever the token allows and whoever approves: accounts and permissions
# (a change there could widen this server's own access), and anything that runs commands or
# opens a console (guest agent, QEMU monitor, shells, tunnels).
_NO_WRITE = re.compile(
    r"^/access(/|$)|/agent(/|$)|/(termproxy|vncproxy|spiceproxy|vncshell|spiceshell|vncwebsocket|"
    r"mtunnel|mtunnelwebsocket|execute|monitor)$"
)


def no_write(template: str) -> bool:
    """True if this endpoint template is off limits for writes."""
    return bool(_NO_WRITE.search(template))
