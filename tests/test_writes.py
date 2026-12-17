"""Changes: refused paths, approval required, separate token, audit log."""

import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest

from pve_guard import approval, opnsense, schema, server
from pve_guard.client import WriteClient

APIDOC = """const apiSchema = [
 {"path":"/nodes","children":[{"path":"/nodes/{node}","children":[
  {"path":"/nodes/{node}/qemu","children":[{"path":"/nodes/{node}/qemu/{vmid}","children":[
   {"path":"/nodes/{node}/qemu/{vmid}/config","info":{"PUT":{"description":"Set VM options.","parameters":{}}}},
   {"path":"/nodes/{node}/qemu/{vmid}/monitor","info":{"POST":{"description":"Run monitor command.","parameters":{}}}},
   {"path":"/nodes/{node}/qemu/{vmid}/agent","children":[
    {"path":"/nodes/{node}/qemu/{vmid}/agent/exec","info":{"POST":{"description":"Run a command.","parameters":{}}}}]}]}]}]}]},
 {"path":"/access","children":[{"path":"/access/acl","info":{"PUT":{"description":"Update ACL.","parameters":{}}}}]}
];"""


class Ctx:
    """Stands in for the MCP context: answers the approval prompt as told."""

    def __init__(self, action="accept", approve=True, fail=False):
        self.action, self.approve, self.fail, self.asked = action, approve, fail, []

    async def elicit(self, message, schema):
        self.asked.append(message)
        if self.fail:
            raise RuntimeError("client has no elicitation")
        return SimpleNamespace(action=self.action, data=SimpleNamespace(approve=self.approve))


@pytest.fixture
def pve(monkeypatch, tmp_path):
    monkeypatch.setenv("PVE_HOST", "pve.test")
    monkeypatch.setenv("PVE_WRITE_TOKEN_ID", "ops@pve!w")
    monkeypatch.setenv("PVE_WRITE_TOKEN_SECRET", "wsecret")
    monkeypatch.setenv("GUARD_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    sent = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200, json={"data": None})

    monkeypatch.setattr(server, "_endpoints", schema.parse(APIDOC))
    monkeypatch.setattr(server, "_writer", WriteClient(transport=httpx.MockTransport(handler)))
    return SimpleNamespace(sent=sent, log=lambda: [json.loads(x) for x in (tmp_path / "audit.jsonl").read_text().splitlines()])


def test_write_needs_explicit_yes(pve):
    call = lambda ctx: asyncio.run(  # noqa: E731
        server.pve_write("put", "/nodes/n1/qemu/124/config", ctx, {"protection": 1, "cipassword": "x"}, "protect the firewall VM")
    )
    for ctx in (Ctx("decline"), Ctx("cancel"), Ctx("accept", approve=False)):
        assert call(ctx) == approval.NOT_APPROVED
    with pytest.raises(RuntimeError, match="Nothing was changed"):
        call(Ctx(fail=True))
    assert pve.sent == []  # nothing reached Proxmox

    ctx = Ctx()
    assert call(ctx).startswith("done")
    assert "PUT /nodes/n1/qemu/124/config" in ctx.asked[0] and "protect the firewall VM" in ctx.asked[0]
    (req,) = pve.sent
    assert req.method == "PUT" and req.headers["authorization"] == "PVEAPIToken=ops@pve!w=wsecret"
    assert b"protection=1" in req.content
    outcomes = [e["outcome"] for e in pve.log()]
    assert outcomes == ["not approved"] * 3 + ["no approval prompt", "applied"]
    assert all(e["params"]["cipassword"] == "***" for e in pve.log())  # secrets stay out of the log


def test_some_endpoints_are_never_writable(pve):
    for method, path in [("POST", "/nodes/n1/qemu/100/agent/exec"), ("POST", "/nodes/n1/qemu/100/monitor"),
                         ("PUT", "/access/acl"), ("GET", "/nodes/n1/qemu/100/config"),
                         ("PUT", "/nodes/n1/qemu/100/nothing"), ("PUT", "/nodes/n1/qemu/../100/config")]:  # fmt: skip
        ctx = Ctx()
        with pytest.raises(ValueError):
            asyncio.run(server.pve_write(method, path, ctx, {}))
        assert ctx.asked == [] and pve.sent == []  # refused before anyone is asked


def test_opnsense_write_limits():
    for ok in ["/wireguard/client/del_client/abc-1", "/wireguard/service/reconfigure", "/firewall/filter/apply"]:
        assert opnsense.check_path(ok, write=True) == ok
    for bad in ["/auth/user/add", "/core/firmware/upgrade", "/core/system/reboot", "/core/backup/restore",
                "/cron/settings/add_job", "/firewall/../auth/user/add"]:  # fmt: skip
        with pytest.raises(ValueError):
            opnsense.check_path(bad, write=True)
    with pytest.raises(ValueError, match="secret"):
        opnsense.check_path("/core/backup/download/this")


def test_redact_keeps_empty_and_masks_new_names():
    assert server.redact({"otp_seed": "", "psk": "k", "token": "t", "name": "a"}) == {
        "otp_seed": "", "psk": "***", "token": "***", "name": "a"}  # fmt: skip
