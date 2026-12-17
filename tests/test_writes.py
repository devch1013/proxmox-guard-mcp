"""Changes: refused paths, approval required, separate token, audit log."""

import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest
from mcp import Client
from mcp.shared.exceptions import MCPError
from mcp.types import ElicitResult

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


def call(tool, args, answer):
    """Call a tool through the SDK's in-process client; `answer` is what the user clicks:
    (action, approve) or None for a client that can't show prompts."""
    asked = []

    async def on_elicit(context, params):
        asked.append(params.message)
        action, approve = answer
        return ElicitResult(action=action, content={"approve": approve} if action == "accept" else None)

    async def run():
        async with Client(server.server, elicitation_callback=on_elicit if answer else None) as client:
            result = await client.call_tool(tool, args)
            return result.is_error, result.content[0].text

    return (*asyncio.run(run()), asked)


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


CHANGE = {"method": "put", "path": "/nodes/n1/qemu/124/config",
          "params": {"protection": 1, "cipassword": "x"}, "reason": "protect the firewall VM"}  # fmt: skip


def test_write_needs_explicit_yes(pve):
    for answer in (("decline", False), ("cancel", False), ("accept", False)):
        is_error, text, asked = call("pve_write", CHANGE, answer)
        assert text == approval.NOT_APPROVED and len(asked) == 1
    with pytest.raises((MCPError, BaseExceptionGroup)):  # a client that can't prompt is refused
        call("pve_write", CHANGE, None)
    assert pve.sent == []  # nothing reached Proxmox

    is_error, text, asked = call("pve_write", CHANGE, ("accept", True))
    assert not is_error and text.startswith("done")
    assert "PUT /nodes/n1/qemu/124/config" in asked[0] and "protect the firewall VM" in asked[0]
    (req,) = pve.sent
    assert req.method == "PUT" and req.headers["authorization"] == "PVEAPIToken=ops@pve!w=wsecret"
    assert b"protection=1" in req.content
    assert [e["outcome"] for e in pve.log()] == ["not approved"] * 3 + ["applied"]
    assert all(e["params"]["cipassword"] == "***" for e in pve.log())  # secrets stay out of the log


def test_some_endpoints_are_never_writable(pve):
    for method, path in [("POST", "/nodes/n1/qemu/100/agent/exec"), ("POST", "/nodes/n1/qemu/100/monitor"),
                         ("PUT", "/access/acl"), ("GET", "/nodes/n1/qemu/100/config"),
                         ("PUT", "/nodes/n1/qemu/100/nothing"), ("PUT", "/nodes/n1/qemu/../100/config")]:  # fmt: skip
        is_error, text, asked = call("pve_write", {"method": method, "path": path}, ("accept", True))
        assert is_error and asked == [] and pve.sent == []  # refused before anyone is asked
        assert "can't be changed" in text or "not a change endpoint" in text  # and the model is told why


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


def test_host_apply_shows_the_diff(monkeypatch, tmp_path):
    monkeypatch.setenv("GUARD_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    calls = []

    async def fake_apply(host, action, file, content=None):
        calls.append((host, action, file, content))
        return "server_tokens on;\n" if action == "show" else "applied conf.d/sec.conf"

    monkeypatch.setattr(server.hosts, "apply", fake_apply)
    args = {"host": "edge", "file": "conf.d/sec.conf", "content": "server_tokens off;\n", "reason": "hide version"}

    _, text, asked = call("host_apply", args, ("decline", False))
    assert text == approval.NOT_APPROVED and "-server_tokens on;" in asked[0] and "+server_tokens off;" in asked[0]
    assert {c[1] for c in calls} == {"show"}  # declined: only reads happened

    _, text, _ = call("host_apply", args, ("accept", True))
    assert text == "done: applied conf.d/sec.conf" and calls[-1] == ("edge", "apply", "conf.d/sec.conf", "server_tokens off;\n")

    is_error, text, asked = call("host_apply", {**args, "content": "server_tokens on;\n"}, ("accept", True))
    assert is_error and "already" in text and asked == []
