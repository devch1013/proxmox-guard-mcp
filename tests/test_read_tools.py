import asyncio
import json

import httpx

from pve_guard import schema, server
from pve_guard.client import ReadClient

APIDOC = "const apiSchema = " + json.dumps(
    [
        {
            "path": "/nodes",
            "info": {"GET": {"description": "Cluster node index."}},
            "children": [
                {
                    "path": "/nodes/{node}/qemu",
                    "info": {"GET": {"description": "Virtual machine index (per node)."}},
                    "children": [
                        {
                            "path": "/nodes/{node}/qemu/{vmid}/config",
                            "info": {
                                "GET": {"description": "Get the virtual machine configuration."},
                                "PUT": {
                                    "description": "Set virtual machine options.",
                                    "parameters": {"properties": {"memory": {"type": "integer", "optional": 1}}},
                                },
                            },
                        }
                    ],
                }
            ],
        }
    ]
) + ";\nlet rest = 1;"
EPS = schema.parse(APIDOC)


def test_parse_and_search():
    assert len(EPS) == 4
    assert schema.search(EPS, "machine config", "get")[0].path == "/nodes/{node}/qemu/{vmid}/config"
    assert "memory?" in schema.describe(EPS, "/nodes/{node}/qemu/{vmid}/config")


def test_match_accepts_only_schema_paths():
    assert schema.match(EPS, "GET", "/nodes/pve1/qemu/100/config").path == "/nodes/{node}/qemu/{vmid}/config"
    for bad in (
        "/nodes/pve1/qemu/100/../101/config",  # traversal
        "/nodes/pve1/qemu/100/config?x=1",  # query smuggled into the path
        "/nodes/pve1/qemu/1%2F..%2F2/config",  # encoded slash
        "/nodes/pve1/lxc",  # not in the schema
        "/nodes//qemu",  # empty segment
    ):
        assert schema.match(EPS, "GET", bad) is None, bad
    assert schema.match(EPS, "DELETE", "/nodes/pve1/qemu/100/config") is None


def test_shape_masks_filters_and_truncates():
    rows = [{"vmid": i, "name": f"vm{i}", "cipassword": "hunter2"} for i in range(5)]
    out = server.shape(rows, ["vmid", "cipassword"], 2)
    assert out.startswith('[{"vmid":0,"cipassword":"***"},{"vmid":1,"cipassword":"***"}]')
    assert "2 of 5" in out and "hunter2" not in out


def test_client_sends_token_and_encoded_path(monkeypatch):
    monkeypatch.setenv("PVE_HOST", "pve.test")
    monkeypatch.setenv("PVE_TOKEN_ID", "audit@pve!mcp")
    monkeypatch.setenv("PVE_TOKEN_SECRET", "s3cret")
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"], seen["auth"] = str(request.url), request.headers["authorization"]
        return httpx.Response(200, json={"data": {"ok": 1}})

    c = ReadClient(transport=httpx.MockTransport(handler))
    path = schema.encode("/access/users/a@pve!tok")
    assert asyncio.run(c.get(path)) == {"ok": 1}
    assert seen["url"] == "https://pve.test:8006/api2/json/access/users/a%40pve%21tok"
    assert seen["auth"] == "PVEAPIToken=audit@pve!mcp=s3cret"
