import asyncio

import httpx
import pytest

from pve_guard.opnsense import OpnClient, check_path, pf_rules


def test_only_reads_pass():
    for ok in ["/firewall/filter/search_rule", "/core/firmware/status", "/wireguard/service/show",
               "/firewall/alias/get_item/abc-123", "/core/system/status"]:  # fmt: skip
        assert check_path(ok) == ok
    for bad in ["/firewall/filter/set_rule/1", "/firewall/filter/addRule", "/firewall/filter/apply",
                "/core/system/reboot", "/core/firmware/upgrade", "/core/service/restart/unbound",
                "/firewall/filter/del_rule/1", "/firewall/../core/x", "/firewall/filter",
                "firewall/filter/get", "/firewall/filter/get?x=1", "/a/b/c/%2e%2e"]:  # fmt: skip
        with pytest.raises(ValueError):
            check_path(bad)


def test_client_sends_get_with_key(monkeypatch):
    monkeypatch.setenv("OPN_HOST", "fw.test")
    monkeypatch.setenv("OPN_KEY", "k")
    monkeypatch.setenv("OPN_SECRET", "s")
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path.endswith("/login"):
            return httpx.Response(302, headers={"location": "/"})
        return httpx.Response(200, json={"rows": [{"a": 1}]})

    client = OpnClient(transport=httpx.MockTransport(handler))
    assert asyncio.run(client.get("/firewall/filter/search_rule")) == {"rows": [{"a": 1}]}
    assert seen[0].method == "GET" and seen[0].url.path == "/api/firewall/filter/search_rule"
    assert seen[0].headers["authorization"] == httpx.BasicAuth("k", "s")._auth_header
    with pytest.raises(RuntimeError, match="login"):
        asyncio.run(client.get("/core/menu/login"))


def test_pf_rules_become_text():
    raw = {"rules": {
        "filter rules": {
            '@1 pass in quick on vtnet0 proto tcp from any to 10.0.0.5 port = ssh label "0123456789abcdef0123456789abcdef"': {"packets": 7, "bytes": 1},
            "@2 block drop in log inet all": {"packets": 0},
        },
        "nat rules": {"@0 rdr on vtnet0 proto tcp from any to (vtnet0) port = 2217 -> 10.0.0.5 port 22": {"packets": 3}},
    }}  # fmt: skip
    assert pf_rules(raw, "pass in") == {
        "filter rules": ["@1 pass in quick on vtnet0 proto tcp from any to 10.0.0.5 port = ssh [7 packets]"]
    }
    assert len(pf_rules(raw)["filter rules"]) == 2 and "nat rules" in pf_rules(raw, "RDR")
    assert pf_rules({"status": "ok"}) == {"status": "ok"}
