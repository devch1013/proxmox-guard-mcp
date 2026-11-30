import json
import os
import subprocess
from pathlib import Path

import pytest

from pve_guard import hosts

CHECK = Path(__file__).parent.parent / "host" / "mcp-check"


def wrapper(request: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "SSH_ORIGINAL_COMMAND": request}
    return subprocess.run(["sh", str(CHECK)], env=env, capture_output=True, text=True)


def test_wrapper_runs_only_exact_names():
    assert "nginx_config" in wrapper("list").stdout
    for bad in ("os_info; id", "os_info && id", "$(id)", "list x", "sh", "os_info\nid"):
        r = wrapper(bad)
        assert r.returncode == 2 and r.stdout == "", bad


def test_every_listed_check_has_a_branch():
    text = CHECK.read_text()
    for name in wrapper("list").stdout.split():
        assert f"\n{name})\n" in text, name


def test_ssh_argv_pins_key_host_key_and_user(monkeypatch, tmp_path):
    monkeypatch.setenv("GUARD_SSH_KEY", "/k")
    monkeypatch.setenv("GUARD_HOSTS_FILE", str(tmp_path / "hosts.json"))
    argv = hosts.ssh_argv({"address": "10.0.0.5", "port": 2222}, "nginx_config")
    assert argv[-3:] == ["mcp-audit@10.0.0.5", "--", "nginx_config"]
    assert "StrictHostKeyChecking=yes" in argv and "BatchMode=yes" in argv
    assert f"UserKnownHostsFile={tmp_path / 'known_hosts'}" in argv
    for bad in ("nginx_config; id", "-oProxyCommand=x", "", "a b"):
        with pytest.raises(ValueError):
            hosts.ssh_argv({"address": "10.0.0.5"}, bad)


def test_unknown_host_is_refused(monkeypatch, tmp_path):
    f = tmp_path / "hosts.json"
    f.write_text(json.dumps({"edge": {"address": "10.0.0.5"}}))
    monkeypatch.setenv("GUARD_HOSTS_FILE", str(f))
    import asyncio

    with pytest.raises(ValueError, match="Unknown host"):
        asyncio.run(hosts.run("10.0.0.9", "list"))


def test_trim():
    assert hosts.trim("listen 80;\nserver_name a;\nLISTEN 443 ssl;", "listen") == "listen 80;\nLISTEN 443 ssl;"
    assert "cut at" in hosts.trim("x" * (hosts.MAX_CHARS + 5))
