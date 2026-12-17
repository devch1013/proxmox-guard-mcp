"""The root-side apply script, run here against a temp directory with a stand-in nginx."""

import os
import subprocess
from pathlib import Path

import pytest

from pve_guard import hosts

SCRIPT = Path(__file__).parent.parent / "host" / "mcp-apply-root"


@pytest.fixture
def box(tmp_path):
    (tmp_path / "nginx" / "conf.d").mkdir(parents=True)
    (tmp_path / "nginx" / "sites-available").mkdir()
    fake = tmp_path / "fake-nginx"  # "nginx -t" fails iff some config file contains BROKEN
    fake.write_text(f"#!/bin/sh\n! grep -rq BROKEN {tmp_path}/nginx || {{ echo 'nginx: [emerg] bad'; exit 1; }}\n")
    fake.chmod(0o755)
    env = {**os.environ, "MCP_APPLY_NGINX_DIR": str(tmp_path / "nginx"), "MCP_APPLY_BACKUP_DIR": str(tmp_path / "bak"),
           "MCP_APPLY_NGINX": str(fake), "MCP_APPLY_RELOAD": f"touch {tmp_path}/reloaded"}  # fmt: skip

    def run(*args, stdin=""):
        return subprocess.run(["sh", str(SCRIPT), *args], input=stdin, capture_output=True, text=True, env=env)

    return tmp_path, run


def test_apply_backs_up_tests_and_undoes(box):
    tmp, run = box
    target = tmp / "nginx" / "conf.d" / "site.conf"

    assert run("show", "conf.d", "site.conf").stdout == ""
    assert run("apply", "conf.d", "site.conf", stdin="server { v1; }\n").returncode == 0
    assert target.read_text() == "server { v1; }\n" and (tmp / "reloaded").exists()

    (tmp / "reloaded").unlink()
    bad = run("apply", "conf.d", "site.conf", stdin="BROKEN\n")
    assert bad.returncode == 1 and "put back" in bad.stderr
    assert target.read_text() == "server { v1; }\n" and not (tmp / "reloaded").exists()

    assert run("apply", "conf.d", "site.conf", stdin="server { v2; }\n").returncode == 0
    assert run("show", "conf.d", "site.conf").stdout == "server { v2; }\n"
    assert run("rollback", "conf.d", "site.conf").returncode == 0
    assert target.read_text() == "server { v1; }\n"

    new_bad = run("apply", "conf.d", "new.conf", stdin="BROKEN\n")  # a new file that fails is removed
    assert new_bad.returncode == 1 and not (tmp / "nginx" / "conf.d" / "new.conf").exists()


def test_refuses_everything_else(box):
    tmp, run = box
    outside = tmp / "outside"
    outside.write_text("keep")
    (tmp / "nginx" / "conf.d" / "link.conf").symlink_to(outside)
    for args in [("apply", "conf.d", "../../outside"), ("apply", "..", "x"), ("apply", "conf.d", ".hidden"),
                 ("apply", "conf.d", "a b"), ("apply", "conf.d", "a;id"), ("apply", "conf.d", "link.conf"),
                 ("apply", "sites-enabled", "x"), ("exec", "conf.d", "x"), ("apply", "conf.d"),
                 ("apply", "conf.d", "x", "extra"), ("apply", "conf.d", "$(id)")]:  # fmt: skip
        r = run(*args, stdin="server {}\n")
        assert r.returncode == 2, args
    assert run("apply", "conf.d", "empty.conf", stdin="").returncode == 2
    assert outside.read_text() == "keep"
    assert sorted(p.name for p in (tmp / "nginx" / "conf.d").iterdir()) == ["link.conf"]


def test_apply_argv(monkeypatch):
    monkeypatch.setenv("GUARD_APPLY_KEY", "/k/apply")
    argv = hosts.apply_argv({"address": "10.0.0.5"}, "apply", "conf.d/site.conf")
    assert argv[-5:] == ["mcp-apply@10.0.0.5", "--", "apply", "conf.d", "site.conf"] and "/k/apply" in argv
    for action, file in [("apply", "conf.d/../x"), ("apply", "/etc/passwd"), ("apply", "conf.d/a b"),
                         ("apply", "sites-enabled/x"), ("exec", "conf.d/x"), ("apply", "conf.d/.x")]:  # fmt: skip
        with pytest.raises(ValueError):
            hosts.apply_argv({"address": "10.0.0.5"}, action, file)
