"""PVE_FINGERPRINT accepts exactly one certificate."""

import hashlib
import http.server
import shutil
import ssl
import subprocess
import threading

import httpx
import pytest

from pve_guard.client import ConfigError, _pinned


@pytest.mark.skipif(not shutil.which("openssl"), reason="needs openssl to make a certificate")
def test_pin_accepts_only_that_certificate(tmp_path):
    def cert(name):
        key, crt = tmp_path / f"{name}.key", tmp_path / f"{name}.crt"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=not-the-address", "-keyout", str(key), "-out", str(crt)],
            check=True, capture_output=True,
        )  # fmt: skip
        return key, crt

    def serve(key, crt):
        srv = http.server.HTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv.server_address[1]

    key, crt = cert("node")
    port = serve(key, crt)
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(crt.read_text())).hexdigest()

    ctx = _pinned("127.0.0.1", port, pin.upper())
    assert httpx.get(f"https://127.0.0.1:{port}/", verify=ctx).status_code == 501

    with pytest.raises(ConfigError, match="mismatch"):
        _pinned("127.0.0.1", port, "00" * 32)

    # A context pinned to one certificate refuses a server presenting another.
    other = serve(*cert("other"))
    with pytest.raises(httpx.ConnectError):
        httpx.get(f"https://127.0.0.1:{other}/", verify=ctx)
