#!/usr/bin/env python3
"""Fixtures for ci/conformance.py (docs/CLI-STANDARD.md E8): prints one JSON line with the cases and the env,
then serves until its stdin is closed. The tool only speaks https://, so two local HTTPS servers on 127.0.0.1
(a throwaway self-signed certificate for "localhost", trusted through SSL_CERT_FILE) play the audited sites:
one with a good security.txt (clean), one whose security.txt has expired (findings)."""
import datetime
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

work = sys.argv[1]
os.makedirs(work, exist_ok=True)
cert, key = os.path.join(work, "cert.pem"), os.path.join(work, "key.pem")
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
                "-days", "2", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
               check=True, capture_output=True)


def stamp(days):
    return (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_server(expires):
    body = ("Contact: mailto:security@example.test\nContact: https://example.test/report\n"
            "Expires: %s\n" % expires).encode()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            ok = self.path == "/.well-known/security.txt"
            data = body if ok else b"not found"
            self.send_response(200 if ok else 404)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, "localhost:%d" % srv.server_address[1]


good, good_host = make_server(stamp(200))
stale, stale_host = make_server(stamp(-10))
s = socket.socket()
s.bind(("127.0.0.1", 0))
closed_port = s.getsockname()[1]
s.close()  # nothing listens there any more: connection refused

cases = {
    "clean": {"args": [good_host]},
    "findings": {"args": [stale_host]},
    "bad_input": {"args": ["--fail-on", "bogus", good_host]},
    "unreachable": {"args": ["localhost:%d" % closed_port]},
}
print(json.dumps({"cases": cases, "env": {"SSL_CERT_FILE": cert}}), flush=True)
sys.stdin.read()
good.shutdown()
stale.shutdown()
good.server_close()
stale.server_close()
