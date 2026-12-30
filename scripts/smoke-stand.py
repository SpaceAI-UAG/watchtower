"""Send fake-key AI requests through the deployed stand and verify SQLite records."""

import argparse
import json
import os
import sqlite3
import ssl
import tempfile
import threading
import time
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from mitmproxy.certs import CertStore

from watchtower.demo_validator import enroll

STATE = Path("/var/lib/watchtower")
PROMPT = "synthetic watchtower database smoke prompt"
ANSWER = b'{"choices":[{"message":{"content":"synthetic watchtower database smoke answer"}}]}'


class MockAI(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(ANSWER)))
        self.end_headers()
        self.wfile.write(ANSWER)

    def log_message(self, *args):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy-demo", action="store_true")
    args = parser.parse_args()
    store = CertStore.from_store(STATE / "mitmproxy", "mitmproxy", 2048)
    entry = store.get_cert("localhost", x509.GeneralNames([x509.DNSName("localhost")]))
    expected = {}
    with tempfile.TemporaryDirectory(prefix="watchtower-db-smoke-") as temporary:
        certificate = Path(temporary) / "server.pem"
        certificate.write_bytes(
            entry.cert.to_pem()
            + entry.privatekey.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        certificate.chmod(0o600)
        cases = [
            (scheme, authorization)
            for scheme in ("http", "https")
            for authorization in (("allowed", "denied") if args.policy_demo else (None,))
        ]
        for scheme, authorization in cases:
            model = f"stand-db-smoke-{scheme}-{uuid.uuid4().hex}"
            key = f"dummy-watchtower-stand-{uuid.uuid4().hex}"
            if authorization == "allowed":
                enroll(STATE, key)
            server = ThreadingHTTPServer(("127.0.0.1", 0), MockAI)
            if scheme == "https":
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(certificate)
                server.socket = context.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                request = urllib.request.Request(
                    f"{scheme}://localhost:{server.server_port}/v1/chat/completions",
                    data=json.dumps(
                        {"model": model, "messages": [{"role": "user", "content": PROMPT}]}
                    ).encode(),
                    headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
                )
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with opener.open(request, timeout=8) as response:
                    assert response.status == 200
                    assert response.read() == ANSWER
                expected[model] = (key, authorization)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)
    deadline = time.monotonic() + 10
    while True:
        with sqlite3.connect(f"file:{STATE}/watchtower.sqlite3?mode=ro", uri=True) as database:
            placeholders = ",".join("?" for _ in expected)
            rows = database.execute(
                "SELECT e.model, c.secret, m.body, r.body, v.data_json, e.pid FROM events e "
                "JOIN credentials c ON c.event_id=e.event_id "
                "JOIN http_messages m ON m.event_id=e.event_id AND m.direction='request' "
                "JOIN http_messages r ON r.flow_id=e.flow_id AND r.direction='response' "
                "LEFT JOIN events v ON v.flow_id=e.flow_id AND v.event_type='validation' "
                f"WHERE e.event_type='request' AND e.model IN ({placeholders})",
                tuple(expected),
            ).fetchall()
        if len(rows) == len(expected) and (
            not args.policy_demo or all(row[4] is not None for row in rows)
        ):
            break
        assert time.monotonic() < deadline, "database observations timed out"
        time.sleep(0.05)
    for model, key, body, response, validation_json, pid in rows:
        expected_key, authorization = expected[model]
        assert key == expected_key
        assert json.loads(body)["messages"][0]["content"] == PROMPT
        assert response == ANSWER
        assert pid == os.getpid(), "captured PID does not match the request client"
        if args.policy_demo:
            result = json.loads(validation_json)["credentials"][0]["validation"]
            assert result["authorization"] == authorization, result
            assert result["validity"] == "unverified"
    public = (STATE / "events.jsonl").read_text()
    assert PROMPT not in public
    assert "synthetic watchtower database smoke answer" not in public
    assert all(key not in public for key, _ in expected.values())
    print("HTTP and HTTPS: 200; raw keys, prompts and responses verified in SQLite")
    print("Public JSONL remains sanitized")
    print(f"Captured client PID: {os.getpid()}")
    if args.policy_demo:
        print("Separate validator: registered and unregistered random keys verified on HTTP/HTTPS")


if __name__ == "__main__":
    main()
