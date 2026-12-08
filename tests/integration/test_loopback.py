"""Linux capture must preserve connection refusal and localhost address fallback."""

import contextlib
import errno
import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import threading
from http.server import ThreadingHTTPServer

import pytest
from test_lifecycle import running_agent
from test_proxy import Upstream, wait_events
from test_proxy import state as state
from test_proxy import upstream as upstream

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        sys.platform != "linux" or os.environ.get("WATCHTOWER_CAPTURE_MODE") != "local",
        reason="exercises Linux native connect hooks",
    ),
]


class IPv6Server(ThreadingHTTPServer):
    address_family = socket.AF_INET6
    ipv6_only = True

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, int(self.ipv6_only))
        super().server_bind()


@contextlib.contextmanager
def local_server(family, *, wildcard=False, activate=True, tls_cert=None, ipv6_only=True):
    host = "127.0.0.1" if family == socket.AF_INET else "::1"
    bound_host = ("0.0.0.0" if family == socket.AF_INET else "::") if wildcard else host
    server_class = ThreadingHTTPServer if family == socket.AF_INET else IPv6Server
    server = server_class((bound_host, 0), Upstream, bind_and_activate=False)
    if family == socket.AF_INET6:
        server.ipv6_only = ipv6_only
    thread = None
    try:
        server.server_bind()
        if tls_cert:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(tls_cert, tls_cert.with_name("upstream-key.pem"))
            server.socket = context.wrap_socket(server.socket, server_side=True)
        if activate:
            server.server_activate()
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
        yield server, host
    finally:
        if thread:
            server.shutdown()
        server.server_close()
        if thread:
            thread.join(timeout=3)


@contextlib.contextmanager
def single_family_server(family, *, tls_cert=None):
    other = socket.AF_INET6 if family == socket.AF_INET else socket.AF_INET
    absent_host = "::1" if family == socket.AF_INET else "127.0.0.1"
    for _ in range(20):
        with local_server(family, tls_cert=tls_cert) as service:
            # Port allocation for IPv4 and IPv6 can overlap. Reserve the absent
            # side without listen(), so another service cannot invalidate the case.
            with socket.socket(other, socket.SOCK_STREAM) as reservation:
                if other == socket.AF_INET6:
                    reservation.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                try:
                    reservation.bind((absent_host, service[0].server_port))
                except OSError as exc:
                    if exc.errno == errno.EADDRINUSE:
                        continue
                    raise
                yield service
                return
    pytest.fail("could not reserve an unused port in the opposite address family")


def refused(family, host, port):
    with socket.socket(family, socket.SOCK_STREAM) as connection:
        connection.settimeout(3)
        with pytest.raises(ConnectionRefusedError):
            connection.connect((host, port))


def request_event(directory, model):
    rows = wait_events(
        directory,
        lambda rows: any(r["event_type"] == "request" and r["model"] == model for r in rows),
    )
    events = [r for r in rows if r["event_type"] == "request" and r["model"] == model]
    assert len(events) == 1
    assert events[0]["process"]["pid"] is not None
    assert events[0]["endpoint"]["scope"] == "loopback"
    return events[0]


@pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6])
@pytest.mark.parametrize("scheme", ["http", "https"])
def test_python_localhost_falls_back_to_the_listening_family(
    state, upstream, monkeypatch, family, scheme
):
    cert = upstream[2] if scheme == "https" else None
    with single_family_server(family, tls_cert=cert) as (server, host):
        port = server.server_port
        other = socket.AF_INET6 if family == socket.AF_INET else socket.AF_INET
        missing_host = "::1" if family == socket.AF_INET else "127.0.0.1"
        original_lookup = socket.getaddrinfo

        def lookup(name, service, *args, **kwargs):
            if name == "localhost" and service == port:
                # Deliberately try the unavailable family first, independent of OS order.
                return original_lookup(missing_host, port, other, socket.SOCK_STREAM) + (
                    original_lookup(host, port, family, socket.SOCK_STREAM)
                )
            return original_lookup(name, service, *args, **kwargs)

        with running_agent(state, upstream, inspection_scope="all") as (_, _, directory):
            monkeypatch.setattr(socket, "getaddrinfo", lookup)
            if scheme == "https":
                context = ssl.create_default_context(
                    cafile=str(directory / "mitmproxy/mitmproxy-ca-cert.pem")
                )
                connection = http.client.HTTPSConnection(
                    "localhost", port, timeout=5, context=context
                )
            else:
                connection = http.client.HTTPConnection("localhost", port, timeout=5)
            model = f"python-fallback-{family}-{scheme}"
            try:
                connection.request(
                    "POST",
                    "/api/generate",
                    json.dumps({"model": model, "prompt": "synthetic"}),
                    {"Content-Type": "application/json"},
                )
                response = connection.getresponse()
                body = response.read()
                assert response.status == 200, body
                assert connection.sock.getpeername()[0] == host
                event = request_event(directory, model)
                assert event["process"]["pid"] == os.getpid()
            finally:
                connection.close()


@pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6])
@pytest.mark.parametrize("scheme", ["http", "https"])
def test_curl_localhost_falls_back_to_the_listening_family(state, upstream, family, scheme):
    curl = shutil.which("curl")
    assert curl, "native loopback regression requires curl"
    cert = upstream[2] if scheme == "https" else None
    with single_family_server(family, tls_cert=cert) as (server, host):
        port = server.server_port
        addresses = "[::1],127.0.0.1" if family == socket.AF_INET else "127.0.0.1,[::1]"
        with running_agent(
            state, upstream, selector=f"{os.getpid()},curl", inspection_scope="all"
        ) as (_, _, directory):
            model = f"curl-fallback-{family}-{scheme}"
            command = [
                curl,
                "--silent",
                "--show-error",
                "--fail-with-body",
                "--noproxy",
                "*",
                "--max-time",
                "8",
                "--cacert",
                str(directory / "mitmproxy/mitmproxy-ca-cert.pem"),
                "--resolve",
                f"localhost:{port}:{addresses}",
                "--header",
                "Content-Type: application/json",
                "--data",
                json.dumps({"model": model, "prompt": "synthetic"}),
                "--write-out",
                "\n%{http_code}\n%{remote_ip}",
                f"{scheme}://localhost:{port}/api/generate",
            ]
            child = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                output, error = child.communicate(timeout=10)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=3)
            assert child.returncode == 0, (output, error)
            assert output.decode().splitlines()[-2:] == ["200", host]
            event = request_event(directory, model)
            assert event["process"]["pid"] == child.pid


@pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6])
def test_numeric_loopback_refuses_instead_of_redirecting_to_the_other_family(
    state, upstream, family
):
    other = socket.AF_INET6 if family == socket.AF_INET else socket.AF_INET
    missing_host = "127.0.0.1" if family == socket.AF_INET else "::1"
    with single_family_server(other) as (server, _):
        with running_agent(state, upstream, inspection_scope="all"):
            refused(family, missing_host, server.server_port)


@pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6])
@pytest.mark.parametrize("wildcard", [False, True])
def test_loopback_listener_lookup_tracks_listen_and_close(state, upstream, family, wildcard):
    with running_agent(state, upstream, inspection_scope="all") as (_, client, directory):
        with local_server(family, wildcard=wildcard, activate=False) as (server, host):
            port = server.server_port
            refused(family, host, port)  # Bound is insufficient: the socket must listen.
            server.server_activate()
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            model = f"listener-transition-{family}-{wildcard}"
            try:
                authority = f"[{host}]" if family == socket.AF_INET6 else host
                assert (
                    client.post(
                        f"http://{authority}:{port}/api/generate",
                        json={"model": model, "prompt": "synthetic"},
                    ).status_code
                    == 200
                )
                request_event(directory, model)
            finally:
                server.shutdown()
                thread.join(timeout=3)
        refused(family, host, port)


def test_dual_stack_wildcard_listener_is_captured_on_both_addresses(state, upstream):
    with local_server(socket.AF_INET6, wildcard=True, ipv6_only=False) as (server, _):
        with running_agent(state, upstream, inspection_scope="all") as (_, client, directory):
            for host in ("127.0.0.1", "[::1]"):
                model = f"dual-stack-listener-{host}"
                response = client.post(
                    f"http://{host}:{server.server_port}/api/generate",
                    json={"model": model, "prompt": "synthetic"},
                )
                assert response.status_code == 200
                request_event(directory, model)
