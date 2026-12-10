"""The allow-list proxy that is an agent container's only way out."""

from __future__ import annotations

import socket
import socketserver
import threading

import pytest

from sdlc_orchestrator.egress_proxy import make_server, parse_allow, split_target


class _Echo(socketserver.BaseRequestHandler):
    connections = 0

    def handle(self):
        type(self).connections += 1
        while data := self.request.recv(4096):
            self.request.sendall(b"echo:" + data)


@pytest.fixture
def upstream():
    _Echo.connections = 0
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Echo)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def _proxy(allow):
    server = make_server("127.0.0.1", 0, parse_allow(allow))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _ask(proxy, request: bytes) -> tuple[socket.socket, str]:
    s = socket.create_connection(proxy.server_address, timeout=5)
    s.sendall(request)
    reply = b""
    while b"\r\n\r\n" not in reply:
        chunk = s.recv(4096)
        if not chunk:
            break
        reply += chunk
    return s, reply.split(b"\r\n", 1)[0].decode()


def test_an_allowed_host_is_tunnelled(upstream):
    proxy = _proxy([f"localhost:{upstream}"])
    try:
        s, status = _ask(proxy, f"CONNECT localhost:{upstream} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        assert status == "HTTP/1.1 200 Connection Established"
        s.sendall(b"hello")
        assert s.recv(100) == b"echo:hello"
        s.close()
    finally:
        proxy.shutdown()


@pytest.mark.parametrize("request_line, expected", [
    ("CONNECT evil.example:443 HTTP/1.1", "HTTP/1.1 403 Forbidden"),        # host not listed
    ("CONNECT localhost:1 HTTP/1.1", "HTTP/1.1 403 Forbidden"),             # listed host, other port
    ("CONNECT 127.0.0.1:{port} HTTP/1.1", "HTTP/1.1 403 Forbidden"),        # same machine, other name
    ("GET http://localhost:{port}/ HTTP/1.1", "HTTP/1.1 405 Method Not Allowed"),   # plain HTTP
    ("CONNECT localhost HTTP/1.1", "HTTP/1.1 403 Forbidden"),              # no port
])
def test_everything_else_is_refused_without_reaching_upstream(upstream, request_line, expected):
    proxy = _proxy([f"localhost:{upstream}"])
    try:
        line = request_line.format(port=upstream)
        s, status = _ask(proxy, f"{line}\r\nHost: x\r\n\r\n".encode())
        s.close()
        assert status == expected
        assert _Echo.connections == 0
    finally:
        proxy.shutdown()


def test_an_oversized_request_is_refused(upstream):
    proxy = _proxy([f"localhost:{upstream}"])
    try:
        s, status = _ask(proxy, b"CONNECT localhost:1 HTTP/1.1\r\nX: " + b"a" * 20000 + b"\r\n\r\n")
        s.close()
        assert status.startswith("HTTP/1.1 431")
    finally:
        proxy.shutdown()


def test_allow_entries_are_exact_host_names():
    assert parse_allow(["API.Anthropic.com", "pypi.org:8443"]) == {("api.anthropic.com", 443), ("pypi.org", 8443)}
    for bad in ("*.example.com", "https://example.com", "exa mple.com", "example.com:0", "example.com:99999",
                "-bad.example.com", ""):
        with pytest.raises(ValueError):
            parse_allow([bad])
    assert split_target("example.com") == (None, 0)          # a request must name its port
