"""An allow-list proxy: the only way out of an agent container's network.

Agent containers sit on a Docker network with no route out (``--internal``).
This proxy is the one container attached to both that network and an outside
network. It accepts only ``CONNECT host:port`` (HTTPS tunnels) to the hosts it
was started with, compared by exact name, and refuses everything else: plain
HTTP, other methods, other hosts and ports. Every decision is written to
stdout, so the orchestrator can keep the log.

This file runs inside the container with ``python3 -I``: standard library only,
no imports from the orchestrator.
"""

from __future__ import annotations

import argparse
import re
import select
import socket
import socketserver
import sys
import threading

MAX_HEADER = 16 * 1024
CONNECT_TIMEOUT = 15.0
IDLE_TIMEOUT = 300.0
_HOST = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")
_lock = threading.Lock()


def parse_allow(entries: list[str]) -> frozenset[tuple[str, int]]:
    """``host`` or ``host:port`` entries (port 443 by default) as (host, port) pairs."""
    allowed = set()
    for entry in entries:
        host, port = split_target(entry, default_port=443)
        if host is None:
            raise ValueError(f"not a host name: {entry!r}")
        allowed.add((host, port))
    return frozenset(allowed)


def split_target(target: str, *, default_port: int | None = None) -> tuple[str | None, int]:
    host, sep, port_text = target.strip().lower().rpartition(":")
    if not sep:
        host, port_text = port_text, ""
    if not port_text:
        if default_port is None:
            return None, 0
        port = default_port
    elif port_text.isdigit() and 0 < int(port_text) < 65536:
        port = int(port_text)
    else:
        return None, 0
    host = host.rstrip(".")
    if not _HOST.match(host) or len(host) > 253:
        return None, 0
    return host, port


def log(line: str) -> None:
    with _lock:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()


class Handler(socketserver.BaseRequestHandler):
    allowed: frozenset[tuple[str, int]] = frozenset()

    def _reply(self, status: str) -> None:
        try:
            self.request.sendall(f"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
        except OSError:
            pass

    def handle(self) -> None:
        client = self.request
        client.settimeout(CONNECT_TIMEOUT)
        data = b""
        try:
            while b"\r\n\r\n" not in data:
                chunk = client.recv(4096)
                if not chunk:
                    return
                data += chunk
                if len(data) > MAX_HEADER:
                    log("DENY oversized-request")
                    self._reply("431 Request Header Fields Too Large")
                    return
        except OSError:
            return
        head, _, rest = data.partition(b"\r\n\r\n")
        request_line = head.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        parts = request_line.split()
        if len(parts) != 3 or parts[0].upper() != "CONNECT":
            log(f"DENY {request_line[:200]!r} (only CONNECT tunnels are allowed)")
            self._reply("405 Method Not Allowed")
            return
        host, port = split_target(parts[1])
        if host is None or (host, port) not in self.allowed:
            log(f"DENY CONNECT {parts[1][:200]}")
            self._reply("403 Forbidden")
            return
        try:
            upstream = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
        except OSError as exc:
            log(f"FAIL CONNECT {host}:{port} ({exc.__class__.__name__})")
            self._reply("502 Bad Gateway")
            return
        log(f"ALLOW CONNECT {host}:{port}")
        with upstream:
            try:
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if rest:
                    upstream.sendall(rest)
                relay(client, upstream)
            except OSError:
                return


def relay(a: socket.socket, b: socket.socket) -> None:
    peers = {a: b, b: a}
    while True:
        ready, _, _ = select.select(list(peers), [], [], IDLE_TIMEOUT)
        if not ready:
            return
        for sock in ready:
            chunk = sock.recv(65536)
            if not chunk:
                return
            peers[sock].sendall(chunk)


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_server(bind: str, port: int, allowed: frozenset[tuple[str, int]]) -> Server:
    handler = type("BoundHandler", (Handler,), {"allowed": allowed})
    return Server((bind, port), handler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=3128)
    parser.add_argument("--allow", action="append", default=[], help="host or host:port (default port 443)")
    args = parser.parse_args(argv)
    allowed = parse_allow(args.allow)
    server = make_server(args.bind, args.port, allowed)
    log(f"listening on {args.bind}:{args.port}; allowed: "
        + (", ".join(f"{h}:{p}" for h, p in sorted(allowed)) or "nothing"))
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
