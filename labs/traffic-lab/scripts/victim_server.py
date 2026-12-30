#!/usr/bin/env python3
"""Local-only synthetic HTTP + UDP DNS server for labs/traffic-lab."""
import http.server
import socket
import socketserver
import struct
import threading


class LabHTTPHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _send(self, code: int, body: bytes, ctype: str = "application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/beacon"):
            self._send(200, b'{"cmd":"noop","sleep":1}')
        elif self.path.startswith("/api/status"):
            self._send(200, b'{"status":"ok","nodes":4}')
        elif self.path.startswith("/assets/"):
            self._send(200, b"/* static lab asset */" * 40, "text/css")
        else:
            self._send(200, b'{"page":"home","ok":true}')

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else b""
        if self.path.startswith("/login"):
            if b"valid_user" in body:
                self._send(200, b'{"auth":"ok"}')
            else:
                self._send(401, b'{"auth":"denied"}')
        else:
            self._send(200, b'{"received":true}')


def _build_dns_response(query: bytes) -> bytes:
    if len(query) < 12:
        return b""
    tid = query[:2]
    # Standard response, no error, QDCOUNT=1, ANCOUNT=1
    header = tid + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
    # Find end of QNAME
    idx = 12
    while idx < len(query) and query[idx] != 0:
        idx += 1 + query[idx]
    qend = idx + 5  # null byte + QTYPE(2) + QCLASS(2)
    if qend > len(query):
        return b""
    question = query[12:qend]
    # Pointer to offset 12 (0xc00c), Type A (1), Class IN (1), TTL 60, RDLEN 4, IP 172.28.0.10
    answer = struct.pack(">HHHLH4B", 0xC00C, 1, 1, 60, 4, 172, 28, 0, 10)
    return header + question + answer


def run_dns():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", 53))
    while True:
        data, addr = sock.recvfrom(1024)
        resp = _build_dns_response(data)
        if resp:
            sock.sendto(resp, addr)


if __name__ == "__main__":
    t_dns = threading.Thread(target=run_dns, daemon=True)
    t_dns.start()
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    httpd = socketserver.ThreadingTCPServer(("0.0.0.0", 8080), LabHTTPHandler)
    print("victim-web listening on TCP/8080 and UDP/53", flush=True)
    httpd.serve_forever()
