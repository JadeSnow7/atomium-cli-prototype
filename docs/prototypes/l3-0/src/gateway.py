import hmac
import secrets
import socket
import ssl
import threading
import time
from pathlib import Path
from live import now


def request(sock):
    f = sock.makefile("rb", buffering=0)
    line = f.readline(8193).decode("ascii").strip()
    headers = {}
    for _ in range(32):
        row = f.readline(8193)
        if row == b"\r\n":
            return line, headers
        if not row or len(row) > 8192:
            break
        k, v = row.decode("ascii").strip().split(":", 1)
        headers[k.lower()] = v.strip()
    raise ValueError("invalid fixture HTTP header")


def denied(s):
    s.sendall(
        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )


class Gateway:
    def __init__(self):
        self.token = b"L3-canary-" + secrets.token_urlsafe(32).encode()
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.load_cert_chain("tmp/cert.pem", "tmp/key.pem")
        self.events = {}
        self.logs = []
        self.sent = []
        self.path = Path("tmp/mock.sock")
        self.path.unlink(missing_ok=True)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(str(self.path))
        self.sock.listen()
        self.sock.settimeout(0.1)
        self.done = False
        self.workers = []
        self.thread = threading.Thread(target=self.run)
        self.thread.start()

    def run(self):
        while not self.done:
            try:
                s, _ = self.sock.accept()
            except TimeoutError:
                continue
            t = threading.Thread(target=self.handle, args=(s,))
            self.workers.append(t)
            t.start()

    def handle(self, s):
        with s:
            s.settimeout(10)
            try:
                tag = s.recv(1)
                line, h = request(s)
                if tag == b"P":
                    self.events["connect_request"] = line
                    if line != "CONNECT allow.example.invalid:443 HTTP/1.1":
                        denied(s)
                        return
                    s.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    with self.tls.wrap_socket(s, server_side=True) as secure:
                        req, _ = request(secure)
                        self.events["tls_get"] = req
                        secure.sendall(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nTUNNEL\n"
                        )
                elif (
                    tag == b"B"
                    and line == "GET /v1/events HTTP/1.1"
                    and h.get("authorization") == "Bearer guest-placeholder"
                ):
                    self.events["guest_placeholder_verified"] = True
                    # Independent HTTP upstream observes the actual rewritten request.
                    sender, receiver = socket.socketpair()
                    t = threading.Thread(target=self.upstream, args=(receiver,))
                    t.start()
                    with sender:
                        sender.sendall(
                            b"GET /v1/events HTTP/1.1\r\nHost: fixture\r\nAuthorization: Bearer "
                            + self.token
                            + b"\r\n\r\n"
                        )
                        while data := sender.recv(8192):
                            s.sendall(data)
                    t.join()
                else:
                    denied(s)
            except (OSError, ValueError) as e:
                self.logs.append(type(e).__name__)

    def upstream(self, s):
        with s:
            _, h = request(s)
            self.events["upstream_received_host_token"] = hmac.compare_digest(
                h["authorization"].encode(), b"Bearer " + self.token
            )
            if not self.events["upstream_received_host_token"]:
                denied(s)
                return
            s.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
            )
            for i, part in enumerate([b"one", b"two", b"[DONE]"]):
                if i:
                    time.sleep(0.18)
                self.sent.append(now())
                s.sendall(b"data: " + part + b"\n\n")

    def close(self):
        self.done = True
        self.thread.join()
        self.sock.close()
        for t in self.workers:
            t.join()
        self.path.unlink(missing_ok=True)
