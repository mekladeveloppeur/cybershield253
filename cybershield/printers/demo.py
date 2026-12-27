"""Fausse imprimante mal configuree, sur 127.0.0.1 seulement, pour les demonstrations et les tests."""

from __future__ import annotations

import socketserver
import struct
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .protocols import OIDS, _oid, _read, _tlv

MODEL = "Brother MFC-DEMO253 (imprimante fictive)"


def _attr(tag: int, name: str, value: str) -> bytes:
    raw = value.encode()
    return bytes([tag]) + struct.pack(">H", len(name)) + name.encode() + struct.pack(">H", len(raw)) + raw


class _Web(BaseHTTPRequestHandler):
    model, https = MODEL, False

    def _send(self, body: bytes, kind: str):
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(f"<html><title>{self.model}</title></html>".encode(), "text/html")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self._send(b"\x01\x01\x00\x00\x00\x00\x00\x01\x04" + _attr(0x41, "printer-make-and-model", self.model)
                   + _attr(0x44, "uri-security-supported", "none") + _attr(0x41, "printer-firmware-string-version", "1.07")
                   + b"\x03", "application/ipp")

    def log_message(self, *args):
        pass


class _Snmp(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        _, body, _ = _read(data, 0)
        _, version, pos = _read(body, 0)
        _, community, pos = _read(body, pos)
        _, pdu, _ = _read(body, pos)
        _, number, pos = _read(pdu, 0)
        values = {_oid(OIDS["modele"]): MODEL, _oid(OIDS["description"]): "Imprimante fictive Cyber Shield 253",
                  _oid(OIDS["nom"]): "IMP-DEMO", _oid(OIDS["serie"]): "DEMO-000253"}
        oid, value = next(((o, v) for o, v in values.items() if o in data), (b"\x2b", ""))
        bind = _tlv(0x30, _tlv(0x30, _tlv(0x06, oid) + _tlv(0x04, value.encode())))
        answer = _tlv(0xA2, _tlv(0x02, number) + b"\x02\x01\x00\x02\x01\x00" + bind)
        sock.sendto(_tlv(0x30, _tlv(0x02, version) + _tlv(0x04, community) + answer), self.client_address)


class _Silent(socketserver.BaseRequestHandler):
    received = b""

    def handle(self):
        self.request.settimeout(1)
        try:
            type(self).received += self.request.recv(100)     # doit rester vide : l'outil n'envoie rien ici
        except OSError:
            pass


@contextmanager
def fake_printer(names=("ftp", "telnet", "web", "snmp", "lpd", "ipp", "brut")):
    """Donne les ports de la fausse imprimante, puis l'arrete."""
    servers, ports = [], {"ftp": 1, "telnet": 1, "web": 1, "snmp": 1, "https": 1, "lpd": 1, "ipp": 1, "brut": 1}
    for name in names:
        if name in ("web", "ipp"):
            server = ThreadingHTTPServer(("127.0.0.1", 0), _Web)
        elif name == "snmp":
            server = socketserver.ThreadingUDPServer(("127.0.0.1", 0), _Snmp)
        else:
            server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Silent)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        ports[name] = server.server_address[1]
    try:
        yield ports
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
