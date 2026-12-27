"""
Cyber Shield 253 - Module Imprimantes
Fichier : protocols.py

Lecture seule des informations d'une imprimante : ports ouverts, IPP, SNMP et page web.
Aucun mot de passe n'est essaye, aucune impression n'est lancee, aucun reglage n'est change.
Rien n'est envoye sur le port 9100 : certaines imprimantes imprimeraient ce qu'elles recoivent.
"""

from __future__ import annotations

import html
import http.client
import os
import re
import socket
import ssl
import struct
import warnings

MAX_BYTES = 200_000
OIDS = {"modele": "1.3.6.1.2.1.25.3.2.1.3.1", "description": "1.3.6.1.2.1.1.1.0", "nom": "1.3.6.1.2.1.1.5.0",
        "serie": "1.3.6.1.2.1.43.5.1.1.17.1"}


def clean(text, size: int = 160) -> str:
    """Une imprimante controle ces textes : on enleve les caracteres invisibles et on coupe."""
    return re.sub(r"\s+", " ", re.sub(r"[^\x20-\x7e\u00a0-\u024f]", " ", str(text or ""))).strip()[:size]


def port_open(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


# ---------------------------------------------------------------- SNMP v1 (lecture)
def _tlv(tag: int, body: bytes) -> bytes:
    size = len(body)
    head = bytes([size]) if size < 128 else bytes([0x82]) + struct.pack(">H", size)
    return bytes([tag]) + head + body


def _oid(text: str) -> bytes:
    parts = [int(p) for p in text.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for n in parts[2:]:
        chunk = [n & 0x7F]
        while n := n >> 7:
            chunk.append((n & 0x7F) | 0x80)
        out += bytes(reversed(chunk))
    return bytes(out)


def _read(data: bytes, pos: int) -> tuple[int, bytes, int]:
    tag, size, pos = data[pos], data[pos + 1], pos + 2
    if size & 0x80:
        count = size & 0x7F
        if not 1 <= count <= 3:
            raise ValueError("longueur SNMP invalide")
        size, pos = int.from_bytes(data[pos:pos + count], "big"), pos + count
    if pos + size > len(data):
        raise ValueError("reponse SNMP coupee")
    return tag, data[pos:pos + size], pos + size


def snmp_get(host: str, oid: str, port: int = 161, timeout: float = 1.0) -> str | None:
    """Valeur lue avec la communaute d'usine « public », ou None si l'imprimante ne repond pas."""
    number = os.urandom(3)
    bind = _tlv(0x30, _tlv(0x30, _tlv(0x06, _oid(oid)) + b"\x05\x00"))
    pdu = _tlv(0xA0, _tlv(0x02, b"\x01" + number) + b"\x02\x01\x00\x02\x01\x00" + bind)
    message = _tlv(0x30, b"\x02\x01\x00" + _tlv(0x04, b"public") + pdu)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.connect((host, port))
            s.send(message)
            data = s.recv(4096)
            _, body, _ = _read(data, 0)
            _, _, pos = _read(body, 0)
            _, _, pos = _read(body, pos)
            _, answer, _ = _read(body, pos)
            _, ident, pos = _read(answer, 0)
            if ident != b"\x01" + number:
                return None
            _, error, pos = _read(answer, pos)
            _, _, pos = _read(answer, pos)
            if any(error):
                return ""                                  # il repond, mais ne connait pas cette valeur
            _, binds, _ = _read(answer, pos)
            _, pair, _ = _read(binds, 0)
            _, _, pos = _read(pair, 0)
            tag, value, _ = _read(pair, pos)
            return clean(value.decode("utf-8", "replace")) if tag == 0x04 else ""
        except (OSError, ValueError, IndexError):
            return None


def snmp_info(host: str, port: int = 161, timeout: float = 1.0) -> dict[str, str]:
    name = snmp_get(host, OIDS["description"], port, timeout)
    if name is None:
        return {}
    info = {"description": name}
    for key in ("modele", "nom", "serie"):
        info[key] = snmp_get(host, OIDS[key], port, timeout) or ""
    return info


def _http(host: str, port: int, method: str, path: str, timeout: float, body: bytes | None = None, headers: dict | None = None):
    """Reponse HTTP (code, en-tetes, debut du contenu), ou None. Les redirections ne sont pas suivies."""
    link = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        link.request(method, path, body, {"User-Agent": "CyberShield253", **(headers or {})})
        r = link.getresponse()
        return r.status, r.headers, r.read(MAX_BYTES)
    except (OSError, http.client.HTTPException, ValueError):
        return None
    finally:
        link.close()


# ---------------------------------------------------------------- IPP (lecture)
def ipp_info(host: str, port: int = 631, timeout: float = 3.0) -> dict[str, list[str]]:
    """Attributs publics de l'imprimante (operation Get-Printer-Attributes)."""
    def attr(tag: int, name: str, value: str) -> bytes:
        return bytes([tag]) + struct.pack(">H", len(name)) + name.encode() + struct.pack(">H", len(value)) + value.encode()

    for path in ("ipp/print", "ipp/printer", ""):
        body = (b"\x01\x01\x00\x0b\x00\x00\x00\x01\x01" + attr(0x47, "attributes-charset", "utf-8")
                + attr(0x48, "attributes-natural-language", "en") + attr(0x45, "printer-uri", f"ipp://{host}:{port}/{path}") + b"\x03")
        answer = _http(host, port, "POST", f"/{path}", timeout, body, {"Content-Type": "application/ipp"})
        if answer is None:
            return {}
        found = _ipp_parse(answer[2]) if answer[0] == 200 else {}
        if "printer-make-and-model" in found:
            return found
    return {}


def _ipp_parse(data: bytes) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    pos, name = 8, ""
    try:
        while pos < len(data) and data[pos] != 0x03:
            tag, pos = data[pos], pos + 1
            if tag < 0x10:
                continue
            size, = struct.unpack_from(">H", data, pos)
            if size:
                name = data[pos + 2:pos + 2 + size].decode("ascii", "replace")
            pos += 2 + size
            size, = struct.unpack_from(">H", data, pos)
            if tag >= 0x35 and len(found.setdefault(name, [])) < 20:
                found[name].append(clean(data[pos + 2:pos + 2 + size].decode("utf-8", "replace")))
            pos += 2 + size
    except (struct.error, IndexError):
        pass
    return found


# ---------------------------------------------------------------- page web
def web_info(host: str, port: int, timeout: float = 3.0) -> dict | None:
    """Titre de la page d'accueil. Aucune connexion a l'administration n'est tentee."""
    answer = _http(host, port, "GET", "/", timeout)
    if answer is None:
        return None
    status, headers, data = answer
    title = re.search(r"<title[^>]*>(.*?)</title>", data.decode("utf-8", "replace"), re.I | re.S)
    return {"vers_https": 300 <= status < 400 and (headers.get("Location") or "").lower().startswith("https:"),
            "titre": clean(html.unescape(title.group(1))) if title else "", "serveur": clean(headers.get("Server"), 80)}


def tls_version(host: str, port: int, timeout: float = 3.0) -> str:
    """Version TLS negociee, en acceptant expres les anciennes pour pouvoir les signaler."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            context.minimum_version = ssl.TLSVersion.TLSv1
            context.set_ciphers("ALL:@SECLEVEL=0")
        with socket.create_connection((host, port), timeout=timeout) as raw, context.wrap_socket(raw) as s:
            return s.version() or ""
    except (OSError, ValueError):
        return ""
