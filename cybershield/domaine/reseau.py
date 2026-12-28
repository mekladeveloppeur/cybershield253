"""
Cyber Shield 253 - Module Domaine
Fichier : reseau.py

Lectures publiques : DNS, certificat, page d'accueil et journaux de certificats.
Le DNS passe par HTTPS (Cloudflare, puis Google) : aucun paquet a installer.
Les connexions vont seulement vers des adresses Internet publiques, sur les ports 80 et 443.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
import warnings

DOH = ("https://cloudflare-dns.com/dns-query", "https://dns.google/resolve")
TYPES = {"A": 1, "NS": 2, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28}
AGENT = "CyberShield253 (+https://cybershield253.onrender.com/domaine)"
MAX_JSON = 6_000_000
NAT64 = ipaddress.ip_network("64:ff9b::/96")


class Panne(Exception):
    """Le controle n'a pas pu se faire : ce n'est ni bon ni mauvais."""


def _json(url: str, timeout: float, accept: str = "application/json"):
    demande = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": AGENT})
    try:
        with urllib.request.urlopen(demande, timeout=timeout) as r:
            return json.loads(r.read(MAX_JSON))
    except (OSError, ValueError, http.client.HTTPException) as e:
        raise Panne(str(e)) from e


def _texte(data: str) -> str:
    """Cloudflare decoupe les longs TXT en morceaux entre guillemets, Google les recolle."""
    morceaux = re.findall(r'"((?:[^"\\]|\\.)*)"', data)
    return re.sub(r"\\(.)", r"\1", "".join(morceaux)) if morceaux else data


def dns(nom: str, genre: str, timeout: float = 5) -> list[str] | None:
    """Reponses DNS, liste vide s'il n'y en a pas, None si le nom n'existe pas."""
    question = urllib.parse.urlencode({"name": nom, "type": genre})
    erreur = Panne("DNS")
    for service in DOH:
        try:
            r = _json(f"{service}?{question}", timeout, "application/dns-json")
        except Panne as e:
            erreur = e
            continue
        if not isinstance(r, dict) or r.get("Status") not in (0, 3):
            erreur = Panne("le DNS du domaine ne répond pas correctement")
            continue
        if r["Status"] == 3:
            return None
        valeurs = [str(a.get("data", "")) for a in r.get("Answer") or [] if a.get("type") == TYPES[genre]]
        return [_texte(v) if genre == "TXT" else v for v in valeurs][:50]
    raise erreur


def adresses(nom: str) -> list[str]:
    """Adresses publiques du site, IPv4 d'abord. Une adresse privee est refusee."""
    bonnes = []
    for genre in ("A", "AAAA"):
        for valeur in dns(nom, genre) or []:
            try:
                ip = ipaddress.ip_address(valeur)
            except ValueError:
                continue
            if ip.version == 6 and ip in NAT64:      # peut cacher une adresse IPv4 privee
                continue
            if ip.is_global and not ip.is_multicast and getattr(ip, "ipv4_mapped", None) is None and getattr(ip, "sixtofour", None) is None:
                bonnes.append(str(ip))
    return bonnes


def _socket(ip: str, port: int, timeout: float) -> socket.socket:
    return socket.create_connection((ip, port), timeout=timeout)


def _lire(prise, nom: str) -> tuple[int, dict]:
    """Une seule demande, sans suivre de redirection et sans lire la page."""
    lien = http.client.HTTPConnection(nom)
    lien.sock = prise
    try:
        lien.request("GET", "/", headers={"User-Agent": AGENT, "Accept": "text/html", "Connection": "close"})
        r = lien.getresponse()
        return r.status, {k.lower(): v for k, v in r.getheaders()}
    except (OSError, ValueError, http.client.HTTPException) as e:
        raise Panne(str(e)) from e
    finally:
        lien.close()


def http_simple(nom: str, ip: str, timeout: float = 6) -> tuple[int, dict] | None:
    """Reponse en HTTP sans chiffrement, ou None si le port 80 est ferme."""
    try:
        prise = _socket(ip, 80, timeout)
    except ConnectionRefusedError:
        return None
    except OSError as e:
        raise Panne(str(e)) from e
    return _lire(prise, nom)


def https(nom: str, ip: str, timeout: float = 8, contexte: ssl.SSLContext | None = None) -> dict:
    """{"etat": "ok" | "certificat" | "ferme", ...}. Le certificat est verifie comme par un navigateur."""
    try:
        prise = _socket(ip, 443, timeout)
    except ConnectionRefusedError:
        return {"etat": "ferme"}
    except OSError as e:
        raise Panne(str(e)) from e
    try:
        chiffree = (contexte or ssl.create_default_context()).wrap_socket(prise, server_hostname=nom)
    except ssl.SSLCertVerificationError as e:
        prise.close()
        return {"etat": "certificat", "raison": e.verify_message or "certificat refusé", "code": e.verify_code}
    except OSError as e:
        prise.close()
        raise Panne(str(e)) from e
    fin = (chiffree.getpeercert() or {}).get("notAfter", "")
    resultat = {"etat": "ok", "fin": ssl.cert_time_to_seconds(fin) if fin else None, "tls": chiffree.version()}
    try:
        resultat["code"], resultat["entetes"] = _lire(chiffree, nom)
    except Panne:
        resultat["code"], resultat["entetes"] = 0, None
    return resultat


def ancien_tls(nom: str, ip: str, timeout: float = 5) -> bool | None:
    """Le site accepte-t-il encore TLS 1.0 ou 1.1 ? None si cet ordinateur ne sait pas le tester."""
    contexte = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    contexte.check_hostname, contexte.verify_mode = False, ssl.CERT_NONE
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            contexte.set_ciphers("ALL:@SECLEVEL=0")
            contexte.minimum_version, contexte.maximum_version = ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1
    except (ValueError, ssl.SSLError):
        return None
    try:
        with _socket(ip, 443, timeout) as prise, contexte.wrap_socket(prise, server_hostname=nom) as s:
            return s.version() in ("TLSv1", "TLSv1.1")
    except ssl.SSLError:
        return False
    except OSError:
        return None


def sous_domaines(domaine: str, timeout: float = 12) -> list[str]:
    """Noms deja publies dans les journaux de certificats (crt.sh). Rien n'est essaye ni devine."""
    lignes = _json("https://crt.sh/?" + urllib.parse.urlencode({"q": "%." + domaine, "output": "json", "exclude": "expired"}), timeout)
    noms = set()
    for ligne in lignes if isinstance(lignes, list) else []:
        for nom in str(ligne.get("name_value", "")).lower().split():
            nom = nom[2:] if nom.startswith("*.") else nom
            if nom.endswith("." + domaine) and re.fullmatch(r"[a-z0-9._-]{1,253}", nom):
                noms.add(nom)
    return sorted(noms)
