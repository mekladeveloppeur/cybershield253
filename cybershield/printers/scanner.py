"""
Cyber Shield 253 - Module Imprimantes
Fichier : scanner.py

Trouve les imprimantes d'un reseau prive et note leur configuration.
"""

from __future__ import annotations

import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime

from . import protocols

PORTS = {"ftp": 21, "telnet": 23, "web": 80, "snmp": 161, "https": 443, "lpd": 515, "ipp": 631, "brut": 9100}
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8")]
MAX_HOSTS = 256
RANK = {"ELEVEE": 3, "MOYENNE": 2, "FAIBLE": 1}
BRANDS = {"Brother": "brother", "HP": r"\bhp\b|hewlett", "Canon": "canon", "Epson": "epson", "Xerox": "xerox", "Ricoh": "ricoh",
          "Kyocera": "kyocera", "Lexmark": "lexmark", "Konica Minolta": "konica|bizhub", "Samsung": "samsung", "Toshiba": "toshiba",
          "Sharp": r"\bsharp\b", "OKI": r"\boki\b", "Pantum": "pantum", "Fujifilm": "fuji"}

# code : (gravite, points, constat, risque, correction)
RULES = {
    "telnet": ("ELEVEE", 25, "Telnet est ouvert", "Les commandes et les mots de passe circulent sans chiffrement.",
               "Désactiver Telnet dans les réglages réseau de l'imprimante."),
    "snmp-serie": ("ELEVEE", 25, "Le numéro de série est lisible par tout le réseau (SNMP « public »)",
                   "Chez certaines marques, il permet de retrouver le mot de passe d'usine.",
                   "Changer le mot de passe administrateur, puis désactiver SNMP v1/v2 ou passer à SNMP v3."),
    "snmp": ("MOYENNE", 15, "SNMP répond avec le mot de passe d'usine « public »",
             "Modèle, réglages et activité sont lisibles par tout le réseau.",
             "Désactiver SNMP v1/v2 ou passer à SNMP v3."),
    "ftp": ("MOYENNE", 12, "FTP est ouvert", "Les fichiers et les mots de passe circulent sans chiffrement.",
            "Désactiver FTP s'il ne sert pas."),
    "web-clair": ("MOYENNE", 12, "La page d'administration s'ouvre sans chiffrement",
                  "Le mot de passe administrateur peut être lu sur le réseau.", "Activer HTTPS et la redirection automatique vers HTTPS."),
    "brut": ("MOYENNE", 10, "Impression directe ouverte (port 9100)",
             "Tout appareil du réseau peut envoyer des documents ou des commandes sans s'identifier.",
             "N'autoriser que le serveur d'impression, avec le filtre d'adresses de l'imprimante ou un pare-feu."),
    "ipp-clair": ("FAIBLE", 6, "L'impression IPP accepte les documents sans chiffrement",
                  "Un document peut être lu pendant son envoi.", "Activer IPPS et refuser IPP sans chiffrement."),
    "lpd": ("FAIBLE", 5, "L'ancien service LPD est ouvert", "Il ne demande pas d'identification.", "Désactiver LPD s'il ne sert pas."),
    "tls-ancien": ("FAIBLE", 6, "HTTPS utilise une version ancienne de TLS", "Ce chiffrement est dépassé.",
                   "Mettre à jour le logiciel interne et activer TLS 1.2 ou plus récent."),
}
# Bulletins publics a comparer avec le modele. Ils n'enlevent pas de points : la version exacte reste a verifier.
ADVISORIES = [
    ("Brother", r"brother", "CVE-2024-51978", "Sur de nombreux modèles, le mot de passe d'usine se calcule à partir du numéro de série. "
     "La mise à jour ne suffit pas pour les appareils déjà fabriqués : il faut changer ce mot de passe.",
     "https://www.rapid7.com/blog/post/multiple-brother-devices-multiple-vulnerabilities-fixed/"),
    ("Xerox", r"versalink", "CVE-2024-12510 et CVE-2024-12511", "Un attaquant qui a accès aux réglages peut faire envoyer les mots de passe du "
     "réseau vers son serveur. Versions 57.69.91 et antérieures.",
     "https://www.rapid7.com/blog/post/2025/02/14/xerox-versalink-c7025-multifunction-printer-pass-back-attack-vulnerabilities-fixed"),
    ("HP", r"laserjet", "CVE-2025-26506 à CVE-2025-26508", "Sur certains modèles, un document PostScript piégé peut prendre le contrôle de l'imprimante.",
     "https://support.hp.com/us-en/document/ish_11953771-11953793-16/hpsbpi04007"),
]
MANUAL = ["Le mot de passe administrateur d'usine a été changé.", "Le logiciel interne est à jour sur le site du fabricant.",
          "L'imprimante n'est pas accessible depuis Internet.", "Elle est sur un réseau séparé des postes et des serveurs.",
          "Le compte utilisé pour « scanner vers un dossier » a des droits limités.", "La mémoire est effacée avant la vente ou la mise au rebut."]


@dataclass
class Finding:
    code: str
    severity: str
    points: int
    title: str
    risk: str
    fix: str


@dataclass
class Printer:
    host: str
    brand: str = ""
    model: str = ""
    name: str = ""
    firmware: str = ""
    services: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    advisories: list[tuple] = field(default_factory=list)
    password_checked: bool = False

    @property
    def score(self) -> int:
        """Sans confirmation du mot de passe, la note ne depasse pas 89 : un A serait trompeur."""
        return min(100 if self.password_checked else 89, max(0, 100 - sum(f.points for f in self.findings)))

    @property
    def grade(self) -> str:
        return next(g for limit, g in ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F")) if self.score >= limit)


@dataclass
class PrinterScan:
    targets: str
    consent: str
    started_at: str
    hosts: int = 0
    printers: list[Printer] = field(default_factory=list)
    others: list[str] = field(default_factory=list)      # imprimante partagee par un ordinateur, par exemple


def parse_targets(values: list[str]) -> list[str]:
    """Adresses privees seulement, 256 au maximum : l'outil n'est pas fait pour parcourir Internet."""
    hosts: list[str] = []
    for value in values:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise ValueError(f"adresse invalide : {value} (exemple : 192.168.1.50 ou 192.168.1.0/24)") from None
        if network.version != 4 or not any(network.subnet_of(p) for p in PRIVATE):
            raise ValueError(f"{value} n'est pas une adresse de réseau privé")
        if network.num_addresses > MAX_HOSTS:
            raise ValueError(f"{value} est trop grand : {MAX_HOSTS} adresses au maximum (/24)")
        hosts += [str(h) for h in network.hosts()]
    hosts = list(dict.fromkeys(hosts))
    if len(hosts) > MAX_HOSTS:
        raise ValueError(f"trop d'adresses : {MAX_HOSTS} au maximum par analyse")
    return hosts


def check_host(host: str, ports: dict[str, int] | None = None, timeout: float = 1.5, password_checked: bool = False) -> Printer | str | None:
    """Une imprimante, l'adresse d'un simple partage d'impression, ou None."""
    p = {**PORTS, **(ports or {})}
    opened = {n for n in ("ipp", "brut", "lpd", "web", "https", "telnet", "ftp") if protocols.port_open(host, p[n], timeout)}
    snmp = protocols.snmp_info(host, p["snmp"], min(timeout, 1.0))
    if not opened & {"ipp", "brut", "lpd"} and not snmp.get("serie"):
        return None
    ipp = protocols.ipp_info(host, p["ipp"], timeout * 2) if "ipp" in opened else {}
    web = protocols.web_info(host, p["web"], timeout * 2) if "web" in opened else None
    if not opened & {"brut", "lpd"} and not snmp.get("serie") and "printer-make-and-model" not in ipp:
        return host

    first = lambda key: (ipp.get(key) or [""])[0]
    texts = [first("printer-make-and-model"), snmp.get("modele", ""), snmp.get("description", ""), web["titre"] if web else ""]
    model = next((t for t in texts if t), "Modèle inconnu")
    brand = next((b for b, rule in BRANDS.items() if re.search(rule, " ".join(texts), re.I)), "")
    printer = Printer(host, brand, model, snmp.get("nom") or first("printer-name"), first("printer-firmware-string-version"),
                      sorted(opened) + (["snmp"] if snmp else []), password_checked=password_checked)
    codes = [c for c in ("telnet", "ftp", "brut", "lpd") if c in opened]
    if snmp:
        codes.append("snmp-serie" if snmp.get("serie") else "snmp")
    if web and not web["vers_https"]:
        codes.append("web-clair")
    if "none" in ipp.get("uri-security-supported", []):
        codes.append("ipp-clair")
    if "https" in opened and protocols.tls_version(host, p["https"], timeout * 2) in ("SSLv3", "TLSv1", "TLSv1.1"):
        codes.append("tls-ancien")
    printer.findings = sorted((Finding(c, *RULES[c]) for c in codes), key=lambda f: (-RANK[f.severity], -f.points))
    printer.advisories = [a for a in ADVISORIES if re.search(a[1], " ".join(texts), re.I) and a[0] == brand]
    return printer


def scan_printers(values: list[str], consent: str, ports=None, timeout: float = 1.5, password_checked: bool = False, progress=None) -> PrinterScan:
    if len(consent.strip()) < 3:
        raise ValueError("indiquez qui a donné son accord, avec --accord \"Nom, fonction\"")
    hosts = parse_targets(values)
    result = PrinterScan(", ".join(values), protocols.clean(consent, 120), datetime.now().strftime("%Y-%m-%d %H:%M"), len(hosts))
    with ThreadPoolExecutor(max_workers=32) as pool:
        for found in pool.map(lambda h: check_host(h, ports, timeout, password_checked), hosts):
            if isinstance(found, Printer):
                result.printers.append(found)
                if progress:
                    progress(found)
            elif found:
                result.others.append(found)
    return result
