"""
Cyber Shield 253 - Module Imprimantes
Fichier : programme.py

Programme a telecharger sur le site : un seul fichier, qui n'a besoin que de Python 3.8 ou plus recent.
Il tourne sur l'ordinateur de l'utilisateur, car un site Internet ne peut pas voir un reseau de bureau.
Rien n'est envoye a Cyber Shield 253 : le rapport reste sur l'ordinateur.
"""

from __future__ import annotations

import io
import socket
import sys
import webbrowser
import zipfile
from pathlib import Path

from cybershield import __version__
from .demo import fake_printer
from .report import LABELS, write_reports
from .scanner import PrinterScan, parse_targets, scan_printers

FILE_NAME = "cybershield-imprimantes.pyz"
START = "import sys\nfrom cybershield.printers.programme import main\nsys.exit(main())\n"


def build() -> bytes:
    """Construit le fichier .pyz a partir du code de ce module. Le contenu est identique a chaque fois."""
    here = Path(__file__).resolve().parent
    files = {"__main__.py": START.encode(), "cybershield/__init__.py": (here.parent / "__init__.py").read_bytes()}
    files.update({f"cybershield/printers/{p.name}": p.read_bytes() for p in sorted(here.glob("*.py"))})
    out = io.BytesIO(b"#!/usr/bin/env python3\n")
    out.seek(0, io.SEEK_END)
    with zipfile.ZipFile(out, "a", zipfile.ZIP_DEFLATED) as z:
        for name, content in files.items():
            z.writestr(zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0)), content, zipfile.ZIP_DEFLATED)
    return out.getvalue()


def local_network() -> str:
    """Reseau de cet ordinateur, en /24. Un connect UDP choisit la carte reseau sans rien envoyer."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))
            network = s.getsockname()[0].rsplit(".", 1)[0] + ".0/24"
        parse_targets([network])
        return "" if network.startswith("127.") else network
    except (OSError, ValueError):
        return ""


def show(result: PrinterScan) -> None:
    for p in result.printers:
        print(f"\n  Note {p.grade}   {p.host}   {p.model}")
        for f in p.findings:
            print(f"     {LABELS[f.severity]:8} {f.title}")
        for a in p.advisories:
            print(f"     À vérifier : {a[2]}")
    print(f"\n  Adresses contrôlées : {result.hosts}   imprimantes trouvées : {len(result.printers)}")
    if not result.printers:
        print("  Vérifiez que l'imprimante est allumée et sur le même réseau que cet ordinateur.\n"
              "  Dans une machine virtuelle, réglez la carte réseau en mode pont (bridge), ou lancez le programme sur le vrai ordinateur.")


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    print(f"\n  Cyber Shield 253 v{__version__} : contrôle des imprimantes\n"
          "  Lecture seule : aucun mot de passe essayé, aucune page imprimée, aucun réglage changé.\n"
          "  Le rapport reste sur cet ordinateur.\n")
    try:
        if args == ["--demo"]:
            with fake_printer() as ports:
                result = scan_printers(["127.0.0.1"], "démonstration, imprimante fictive", ports)
        elif args:
            print("  Lancez le programme sans option, ou avec --demo pour une imprimante fictive.")
            return 2
        else:
            network = local_network()
            target = input(f"  Adresse de l'imprimante ou du réseau{f' [{network}]' if network else ''} : ").strip() or network
            parse_targets([target])
            consent = input("  Nom et fonction de la personne qui autorise ce contrôle : ").strip()
            changed = input("  Le mot de passe d'usine de l'imprimante a-t-il été changé ? (oui / non / je ne sais pas) : ")
            print("\n  Contrôle en cours, jusqu'à 2 minutes pour un réseau entier...")
            result = scan_printers([target], consent, password_checked=changed.strip().lower() in ("oui", "o"),
                                   progress=lambda p: print(f"  Trouvée : {p.host}  {p.model}"))
        page = write_reports(result, Path.home() / "cybershield-rapports", ["html", "json", "csv"])["html"]
    except (OSError, ValueError) as exc:
        print(f"\n  Erreur : {exc}")
        return 2
    except (KeyboardInterrupt, EOFError):
        print("\n  Arrêté.")
        return 130
    show(result)
    print(f"\n  Rapport : {page}\n")
    webbrowser.open(page.as_uri())
    return 0
