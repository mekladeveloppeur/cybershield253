"""
Cyber Shield 253 - Module Domaine
Fichier : programme.py

Version pour le terminal, en un seul fichier (.pyz), sans rien a installer d'autre que Python 3.9 ou plus recent.
"""

from __future__ import annotations

import io
import json
import sys
import zipfile
from pathlib import Path

from cybershield import __version__
from .controle import NOTICE, Resultat, controler, en_dict
from .reseau import Panne

NOM_FICHIER = "cybershield-domaine.pyz"


def construire() -> bytes:
    """Fichier .pyz identique a chaque fois, construit a partir du code de ce module."""
    ici = Path(__file__).resolve().parent
    fichiers = {"__main__.py": b"import sys\nfrom cybershield.domaine.programme import main\nsys.exit(main())\n",
                "cybershield/__init__.py": (ici.parent / "__init__.py").read_bytes()}
    fichiers.update({f"cybershield/domaine/{p.name}": p.read_bytes() for p in sorted(ici.glob("*.py"))})
    sortie = io.BytesIO(b"#!/usr/bin/env python3\n")
    sortie.seek(0, io.SEEK_END)
    with zipfile.ZipFile(sortie, "a", zipfile.ZIP_DEFLATED) as z:
        for nom, contenu in fichiers.items():
            z.writestr(zipfile.ZipInfo(nom, (2026, 1, 1, 0, 0, 0)), contenu, zipfile.ZIP_DEFLATED)
    return sortie.getvalue()


def montrer(r: Resultat) -> None:
    print(f"\n  {r.domaine}")
    print(f"  Note {r.note}   {r.score}/100" if r.note != "?" else "  Note non attribuée : une partie n'a pas pu être contrôlée")
    for c in r.constats:
        print(f"\n  {c.libelle:8} {c.titre}\n           {c.risque}\n           À faire : {c.correction}")
    if r.bons:
        print("\n  Bons points")
        for b in r.bons:
            print(f"    + {b}")
    if r.a_verifier:
        print("\n  À vérifier")
        for a in r.a_verifier:
            print(f"    ? {a}")
    if r.noms is None:
        print("\n  Noms publics : liste indisponible pour le moment")
    else:
        print(f"\n  Noms publics dans les certificats : {len(r.noms)}")
        for n in r.sensibles:
            print(f"    ? {n} : doit-il être visible sur Internet ?")
    print(f"\n  {NOTICE}\n")


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    for flux in (sys.stdout, sys.stderr):
        if hasattr(flux, "reconfigure"):
            flux.reconfigure(errors="replace")
    brut = "--json" in args
    args = [a for a in args if a != "--json"]
    if len(args) != 1 or args[0].startswith("-"):
        print(f"Usage : python3 {NOM_FICHIER} mon-entreprise.dj [--json]")
        return 2
    try:
        if not brut:
            print(f"\n  Cyber Shield 253 v{__version__} : ce qu'Internet voit de votre entreprise\n  Contrôle en cours, 30 secondes au maximum...")
        r = controler(args[0])
    except ValueError as e:
        print(f"\n  Erreur : {e}", file=sys.stderr)
        return 2
    except Panne:
        print("\n  Erreur : le DNS ne répond pas. Vérifiez votre connexion Internet.", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        print("\n  Arrêté.")
        return 130
    if brut:
        print(json.dumps(en_dict(r, __version__), ensure_ascii=False, indent=2))
    else:
        montrer(r)
    return 0
