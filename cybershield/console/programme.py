"""
Cyber Shield 253 - Console
Fichier : programme.py

Menu dans le terminal, en un seul fichier (.pyz). Il ne faut que Python 3.9 ou plus recent.
"""

from __future__ import annotations

import getpass
import io
import os
import re
import shutil
import sys
import textwrap
import zipfile
from pathlib import Path

from cybershield import __version__
from cybershield.domaine.reseau import Panne
from . import modules
from .rapport import NIVEAUX, Rapport, enregistrer

NOM_FICHIER = "cybershield-console.pyz"
C = {"bleu": "38;5;75", "rouge": "38;5;203", "vert": "38;5;77", "jaune": "38;5;221", "gris": "38;5;245", "blanc": "1;97", "clair": "38;5;231", "trait": "38;5;31"}
LOGO = {"b": "bleu", "r": "rouge", "v": "vert", "w": "clair"}
COULEUR = {"ELEVEE": "rouge", "MOYENNE": "jaune", "FAIBLE": "bleu", "BON": "vert", "VERIFIER": "gris", "A": "vert", "B": "vert", "C": "jaune", "D": "rouge", "F": "rouge", "?": "gris"}
# nom court, titre, ce qu'il faut ecrire, question
MENU = [("domaine", "Domaine", "nom de domaine", "Nom de domaine (exemple : mon-entreprise.dj)"),
        ("fiche", "Fiche d'un domaine", "nom de domaine", "Nom de domaine"),
        ("ip", "Adresse IP", "adresse IP", "Adresse IP (exemple : 1.1.1.1)"),
        ("lien", "Lien suspect", "lien reçu", "Collez le lien, il ne sera pas ouvert"),
        ("motdepasse", "Mot de passe fuité", "caché à l'écran", "Mot de passe à vérifier (rien ne s'affiche)"),
        ("fichier", "Fichier suspect", "chemin du fichier", "Glissez le fichier ici, ou écrivez son chemin"),
        ("imprimantes", "Imprimantes", "adresse ou réseau", "Adresse, réseau (192.168.1.0/24), ou demo"),
        ("rancon", "Bouclier Rançon", "ouvre son menu", "")]
ACTIONS = {"domaine": modules.domaine, "fiche": modules.proprietaire, "ip": modules.adresse_ip, "lien": modules.lien, "fichier": modules.fichier}
# Logo du site, un caractere par point : b bleu, r rouge, v vert, w blanc. Deux lignes donnent une ligne de terminal.
BOUCLIER = (
    "..........rr..........",
    ".......bbbrrrrr.......",
    ".....bbbbbrrrrrrr.....",
    "..bbbbbbb....rrrrrrr..",
    "bbbbbb..........rrrrrr",
    "bbbb..............rrrr",
    "bbb...................",
    "bbb...................",
    "bbb...................",
    "bbb...........www..vvv",
    "bbb..........wwww..vvv",
    "bbb.........wwww...vvv",
    "bbb...ww....www....vvv",
    "bbb...www..www.....vvv",
    "bbb...wwwwwww......vvv",
    ".bb....wwwww.......vv.",
    ".bb.....www.......vvv.",
    ".bbb..............vvv.",
    "..bb.............vvv..",
    "..bbb............vvv..",
    "...bbb..........vvv...",
    "...bbb.........vvv....",
    ".............vvvv.....",
    ".......vvv.vvvvv......",
    ".......vvvvvvvv.......",
    "........vvvvv.........",
)


def construire() -> bytes:
    """Fichier .pyz identique a chaque fois."""
    racine = Path(__file__).resolve().parent.parent
    fichiers = {"__main__.py": b"import sys\nfrom cybershield.console.programme import main\nsys.exit(main())\n",
                "cybershield/__init__.py": (racine / "__init__.py").read_bytes()}
    for paquet in ("console", "domaine", "printers", "rancon"):
        fichiers.update({f"cybershield/{paquet}/{p.name}": p.read_bytes() for p in sorted((racine / paquet).glob("*.py"))})
    sortie = io.BytesIO(b"#!/usr/bin/env python3\n")
    sortie.seek(0, io.SEEK_END)
    with zipfile.ZipFile(sortie, "a", zipfile.ZIP_DEFLATED) as z:
        for nom, contenu in fichiers.items():
            z.writestr(zipfile.ZipInfo(nom, (2026, 1, 1, 0, 0, 0)), contenu, zipfile.ZIP_DEFLATED)
    return sortie.getvalue()


# ---------------------------------------------------------------- dessin
def peint(texte: str, couleur: str, fond: str = "") -> str:
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        return texte
    return f"\033[{C[couleur]}{';4' + C[fond][1:] if fond else ''}m{texte}\033[0m"


def visible(texte: str) -> int:
    return len(re.sub(r"\033\[[0-9;]*m", "", texte))


def largeur() -> int:
    return max(60, min(100, shutil.get_terminal_size((90, 30)).columns - 1))


def cadre(titre: str, lignes: list[str], couleur: str = "trait") -> None:
    n = largeur() - 2
    gauche = (n - len(titre) - 2) // 2
    print(peint("╭" + "─" * gauche, couleur) + f" {peint(titre, 'blanc')} " + peint("─" * (n - gauche - len(titre) - 2) + "╮", couleur))
    for ligne in lignes:
        print(peint("│", couleur) + " " + ligne + " " * max(0, n - 1 - visible(ligne)) + peint("│", couleur))
    print(peint("╰" + "─" * n + "╯", couleur))


def logo() -> list[str]:
    """Demi-blocs : le haut du caractere montre un point, le bas montre le suivant."""
    lignes = []
    for haut, bas in zip(BOUCLIER[::2], BOUCLIER[1::2]):
        ligne = ""
        for h, b in zip(haut, bas):
            if h == b == ".":
                ligne += " "
            elif b == ".":
                ligne += peint("▀", LOGO[h])
            elif h == ".":
                ligne += peint("▄", LOGO[b])
            elif h == b:
                ligne += peint("█", LOGO[h])
            else:
                ligne += peint("▀", LOGO[h], LOGO[b])
        lignes.append(ligne)
    return lignes


def accueil() -> None:
    textes = [""] * 4 + [peint("C Y B E R   S H I E L D   2 5 3", "blanc"), peint(f"Console de sécurité, version {__version__}", "bleu"),
                         peint("Équipe Cyber Shield 253, Djibouti", "gris"), "", peint("Sans clé, sans compte, sans publicité", "vert")] + [""] * 4
    cadre("cybershield253.onrender.com", ["  " + dessin + "    " + texte for dessin, texte in zip(logo(), textes)])


def menu() -> None:
    lignes = [peint(f"{'N°':4}{'MODULE':26}{'CE QUE VOUS ÉCRIVEZ':22}", "bleu"), peint("─" * (largeur() - 4), "trait")]
    for i, (_, titre, entree, _) in enumerate(MENU, 1):
        lignes.append(peint(f"{i:<4}", "jaune") + peint(f"{titre:26}", "blanc") + peint(f"{entree:22}", "gris"))
    lignes.append(peint(f"{'0':4}Quitter", "rouge"))
    cadre("Espace de travail", lignes)


def montrer(r: Rapport) -> None:
    n = largeur() - 5
    lignes = []
    if r.resume:
        lignes += [peint(r.resume, COULEUR.get(r.niveau, "blanc")), ""]
    for nom, valeur in r.infos:
        for i, morceau in enumerate(textwrap.wrap(f"{nom} : {valeur}", n, subsequent_indent="  ")):
            lignes.append(peint(nom, "bleu") + morceau[len(nom):] if i == 0 and morceau.startswith(nom) else morceau)
    if r.infos and r.lignes:
        lignes.append("")
    for niveau, constat, action in r.lignes:
        for i, morceau in enumerate(textwrap.wrap(constat, n - 13) or [""]):
            lignes.append((peint(f"{NIVEAUX[niveau]:12}", COULEUR[niveau]) if i == 0 else " " * 12) + " " + morceau)
        for i, morceau in enumerate(textwrap.wrap(action, n - 23)):
            lignes.append(" " * 13 + (peint("À faire : ", "vert") if i == 0 else " " * 10) + morceau)
    if r.avis:
        lignes += [""] + [peint(x, "gris") for x in textwrap.wrap(r.avis, n)]
    print()
    cadre(f"{r.module} : {r.cible}"[: largeur() - 10], lignes, "vert" if r.niveau in ("A", "B", "BON") else "trait")


# ---------------------------------------------------------------- actions
def lancer(nom: str, saisie: str | None = None) -> Rapport:
    question = next(m[3] for m in MENU if m[0] == nom)
    if nom == "motdepasse":
        return modules.mot_de_passe(getpass.getpass(f"  {question} : "))
    saisie = saisie if saisie is not None else input(f"  {question} : ")
    if nom == "imprimantes":
        accord = "" if saisie.strip().lower() == "demo" else input("  Nom et fonction de la personne qui donne son accord : ")
        print(peint("  Contrôle en cours, jusqu'à 2 minutes pour un réseau entier...", "gris"))
        return modules.imprimantes(saisie, accord)
    if nom in ("domaine", "fiche", "ip"):
        print(peint("  Contrôle en cours, 30 secondes au maximum...", "gris"))
    return ACTIONS[nom](saisie)


def essayer(nom: str, saisie: str | None = None) -> Rapport | None:
    try:
        r = lancer(nom, saisie)
    except ValueError as e:
        print(peint(f"\n  {e}", "rouge"))
    except Panne:
        print(peint("\n  Le service ne répond pas. Vérifiez votre connexion Internet, puis réessayez.", "rouge"))
    except OSError as e:
        print(peint(f"\n  Lecture impossible : {e.strerror or e}", "rouge"))
    else:
        montrer(r)
        return r
    return None


def bouclier(args: list[str] | None = None) -> int:
    from cybershield.rancon import programme as rancon             # ce module utilise les dessins de la console
    return rancon.main(args or [], retour=True)


def exporter(r: Rapport) -> None:
    choix = input("\n  Enregistrer le rapport ? [T]XT, [P]DF, ou Entrée pour continuer : ").strip().lower()
    if choix[:1] in ("t", "p"):
        try:
            print(peint(f"  Rapport : {enregistrer(r, 'pdf' if choix[0] == 'p' else 'txt')}", "vert"))
        except OSError as e:
            print(peint(f"  Enregistrement impossible : {e.strerror or e}", "rouge"))


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    for flux in (sys.stdout, sys.stderr):
        if hasattr(flux, "reconfigure"):
            flux.reconfigure(errors="replace")
    noms = [m[0] for m in MENU]
    if args and args[0] == "rancon":
        return bouclier(args[1:])
    if args:
        if args[0] not in noms or len(args) > 2 or (args[0] == "motdepasse" and len(args) > 1):      # jamais de mot de passe dans l'historique
            print(f"Usage : python3 {NOM_FICHIER}\n        python3 {NOM_FICHIER} domaine mon-entreprise.dj\nModules : {', '.join(noms)}")
            return 2
        try:
            return 0 if essayer(*args) else 1
        except (KeyboardInterrupt, EOFError):
            print("\n  Arrêté.")
            return 130
    accueil()
    try:
        while True:
            print()
            menu()
            choix = input("\n  console > ").strip().lower()
            if choix in ("0", "q", "quitter"):
                break
            if not (choix.isdigit() and 1 <= int(choix) <= len(MENU)):
                print(peint(f"  Tapez un numéro de 1 à {len(MENU)}, ou 0 pour quitter.", "jaune"))
                continue
            if noms[int(choix) - 1] == "rancon":
                bouclier()
                continue
            r = essayer(noms[int(choix) - 1])
            if r:
                exporter(r)
    except (KeyboardInterrupt, EOFError):
        print()
    print(peint("  À bientôt ! Équipe Cyber Shield 253", "bleu"))
    return 0
