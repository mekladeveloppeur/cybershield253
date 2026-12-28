"""
Cyber Shield 253 - Bouclier Rancon
Fichier : programme.py

Menu dans le terminal, en un seul fichier (.pyz). Il ne faut que Python 3.9 ou plus recent.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import sys
import textwrap
import time
import zipfile
from datetime import datetime
from pathlib import Path

from cybershield.console.programme import cadre, exporter, largeur, logo, montrer, peint
from cybershield.console.rapport import Rapport, propre
from . import coeur, demo, sauvegarde

NOM_FICHIER = "bouclier-rancon.pyz"
VERSION = "0.2 (démo)"
URGENCE = ("Débrancher le câble réseau et couper le Wi-Fi du PC touché.", "Ne pas l'éteindre : la mémoire peut aider l'enquête.",
           "Débrancher le disque de sauvegarde.", "Prévenir le responsable informatique et la direction.",
           "Ne rien payer et ne rien effacer avant leur avis.")
REGLES = {"piege": "fichier piège touché", "chiffrement": "fichiers devenus illisibles", "masse": "beaucoup de fichiers modifiés"}
AVIS = "Cet outil alerte et teste les sauvegardes. Il n'arrête pas une attaque et ne remplace pas un antivirus."
MENU = [("demo", "Voir la démo guidée", "faux fichiers, sans danger"),
        ("pieges", "Poser les fichiers pièges", "dossier à protéger"),
        ("surveiller", "Surveiller un dossier", "dossier à protéger"),
        ("sauver", "Sauvegarder", "dossier, puis disque"),
        ("tester", "Tester une sauvegarde", "dossier de sauvegarde"),
        ("restaurer", "Restaurer", "sauvegarde, dossier neuf"),
        ("retirer", "Retirer les pièges", "dossier protégé")]


def construire() -> bytes:
    """Fichier .pyz identique a chaque fois."""
    racine = Path(__file__).resolve().parent.parent
    fichiers = {"__main__.py": b"import sys\nfrom cybershield.rancon.programme import main\nsys.exit(main())\n",
                "cybershield/__init__.py": (racine / "__init__.py").read_bytes()}
    for paquet in ("console", "domaine", "printers", "rancon"):
        fichiers.update({f"cybershield/{paquet}/{p.name}": p.read_bytes() for p in sorted((racine / paquet).glob("*.py"))})
    sortie = io.BytesIO(b"#!/usr/bin/env python3\n")
    sortie.seek(0, io.SEEK_END)
    with zipfile.ZipFile(sortie, "a", zipfile.ZIP_DEFLATED) as z:
        for nom, contenu in fichiers.items():
            z.writestr(zipfile.ZipInfo(nom, (2026, 1, 1, 0, 0, 0)), contenu, zipfile.ZIP_DEFLATED)
    return sortie.getvalue()


# ---------------------------------------------------------------- memoire des pieges
def _registre() -> Path:
    return Path.home() / ".cybershield-rancon" / "pieges.json"


def lire_registre() -> dict:
    try:
        contenu = json.loads(_registre().read_text(encoding="utf-8"))
        return contenu if isinstance(contenu, dict) else {}
    except (OSError, ValueError):
        return {}


def ecrire_registre(contenu: dict) -> None:
    _registre().parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    _registre().write_text(json.dumps(contenu, ensure_ascii=False, indent=1), encoding="utf-8")


def demander(question: str) -> Path:
    saisie = input(f"  {question} : ").strip()
    if not saisie:
        raise ValueError("Aucun dossier donné.")
    return dossier(saisie)


def dossier(saisie: str) -> Path:
    return Path(saisie.strip().strip("'\"").replace("\\ ", " ")).expanduser().resolve()


def duree(s: float) -> str:
    if s < 0.1:
        return "moins de 0,1 s"
    return f"{s:.1f} s".replace(".", ",") if s < 60 else f"{int(s // 60)} min {int(s % 60)} s"


# ---------------------------------------------------------------- affichage
def ligne(texte: str, couleur: str = "gris") -> None:
    print(peint(f"  {texte}", couleur))


def montrer_alerte(a: coeur.Alerte) -> None:
    rouge = a.niveau == "ELEVEE"
    lignes = [peint(x, "rouge" if rouge else "jaune") for x in textwrap.wrap(a.texte, largeur() - 6)]
    lignes += [peint(f"  - {propre(f, largeur() - 12)}", "gris") for f in a.fichiers[:5]]
    if rouge:
        lignes += ["", peint("À FAIRE TOUT DE SUITE", "blanc")] + [f" {i}. {x}" for i, x in enumerate(URGENCE, 1)]
    print("\a")
    cadre(f"{'ALERTE ROUGE' if rouge else 'ATTENTION'}  {datetime.now():%H:%M:%S}", lignes, "rouge" if rouge else "jaune")


# ---------------------------------------------------------------- actions
def poser(chemin: Path) -> None:
    poses = coeur.poser(chemin)
    registre = lire_registre()
    registre[str(chemin)] = poses
    ecrire_registre(registre)
    ligne(f"{len(poses)} fichiers pièges en place. Prévenez les employés : il ne faut pas y toucher.", "vert")


def retirer(chemin: Path) -> None:
    registre = lire_registre()
    if str(chemin) not in registre:
        raise ValueError("Aucun piège connu dans ce dossier.")
    enleves, gardes = coeur.retirer(chemin, registre.pop(str(chemin)))
    ecrire_registre(registre)
    ligne(f"Pièges retirés : {enleves}." + (f" Pièges modifiés, gardés comme preuve : {gardes}." if gardes else ""), "vert")


def surveiller(chemin: Path, pause: float = 1.0) -> None:
    pieges = lire_registre().get(str(chemin), {})
    if not pieges:
        ligne("Aucun piège posé ici : la surveillance marche, mais elle sera moins rapide.", "jaune")
    s = coeur.Surveillance(chemin, pieges)
    journal = Path.home() / "cybershield-rapports" / f"alertes-rancon_{datetime.now():%Y%m%d}.txt"
    ligne(f"Surveillance de {propre(chemin)} : {len(s.avant)} fichiers, {len(pieges)} pièges. Ctrl+C pour arrêter.", "vert")
    try:
        while True:
            for a in s.tour(time.monotonic()):
                montrer_alerte(a)
                journal.parent.mkdir(parents=True, exist_ok=True)
                with journal.open("a", encoding="utf-8") as f:
                    f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} {a.niveau} {a.regle} {a.texte} {'; '.join(propre(x) for x in a.fichiers)}\n")
                ligne(f"Alerte notée dans {journal}. La surveillance continue.")
            if sys.stdout.isatty():
                print(f"\r  {datetime.now():%H:%M:%S}  {len(s.avant)} fichiers surveillés ", end="", flush=True)
            time.sleep(pause)
    except KeyboardInterrupt:
        print()
        ligne("Surveillance arrêtée.")


def rapport_test(b: sauvegarde.Bilan, cible: str, module: str = "Test de sauvegarde") -> Rapport:
    r = Rapport(module, cible, avis="Tous les fichiers ont été copiés puis relus un par un. " + AVIS)
    r.info("Date de la sauvegarde", b.date)
    r.info("Fichiers restaurés", f"{b.bons} sur {b.total}")
    r.info("Temps de restauration", duree(b.secondes))
    if b.manquants:
        r.ajoute("ELEVEE", f"{len(b.manquants)} fichiers manquent. Exemple : {b.manquants[0]}", "Refaire une sauvegarde complète.")
    if b.differents:
        r.ajoute("ELEVEE", f"{len(b.differents)} fichiers ont changé depuis la sauvegarde. Exemple : {b.differents[0]}", "Ne pas compter sur cette copie. En faire une autre, sur un autre disque.")
    if b.illisibles:
        r.ajoute("ELEVEE", f"{len(b.illisibles)} fichiers étaient peut-être déjà illisibles au moment de la copie. Exemple : {b.illisibles[0]}", "Les ouvrir pour vérifier, puis chercher une sauvegarde plus ancienne.")
    if b.ignores:
        r.ajoute("MOYENNE", f"{len(b.ignores)} fichiers n'ont pas pu être copiés. Exemple : {b.ignores[0]}", "Fermer les programmes qui les utilisent, puis recommencer.")
    r.ajoute("VERIFIER", "Le disque de sauvegarde est-il débranché le reste du temps ?", "Un disque branché peut être bloqué lui aussi.")
    r.niveau = "BON" if b.fiable else "MOYENNE" if b.total and b.bons == b.total and not b.illisibles else "ELEVEE"
    r.resume = {"BON": "Sauvegarde fiable : tout peut être restauré", "MOYENNE": "Sauvegarde incomplète", "ELEVEE": "Sauvegarde non fiable"}[r.niveau]
    return r


def sauver(source: Path, vers: Path) -> Rapport:
    ligne("Copie en cours...")
    copie, b = sauvegarde.sauver(source, vers)
    ligne(f"{b.bons} fichiers copiés en {duree(b.secondes)} dans {copie}", "vert")
    ligne("Test de la sauvegarde...")
    r = rapport_test(sauvegarde.tester(copie), copie.name)
    montrer(r)
    return r


def tester(chemin: Path) -> Rapport:
    copie = sauvegarde.trouver(chemin)
    ligne(f"Restauration d'essai de {copie.name}...")
    r = rapport_test(sauvegarde.tester(copie), copie.name)
    montrer(r)
    return r


def restaurer(chemin: Path, cible: Path) -> Rapport:
    copie = sauvegarde.trouver(chemin)
    r = rapport_test(sauvegarde.restaurer(copie, cible), copie.name, "Restauration")
    r.info("Dossier restauré", cible)
    if r.niveau == "BON":
        r.resume = "Tous les fichiers sont revenus"
    montrer(r)
    return r


# ---------------------------------------------------------------- demo
def etape(n: int, titre: str) -> None:
    print("\n" + peint(f"  ÉTAPE {n} SUR 5  ", "jaune") + peint(titre, "blanc"))


def pause(texte: str) -> None:
    input(peint(f"\n  {texte}", "bleu"))


def demonstration() -> Rapport:
    ligne("Tout est inventé : fausse entreprise, faux fichiers, fausse attaque.")
    entreprise, connus = demo.creer()
    try:
        etape(1, "L'entreprise travaille normalement")
        ligne(f"{len(connus)} faux documents créés : factures, contrats, paie et stock.")
        ligne(str(entreprise))
        pause("[Entrée] pour protéger l'entreprise ")

        etape(2, "On sauvegarde et on pose les pièges")
        copie, _ = sauvegarde.sauver(entreprise, entreprise.parent / "Disque-de-sauvegarde")
        test = sauvegarde.tester(copie)
        ligne(f"Sauvegarde testée : {test.bons} fichiers sur {test.total} restaurés en {duree(test.secondes)}.", "vert" if test.fiable else "rouge")
        pieges = coeur.poser(entreprise)
        ligne(f"{len(pieges)} fichiers pièges posés.", "vert")
        s = coeur.Surveillance(entreprise, pieges)
        s.tour(time.monotonic())
        pause("[Entrée] pour lancer la FAUSSE attaque ")

        etape(3, "L'attaque commence, la surveillance tourne")
        attaque = demo.Simulation(entreprise, {**connus, **pieges})
        attaque.start()
        alerte, limite = None, time.monotonic() + 60
        while alerte is None and time.monotonic() < limite:
            time.sleep(0.5)
            for a in s.tour(time.monotonic()):
                alerte = alerte or a
            if sys.stdout.isatty():
                print(f"\r  Fichiers bloqués : {len(attaque.touches)} ", end="", flush=True)
        delai, au_moment = time.monotonic() - attaque.debut, len(attaque.touches)
        if alerte is None:
            attaque.stop.set()
            raise ValueError("La démo n'a pas déclenché d'alerte. Relancez-la.")
        montrer_alerte(alerte)
        ligne(f"Alerte en {duree(delai)}, après {au_moment} fichiers bloqués. L'attaque continue !", "rouge")
        pause("[Entrée] VITE, pour débrancher le PC ")
        attaque.stop.set()
        attaque.join(5)
        reaction = time.monotonic() - attaque.debut - delai

        etape(4, "On compte les dégâts")
        perdus = [n for n in connus if n in set(attaque.touches)]
        ligne(f"Votre réaction : {duree(reaction)}. Documents bloqués : {len(perdus)} sur {len(connus)}.", "jaune")
        ligne("Dans cette démo, l'attaque s'arrête ici. En vrai, couper le réseau protège surtout les autres PC :")
        ligne("le PC touché doit être nettoyé avant de restaurer.")
        pause("[Entrée] pour restaurer la sauvegarde ")

        etape(5, "L'entreprise redémarre")
        cible = entreprise.parent / "Entreprise-restauree"
        b = sauvegarde.restaurer(copie, cible)
        exacts = sum((cible / n).is_file() and coeur.empreinte(cible / n) == e for n, e in connus.items())
        r = Rapport("Démo Bouclier Rançon", "Entreprise-Exemple", avis="Démonstration avec de faux fichiers. Dans la vraie vie, l'attaque peut être plus rapide et les temps plus longs. " + AVIS)
        r.info("Alerte donnée en", f"{duree(delai)} ({REGLES[alerte.regle]})")
        r.info("Réaction humaine", duree(reaction))
        r.info("Documents bloqués", f"{len(perdus)} sur {len(connus)}")
        r.info("Documents retrouvés", f"{exacts} sur {len(connus)}")
        r.info("Temps de restauration", duree(b.secondes))
        r.niveau = "BON" if exacts == len(connus) else "ELEVEE"
        r.resume = "Tous les documents sont revenus à l'identique" if exacts == len(connus) else "Des documents sont perdus"
        r.ajoute("VERIFIER", "Votre vraie entreprise a-t-elle une sauvegarde testée ce mois-ci ?", "Lancer « Sauvegarder », puis « Tester une sauvegarde ».")
        montrer(r)
        pause("[Entrée] pour effacer les faux fichiers de la démo ")
        return r
    finally:
        if "attaque" in locals():
            attaque.stop.set()
            if attaque.is_alive():
                attaque.join(5)
        shutil.rmtree(entreprise.parent, ignore_errors=True)


# ---------------------------------------------------------------- menu
def lancer(nom: str, chemins: list[str]) -> Rapport | None:
    donnes = [dossier(c) for c in chemins]

    def prendre(i: int, question: str) -> Path:
        return donnes[i] if len(donnes) > i else demander(question)
    if nom == "demo":
        return demonstration()
    if nom in ("sauver", "tester", "restaurer"):
        premier = prendre(0, "Dossier à sauvegarder" if nom == "sauver" else "Dossier de la sauvegarde")
        if nom == "tester":
            return tester(premier)
        second = prendre(1, "Où mettre la sauvegarde (disque USB conseillé)" if nom == "sauver" else "Dossier neuf où restaurer")
        return sauver(premier, second) if nom == "sauver" else restaurer(premier, second)
    chemin = prendre(0, "Dossier (exemple : ~/Documents)")
    if not chemin.is_dir():
        raise ValueError("Dossier introuvable.")
    {"pieges": poser, "surveiller": surveiller, "retirer": retirer}[nom](chemin)
    return None


def essayer(nom: str, chemins: list[str]) -> tuple[bool, Rapport | None]:
    try:
        return True, lancer(nom, chemins)
    except ValueError as e:
        print(peint(f"\n  {e}", "rouge"))
    except OSError as e:
        print(peint(f"\n  Action impossible : {e.strerror or e}", "rouge"))
    return False, None


def accueil() -> None:
    textes = [""] * 4 + [peint("B O U C L I E R   R A N Ç O N", "blanc"), peint(f"Cyber Shield 253, version {VERSION}", "bleu"),
                         peint("« Si on nous attaque cette nuit,", "gris"), peint("  peut-on travailler demain ? »", "gris"), "", peint("Pièges, alerte, sauvegarde testée", "vert")] + [""] * 3
    cadre("cybershield253", ["  " + d + "    " + t for d, t in zip(logo(), textes)])


def menu(retour: bool = False) -> None:
    lignes = [peint(f"{'N°':4}{'ACTION':28}{'CE QU’IL FAUT':26}", "bleu"), peint("─" * (largeur() - 4), "trait")]
    lignes += [peint(f"{i:<4}", "jaune") + peint(f"{t:28}", "blanc") + peint(f"{q:26}", "gris") for i, (_, t, q) in enumerate(MENU, 1)]
    cadre("Que voulez-vous faire ?", lignes + [peint(f"{0:<4}{'Retour à la console' if retour else 'Quitter'}", "rouge")])


def main(argv=None, retour: bool = False) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    for flux in (sys.stdout, sys.stderr):
        if hasattr(flux, "reconfigure"):
            flux.reconfigure(errors="replace")
    if os.name == "nt":
        os.system("")                                             # active les couleurs du terminal Windows
    noms = [m[0] for m in MENU]
    maximum = {"demo": 0, "sauver": 2, "restaurer": 2}
    if args:
        if args[0] not in noms or len(args) - 1 > maximum.get(args[0], 1):
            nom = "cybershield-console.pyz rancon" if retour else NOM_FICHIER
            print(f"Usage : python3 {nom}\n        python3 {nom} demo\n        python3 {nom} surveiller ~/Documents\nActions : {', '.join(noms)}")
            return 2
        try:
            bien, r = essayer(args[0], args[1:])
            return 0 if bien and (r is None or r.niveau != "ELEVEE") else 1
        except (KeyboardInterrupt, EOFError):
            print("\n  Arrêté.")
            return 130
    accueil()
    try:
        while True:
            print()
            menu(retour)
            choix = input("\n  bouclier > ").strip().lower()
            if choix in ("0", "q", "quitter"):
                break
            if not (choix.isdigit() and 1 <= int(choix) <= len(MENU)):
                ligne(f"Tapez un numéro de 1 à {len(MENU)}, ou 0 pour quitter.", "jaune")
                continue
            _, r = essayer(noms[int(choix) - 1], [])
            if r:
                exporter(r)
    except (KeyboardInterrupt, EOFError):
        print()
    if retour:
        return 0
    ligne("À bientôt ! Équipe Cyber Shield 253", "bleu")
    return 0
