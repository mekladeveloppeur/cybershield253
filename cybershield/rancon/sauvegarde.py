"""
Cyber Shield 253 - Bouclier Rancon
Fichier : sauvegarde.py

Copie datee, test par une vraie restauration, et restauration dans un dossier neuf.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path, PurePosixPath

from .coeur import abime, empreinte, inventaire

LISTE = "liste-cybershield.json"
MARGE = 50_000_000


@dataclass
class Bilan:
    total: int = 0
    bons: int = 0
    manquants: list[str] = field(default_factory=list)
    differents: list[str] = field(default_factory=list)
    illisibles: list[str] = field(default_factory=list)          # copie fidele d'un fichier deja abime
    ignores: list[str] = field(default_factory=list)
    secondes: float = 0.0
    date: str = ""

    @property
    def fiable(self) -> bool:
        return self.total > 0 and self.bons == self.total and not self.illisibles and not self.ignores


def _place(dossier: Path, taille: int) -> None:
    if shutil.disk_usage(dossier).free < taille + MARGE:
        raise ValueError("Pas assez de place sur le disque.")


def _copier(source: Path, cible: Path) -> str:
    """Copie et rend l'empreinte de ce qui a ete lu."""
    cible.parent.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256()
    with source.open("rb") as e, cible.open("xb") as s:
        while bloc := e.read(1 << 20):
            h.update(bloc)
            s.write(bloc)
    shutil.copystat(source, cible)
    return h.hexdigest()


def sauver(source: Path, vers: Path) -> tuple[Path, Bilan]:
    source, vers = source.resolve(), vers.resolve()
    if not source.is_dir():
        raise ValueError("Dossier à sauvegarder introuvable.")
    if vers == source or source in vers.parents:
        raise ValueError("La sauvegarde ne peut pas être dans le dossier à protéger.")
    if vers in source.parents and vers == Path(vers.anchor):
        raise ValueError("Choisissez un dossier de sauvegarde, pas la racine du disque.")
    fichiers = inventaire(source)
    if not fichiers:
        raise ValueError("Le dossier est vide.")
    vers.mkdir(parents=True, exist_ok=True)
    _place(vers, sum(t for t, _ in fichiers.values()))
    copie = vers / f"sauvegarde_{datetime.now():%Y%m%d-%H%M%S}"
    copie.mkdir()
    debut, liste, b = time.monotonic(), {}, Bilan()
    for nom in sorted(fichiers):
        try:
            liste[Path(nom).as_posix()] = _copier(source / nom, copie / "fichiers" / nom)
        except OSError:
            b.ignores.append(nom)
    # la liste est ecrite en dernier : sans elle, la sauvegarde est incomplete
    contenu = {"source": str(source), "date": datetime.now().strftime("%Y-%m-%d %H:%M"), "fichiers": liste, "ignores": b.ignores}
    (copie / LISTE).write_text(json.dumps(contenu, ensure_ascii=False, indent=1), encoding="utf-8")
    b.total, b.bons, b.secondes, b.date = len(liste), len(liste), time.monotonic() - debut, contenu["date"]
    return copie, b


def trouver(chemin: Path) -> Path:
    """Accepte une sauvegarde precise, ou le dossier qui les contient (la plus recente est prise)."""
    if (chemin / LISTE).is_file():
        return chemin
    copies = sorted(p.parent for p in chemin.glob(f"sauvegarde_*/{LISTE}")) if chemin.is_dir() else []
    if not copies:
        raise ValueError("Aucune sauvegarde complète trouvée ici. Il faut un dossier créé par ce programme.")
    return copies[-1]


def _liste(copie: Path) -> dict:
    try:
        contenu = json.loads((copie / LISTE).read_text(encoding="utf-8"))
        fichiers = contenu["fichiers"]
        for nom in fichiers:
            p = PurePosixPath(nom)
            if p.is_absolute() or ".." in p.parts or "\\" in nom and os.name == "nt" or ":" in nom and os.name == "nt":
                raise ValueError
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise ValueError("La liste de cette sauvegarde est abîmée.") from e
    return contenu


def restaurer(copie: Path, cible: Path) -> Bilan:
    """Remet les fichiers dans un dossier neuf, puis relit chacun d'eux."""
    contenu = _liste(copie)
    if cible.exists() and (not cible.is_dir() or any(cible.iterdir())):
        raise ValueError("Le dossier d'arrivée doit être vide ou ne pas exister : rien ne sera écrasé.")
    racine = copie / "fichiers"
    cible.mkdir(parents=True, exist_ok=True)
    _place(cible, sum(t for t, _ in inventaire(racine).values()) if racine.is_dir() else 0)
    b, debut = Bilan(total=len(contenu["fichiers"]), date=str(contenu.get("date", "")), ignores=list(contenu.get("ignores", []))), time.monotonic()
    for nom, attendu in contenu["fichiers"].items():
        source, arrivee = racine / nom, cible / nom
        if source.is_symlink() or not source.is_file():
            b.manquants.append(nom)
            continue
        try:
            _copier(source, arrivee)
            if empreinte(arrivee) != attendu:
                b.differents.append(nom)
                continue
        except OSError:
            b.manquants.append(nom)
            continue
        b.bons += 1
        if abime(arrivee) and "NE-PAS-TOUCHER" not in nom:
            b.illisibles.append(nom)
    b.secondes = time.monotonic() - debut
    return b


def tester(copie: Path) -> Bilan:
    """Restaure vraiment tout dans un dossier provisoire, puis l'efface."""
    with tempfile.TemporaryDirectory(prefix="cybershield-test-") as provisoire:
        return restaurer(copie, Path(provisoire) / "essai")
