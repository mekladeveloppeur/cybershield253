"""
Cyber Shield 253 - Bouclier Rancon
Fichier : coeur.py

Fichiers pieges et surveillance d'un dossier. Le programme alerte : il n'arrete aucun processus et ne supprime rien.
"""

from __future__ import annotations

import hashlib
import os
from collections import deque
from dataclasses import dataclass
from pathlib import Path

PIEGES = ("!_NE-PAS-TOUCHER_piege.docx", "!_NE-PAS-TOUCHER_piege.txt", "zz_NE-PAS-TOUCHER_piege.xlsx")      # debut et fin de liste
MAX_FICHIERS = 200_000
MAX_SOUS_DOSSIERS = 200
DEBUTS = {"pdf": (b"%PDF",), "png": (b"\x89PNG",), "jpg": (b"\xff\xd8\xff",), "jpeg": (b"\xff\xd8\xff",), "gif": (b"GIF8",),
          "doc": (b"\xd0\xcf\x11\xe0", b"{\\rtf", b"PK"), "xls": (b"\xd0\xcf\x11\xe0", b"PK"), "ppt": (b"\xd0\xcf\x11\xe0", b"PK")}
DEBUTS.update({e: (b"PK",) for e in ("zip",)})
DEBUTS.update({e: (b"PK", b"\xd0\xcf\x11\xe0") for e in ("docx", "xlsx", "pptx")})       # un Office avec mot de passe commence par D0CF
TEXTES = {"txt", "csv", "json", "xml", "html", "md", "sql", "log"}


def empreinte(chemin: Path) -> str:
    h = hashlib.sha256()
    with chemin.open("rb") as f:
        while bloc := f.read(1 << 20):
            h.update(bloc)
    return h.hexdigest()


def abime(chemin: Path, nom: str | None = None) -> bool:
    """Vrai si le contenu ne ressemble plus au type annonce par le nom (illisible, comme apres un chiffrement)."""
    ext = (nom or chemin.name).rsplit(".", 1)[-1].lower()
    if ext not in DEBUTS and ext not in TEXTES:
        return False
    try:
        with chemin.open("rb") as f:
            tete = f.read(4096)
    except OSError:
        return False
    if not tete:
        return False
    if ext in DEBUTS:
        return not tete.startswith(DEBUTS[ext]) and not (ext == "pdf" and b"%PDF" in tete[:1024])
    if tete.startswith((b"\xff\xfe", b"\xfe\xff")):              # texte UTF-16
        return False
    return sum(o < 32 and o not in (9, 10, 12, 13, 27) for o in tete) > len(tete) * 0.05


def inventaire(dossier: Path) -> dict[str, tuple[int, int]]:
    """Chemin relatif -> (taille, date). Les raccourcis ne sont pas suivis."""
    if not dossier.is_dir():
        raise FileNotFoundError(2, "Le dossier a disparu ou n'est plus accessible", str(dossier))
    vus, pile = {}, [str(dossier)]
    while pile:
        try:
            with os.scandir(pile.pop()) as entrees:
                for e in entrees:
                    try:
                        if e.is_dir(follow_symlinks=False):
                            pile.append(e.path)
                        elif e.is_file(follow_symlinks=False):
                            s = e.stat(follow_symlinks=False)
                            vus[os.path.relpath(e.path, dossier)] = (s.st_size, s.st_mtime_ns)
                    except OSError:
                        continue
        except OSError:
            continue
        if len(vus) > MAX_FICHIERS:
            raise ValueError(f"Plus de {MAX_FICHIERS} fichiers : choisissez un dossier plus petit.")
    return vus


# ---------------------------------------------------------------- pieges
def poser(dossier: Path) -> dict[str, str]:
    """Pose les pieges a la racine et dans les sous-dossiers directs. N'ecrase jamais un fichier."""
    if not dossier.is_dir():
        raise ValueError("Dossier introuvable.")
    lieux = [dossier] + sorted(p for p in dossier.iterdir() if p.is_dir() and not p.is_symlink() and not p.name.startswith("."))[:MAX_SOUS_DOSSIERS]
    poses = {}
    for lieu in lieux:
        for nom in PIEGES:
            chemin = lieu / nom
            contenu = (f"Fichier piege de securite, pose par Cyber Shield 253.\nNe pas modifier, renommer ni supprimer : cela declenche une alerte.\n{nom}\n").encode() * 8
            try:
                with chemin.open("xb") as f:
                    f.write(contenu)
            except FileExistsError:
                if chemin.is_symlink() or not chemin.is_file() or chemin.read_bytes() != contenu:
                    continue
            except OSError:
                continue
            poses[os.path.relpath(chemin, dossier)] = hashlib.sha256(contenu).hexdigest()
    if not poses:
        raise ValueError("Aucun piège posé : le programme n'a pas le droit d'écrire dans ce dossier.")
    return poses


def retirer(dossier: Path, pieges: dict[str, str]) -> tuple[int, int]:
    """Enleve seulement les pieges intacts. Un piege modifie est une preuve : il reste."""
    enleves = gardes = 0
    for nom, attendu in pieges.items():
        chemin = dossier / nom
        if chemin.name not in PIEGES or ".." in Path(nom).parts or Path(nom).is_absolute() or not chemin.is_file():
            continue
        if empreinte(chemin) == attendu:
            chemin.unlink()
            enleves += 1
        else:
            gardes += 1
    return enleves, gardes


# ---------------------------------------------------------------- surveillance
@dataclass
class Alerte:
    niveau: str
    regle: str           # piege, chiffrement ou masse
    texte: str
    fichiers: list[str]


class Surveillance:
    def __init__(self, dossier: Path, pieges: dict[str, str], seuil: int = 20, fenetre: float = 10.0, silence: float = 60.0):
        self.dossier, self.pieges = dossier, pieges
        self.seuil, self.fenetre, self.silence = seuil, fenetre, silence
        self.abimes_seuil = max(3, seuil // 4)
        self.avant = inventaire(dossier)
        self.touches: deque[tuple[float, str, bool]] = deque()
        self.derniere: dict[str, float] = {}
        self.pieges_signales: set[str] = set()

    def _alerte(self, maintenant: float, niveau: str, regle: str, texte: str, fichiers: list[str]) -> list[Alerte]:
        if maintenant - self.derniere.get(regle, float("-inf")) < self.silence:
            return []
        self.derniere[regle] = maintenant
        return [Alerte(niveau, regle, texte, fichiers[:10])]

    def tour(self, maintenant: float) -> list[Alerte]:
        apres = inventaire(self.dossier)
        partis = [n for n in self.avant if n not in apres]
        nouveaux = [n for n in apres if n not in self.avant]
        changes = [n for n, etat in apres.items() if n in self.avant and self.avant[n] != etat]
        premier_tour, alertes = not hasattr(self, "_vu"), []
        self._vu = True

        # 1. un piege a change
        touches = []
        for nom, attendu in self.pieges.items():
            if nom in self.pieges_signales or not (premier_tour or nom in partis or nom in changes or nom not in apres):
                continue
            try:
                if nom in apres and empreinte(self.dossier / nom) == attendu:
                    continue
            except OSError:
                if nom in apres:                                  # occupe par un autre programme : on relit au tour suivant
                    apres[nom] = (-1, -1)
                    continue
            touches.append(nom)
        if touches:
            self.pieges_signales.update(touches)
            alertes += self._alerte(maintenant, "ELEVEE", "piege", ("Un fichier piège a été modifié, renommé ou supprimé." if len(touches) == 1 else f"{len(touches)} fichiers pièges ont été modifiés, renommés ou supprimés.") + " Personne ne doit y toucher.", touches)

        # 2. renommages du type facture.pdf -> facture.pdf.xyz, et contenus devenus illisibles
        disparus = set(partis)
        renommes = {n: n.rsplit(".", 1)[0] for n in nouveaux if "." in n and n.rsplit(".", 1)[0] in disparus}
        for nom in changes:
            if nom not in self.pieges:
                self.touches.append((maintenant, nom, abime(self.dossier / nom)))
        for nom, ancien in renommes.items():
            if ancien not in self.pieges:
                self.touches.append((maintenant, ancien, abime(self.dossier / nom, ancien)))
        for nom in disparus - set(renommes.values()):
            if nom not in self.pieges:
                self.touches.append((maintenant, nom, False))
        while self.touches and maintenant - self.touches[0][0] > self.fenetre:
            self.touches.popleft()
        noms = list(dict.fromkeys(n for _, n, _ in self.touches))
        illisibles = list(dict.fromkeys(n for _, n, a in self.touches if a))
        if len(illisibles) >= self.abimes_seuil:
            alertes += self._alerte(maintenant, "ELEVEE", "chiffrement", f"{len(illisibles)} fichiers sont devenus illisibles en moins de {self.fenetre:.0f} secondes.", illisibles)
        elif len(noms) >= self.seuil:
            alertes += self._alerte(maintenant, "MOYENNE", "masse", f"{len(noms)} fichiers modifiés ou supprimés en moins de {self.fenetre:.0f} secondes. Est-ce prévu ?", noms)
        self.avant = apres
        return alertes
